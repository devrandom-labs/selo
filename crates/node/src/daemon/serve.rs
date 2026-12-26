//! Serving one role over one store: bootstrapping the mesh identity from the loaded mesh
//! directory, starting the role, announcing readiness, and stopping on `SIGINT`/`SIGTERM` or
//! on an unexpected stop such as `FailClosedShutdown` (`M5`).

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use bombay::remote::MeshIdentity;
use selo_bombay::SeloMeshIdentity;
use selo_core::{InfraNodeAid, SoftwareKeyPair};
use serde::Serialize;
#[cfg(feature = "postgres")]
use sqlx::PgPool;
use tokio::sync::watch;

use super::inputs::{ValidatedInputs, resolve_witness_peer_nodes};
use super::signer::{OpenedWitnessSigner, WitnessKeyChoice, open_witness_signer};
use super::{DaemonError, ShutdownSignals};
use crate::cli::{DaemonCliConfig, NodeRoleProfile};
use crate::hub::{
    HubDurability, HubNodeConfig, MeshedHub, RoutingMode, start_meshed_hub_with_directory,
};
use crate::instruments::{self, ServingChange};
use crate::kms_custody::{CustodyWatch, DEFAULT_CUSTODY_PROBE_INTERVAL, WitnessKeyCustody};
use crate::mesh_directory::{
    FileDelegationSource, LiveKeyDirectory, LoadedDirectoryState, MeshDirectorySnapshot,
    NodeMeshAuthority,
};
#[cfg(feature = "postgres")]
use crate::postgres::{
    start_meshed_postgres_hub_with_directory, start_meshed_postgres_service_hub,
    start_meshed_postgres_witness,
};
use crate::readiness::ReadinessGate;
use crate::roles::{
    DedicatedWitnessConfig, MeshedServiceHub, MeshedWitness, RoleDirectoryWiring, ServiceHubConfig,
    start_meshed_service_hub, start_meshed_witness,
};
use crate::witness::WitnessRoleConfig;

type DaemonMeshIdentity =
    SeloMeshIdentity<SoftwareKeyPair, LiveKeyDirectory, FileDelegationSource, NodeMeshAuthority>;

/// The store a role is served over.
pub(super) enum RoleStore<'a> {
    /// A Fjall data directory.
    Fjall(&'a Path),
    /// A migrated PostgreSQL database.
    #[cfg(feature = "postgres")]
    Postgres(PgPool),
}

/// Everything a role needs to start, once the node's mesh identity is bootstrapped.
pub(super) struct MeshLaunch<'a> {
    config: &'a DaemonCliConfig,
    self_aid: InfraNodeAid,
    routing: RoutingMode,
    identity: DaemonMeshIdentity,
    wiring: RoleDirectoryWiring,
    readiness: ReadinessGate,
}

impl MeshLaunch<'_> {
    fn witness_config(&self, opened: &OpenedWitnessSigner) -> WitnessRoleConfig {
        let mut witness = WitnessRoleConfig::standard(opened.signer.witness().clone())
            .with_max_signable_body_bytes(opened.signer.max_signable_body_bytes());
        witness.admission = self.config.admission;
        witness.custody_watch = self.custody_watch(opened.custody.clone());
        witness
    }

    fn custody_watch(&self, custody: WitnessKeyCustody) -> CustodyWatch {
        CustodyWatch {
            custody,
            interval: DEFAULT_CUSTODY_PROBE_INTERVAL,
            readiness: Some(self.readiness.clone()),
        }
    }
}

/// A bootstrapped node: what its role starts from, and the witness key it may sign with.
pub(super) struct BootstrappedNode<'a> {
    pub(super) launch: MeshLaunch<'a>,
    pub(super) witness_key: WitnessKeyChoice,
}

/// Bootstrap the node's mesh identity over the directory `loaded` from its store.
///
/// # Errors
/// Returns [`DaemonError`] if the identity cannot be bootstrapped or a witness peer has no
/// mesh node.
pub(super) fn bootstrap_launch(
    config: &DaemonCliConfig,
    inputs: ValidatedInputs,
    loaded: LoadedDirectoryState,
    readiness: ReadinessGate,
) -> Result<BootstrappedNode<'_>, DaemonError> {
    let ValidatedInputs {
        node_key,
        witness_key,
        self_aid,
        trusted_roots,
        delegations,
        directory_config,
        authority_config,
        mesh_config,
    } = inputs;
    let initial_snapshot = MeshDirectorySnapshot::from_loaded(loaded, None);
    let (snapshot_tx, snapshot_rx) = watch::channel(Arc::new(initial_snapshot));
    let live_dir = LiveKeyDirectory::new(directory_config, snapshot_rx.clone());
    let hint_sender_slot = live_dir.hint_sender_slot();
    let authority = NodeMeshAuthority::new(authority_config, snapshot_rx);
    let identity = SeloMeshIdentity::bootstrap_infra(
        node_key,
        live_dir,
        delegations,
        authority,
        mesh_config,
        &trusted_roots,
    )
    .map_err(DaemonError::Identity)?;
    let wiring = RoleDirectoryWiring {
        snapshot_tx,
        hint_sender_slot,
        witness_peers: resolve_witness_peer_nodes(config, &self_aid)?,
        min_quorum: None,
        refresh_interval: config.directory_refresh,
    };
    let launch = MeshLaunch {
        config,
        self_aid,
        routing: config.profile.routing_mode(),
        identity,
        wiring,
        readiness,
    };
    Ok(BootstrappedNode {
        launch,
        witness_key,
    })
}

/// Serve the role `launch` is configured for over `store` until stopped.
///
/// # Errors
/// Returns [`DaemonError`] if the witness signer cannot be opened, the role fails to start,
/// readiness cannot be announced, the node stops unexpectedly, or shutdown fails.
pub(super) async fn serve_role(
    launch: MeshLaunch<'_>,
    store: RoleStore<'_>,
    witness_key: WitnessKeyChoice,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    match launch.config.profile {
        NodeRoleProfile::Witness { .. } => {
            let opened = open_witness_signer(witness_key).await?;
            Box::pin(serve_witness(launch, store, opened, signals)).await
        }
        NodeRoleProfile::ServiceHub { .. } => {
            Box::pin(serve_service_hub(launch, store, signals)).await
        }
        NodeRoleProfile::AllRoles => {
            let opened = open_witness_signer(witness_key).await?;
            Box::pin(serve_all_roles(launch, store, opened, signals)).await
        }
    }
}

async fn serve_witness(
    launch: MeshLaunch<'_>,
    store: RoleStore<'_>,
    opened: OpenedWitnessSigner,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let role = DedicatedWitnessConfig {
        witness: launch.witness_config(&opened),
        routing: launch.routing,
    };
    let LaunchParts {
        ready,
        identity,
        wiring,
    } = launch.split();
    match store {
        RoleStore::Fjall(data_dir) => {
            let start = start_meshed_witness(data_dir, role, identity, opened.signer, wiring);
            serve(&ready, Box::pin(start), signals).await
        }
        #[cfg(feature = "postgres")]
        RoleStore::Postgres(pool) => {
            let start = start_meshed_postgres_witness(pool, role, identity, opened.signer, wiring);
            serve(&ready, Box::pin(start), signals).await
        }
    }
}

async fn serve_service_hub(
    launch: MeshLaunch<'_>,
    store: RoleStore<'_>,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let mut role = ServiceHubConfig::standard(launch.routing);
    role.gateway.gateway_aids = launch.config.gateway_aids.clone();
    let LaunchParts {
        ready,
        identity,
        wiring,
    } = launch.split();
    match store {
        RoleStore::Fjall(data_dir) => {
            let start = start_meshed_service_hub(data_dir, role, identity, wiring);
            serve(&ready, Box::pin(start), signals).await
        }
        #[cfg(feature = "postgres")]
        RoleStore::Postgres(pool) => {
            let start = start_meshed_postgres_service_hub(pool, role, identity, wiring);
            serve(&ready, Box::pin(start), signals).await
        }
    }
}

async fn serve_all_roles(
    launch: MeshLaunch<'_>,
    store: RoleStore<'_>,
    opened: OpenedWitnessSigner,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let mut role = HubNodeConfig::standard(opened.signer.witness().clone());
    role.witness = launch.witness_config(&opened);
    role.routing = launch.routing;
    role.gateway.gateway_aids = launch.config.gateway_aids.clone();
    let LaunchParts {
        ready,
        identity,
        wiring,
    } = launch.split();
    match store {
        RoleStore::Fjall(data_dir) => {
            let start =
                start_meshed_hub_with_directory(data_dir, role, identity, opened.signer, wiring);
            serve(&ready, Box::pin(start), signals).await
        }
        #[cfg(feature = "postgres")]
        RoleStore::Postgres(pool) => {
            let start = start_meshed_postgres_hub_with_directory(
                pool,
                role,
                identity,
                opened.signer,
                wiring,
            );
            serve(&ready, Box::pin(start), signals).await
        }
    }
}

/// A launch taken apart: what starts the role, and what announces it.
struct LaunchParts<'a> {
    ready: Announcement<'a>,
    identity: DaemonMeshIdentity,
    wiring: RoleDirectoryWiring,
}

impl<'a> MeshLaunch<'a> {
    fn split(self) -> LaunchParts<'a> {
        let ready = Announcement {
            config: self.config,
            self_aid: self.self_aid,
            readiness: self.readiness,
        };
        LaunchParts {
            ready,
            identity: self.identity,
            wiring: self.wiring,
        }
    }
}

/// What the readiness marker says about the node.
#[derive(Serialize)]
struct ReadinessMarker<'a> {
    aid: &'a str,
    roles: &'a str,
    listen: &'a [String],
}

/// How the node announces that it serves, and withdraws that when it stops.
struct Announcement<'a> {
    config: &'a DaemonCliConfig,
    self_aid: InfraNodeAid,
    readiness: ReadinessGate,
}

impl Announcement<'_> {
    async fn announce(&self) -> Result<(), DaemonError> {
        let aid_text = self.self_aid.to_qb64();
        let roles = self.config.profile.label();
        let marker = ReadinessMarker {
            aid: &aid_text,
            roles,
            listen: &self.config.listen,
        };
        let payload = serde_json::to_vec_pretty(&marker).map_err(DaemonError::ReadinessEncoding)?;
        self.readiness.announce(payload).await?;
        instruments::serving_changed(roles, ServingChange::Announced);
        println!("selo-node ready aid={aid_text} roles={roles}");
        Ok(())
    }
}

/// A started role the daemon waits on and stops.
trait ServedNode {
    /// Resolve when the node stops on its own.
    fn stopped(&self) -> impl Future<Output = ()>;
    /// Stop the node and close its store.
    fn retire(self) -> impl Future<Output = Result<(), DaemonError>>;
}

impl<Id, Durability> ServedNode for MeshedWitness<Id, Durability>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    DaemonError: From<Durability::ShutdownFault>,
{
    async fn stopped(&self) {
        self.wait_stopped().await;
    }

    async fn retire(self) -> Result<(), DaemonError> {
        self.shutdown().await.map_err(DaemonError::from)
    }
}

impl<Id, Durability> ServedNode for MeshedServiceHub<Id, Durability>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    DaemonError: From<Durability::ShutdownFault>,
{
    async fn stopped(&self) {
        self.wait_stopped().await;
    }

    async fn retire(self) -> Result<(), DaemonError> {
        self.shutdown().await.map_err(DaemonError::from)
    }
}

impl<Id, Durability> ServedNode for MeshedHub<Id, Durability>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    DaemonError: From<Durability::ShutdownFault>,
{
    async fn stopped(&self) {
        self.wait_stopped().await;
    }

    async fn retire(self) -> Result<(), DaemonError> {
        self.shutdown().await.map_err(DaemonError::from)
    }
}

/// Start a node with `start` unless a signal comes first, announce it, and serve until a
/// signal or an unexpected stop; then withdraw readiness for good before stopping the node.
async fn serve<Node, Fault, Start>(
    ready: &Announcement<'_>,
    start: Pin<Box<Start>>,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError>
where
    Node: ServedNode,
    Start: Future<Output = Result<Node, Fault>>,
    DaemonError: From<Fault>,
{
    let node = tokio::select! {
        started = start => started?,
        () = signals.recv() => return Ok(()),
    };
    let outcome = match ready.announce().await {
        Ok(()) => tokio::select! {
            () = node.stopped() => Err(DaemonError::UnexpectedStop),
            () = signals.recv() => Ok(()),
        },
        Err(err) => Err(err),
    };
    let retired = ready.readiness.retire().await;
    instruments::serving_changed(ready.config.profile.label(), ServingChange::Retired);
    node.retire().await?;
    retired?;
    outcome
}
