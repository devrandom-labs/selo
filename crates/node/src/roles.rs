//! Role-selective pure-Bombay static builders (`Answer (i)`):
//! - [`start_meshed_witness`]: `--role witness` / `witness,router` (hosts ONLY `KelEntity`,
//!   `WitnessIngress`, `EscrowSweepActor`, `MeshDirectoryActor`, `UnknownAidHintActor`, and
//!   `selo/witness/receipted`);
//! - [`start_meshed_service_hub`]: `--role registrar,relay` / `registrar,relay,router` (hosts
//!   `HandleEntity`, `BadaDirectoryEntity`, `RegistrarIngress` backed by quorum witness key
//!   states + durable device revocation, keyed `DeviceMailboxActor` admitting gateway-proven
//!   external mail, the transaction event log and OAuth grant ingresses with their sweepers,
//!   `MeshDirectoryActor`, `UnknownAidHintActor`, and `selo/relay/wake`, `selo/tel/revoked`
//!   and `selo/registrar/cut`).
//!
//! Both builders use Bombay Wave 4's declarative `App::topic_publisher`, two-phase
//! `App::start_unexposed()` -> startup reconciliation -> `PreparedApp::expose_mesh()`, and
//! nameable `AppLifecycle<ConfiguredIdentity<Id>>` with zero wrapper traits or slot actors.

mod service_hub;

use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::ports::identity::{NodeAid, TopicName};
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, MethodCalls, StopHandle, StopOnShutdown,
};
use bombay::remote::{ConfiguredIdentity, MeshControl, MeshIdentity, TopicPublisher};
use selo_actors::{
    KelCborCodec, KelEntity, KelReadHandle, TopicReceiptAnnouncer, WitnessActor, WitnessIngress,
    WitnessKelQuery, WitnessPoolClient, WitnessQueryWorker, WitnessReceiptQuery,
    WitnessReceiptsScope, WitnessSigner,
};
use selo_bombay::{SeloTopic, WitnessReceipted};
use tokio::sync::watch;

#[cfg(feature = "postgres")]
pub(crate) use self::service_hub::start_service_hub_over;
pub use self::service_hub::{
    MeshedServiceHub, MeshedServiceHubNode, ServiceHubConfig, start_meshed_service_hub,
};
use crate::hub::{
    HubDurability, HubGraphFault, HubStartupError, RoutingMode, boxed_startup, gated_topic_config,
};
use crate::mesh_directory::{
    DirectoryRefreshActor, DirectoryRefresherHandle, DirectorySyncWorker, HintSenderSlot,
    MeshDirectoryActor, MeshDirectoryHandle, MeshDirectorySnapshot, MeshDirectoryWriter,
    UnknownAidHintActor,
};
use crate::storage::{NodeDurability, kel_hosting};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, WitnessRoleConfig, compose_witness_service,
};

const UNKNOWN_HINT_IN_FLIGHT: usize = 4;

/// Shared directory wiring inputs passed into role-selective startup builders.
pub struct RoleDirectoryWiring {
    /// Sender updating the node's live immutable [`MeshDirectorySnapshot`].
    pub snapshot_tx: watch::Sender<Arc<MeshDirectorySnapshot>>,
    /// Late-bound hint sender slot held by [`crate::mesh_directory::LiveKeyDirectory`].
    pub hint_sender_slot: HintSenderSlot,
    /// Witness pool peer [`NodeAid`]s queried for quorum KEL resolution (`R2-H1`).
    pub witness_peers: Vec<NodeAid>,
    /// Optional explicit quorum floor (defaults to majority `(N/2)+1`).
    pub min_quorum: Option<NonZeroUsize>,
    /// Periodic refresh cadence scheduled by Bombay's [`bombay::timing::Periodic`] timer (`R2-H2`).
    pub refresh_interval: Duration,
}

/// Configuration for a dedicated witness node (`--role witness` or `--role witness,router`).
#[derive(Clone, Debug)]
pub struct DedicatedWitnessConfig {
    /// Witness role parameters.
    pub witness: WitnessRoleConfig,
    /// Gateway forwarding mode (`DirectOnly` for `witness`, `ForwardingEnabled` for `witness,router`).
    pub routing: RoutingMode,
}

/// Running dedicated witness node (`--role witness` or `--role witness,router`) over `Durability`.
pub struct MeshedWitness<Id: MeshIdentity + 'static, Durability: HubDurability = NodeDurability> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: Durability,
    witness_ingress: ActorRef<WitnessIngress>,
    escrow_sweeper: EscrowSweeperHandle<Durability::Escrow>,
    kel_logs: Entities<KelEntity, Durability::Events, KelCborCodec, Infallible, BackendSnapshots>,
    directory_handle: MeshDirectoryHandle,
    directory_refresher: DirectoryRefresherHandle<Id>,
    sync_worker: DirectorySyncWorker<Id>,
    mesh_control: MeshControl<Id>,
    receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
}

/// Running dedicated witness node backed by Fjall (`Durability::SyncAll`).
pub type MeshedWitnessNode<Id> = MeshedWitness<Id, NodeDurability>;

impl<Id: MeshIdentity + 'static, Durability: HubDurability> MeshedWitness<Id, Durability> {
    /// Handle requesting graceful stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.lifecycle.stop_handle()
    }

    /// Wait until stop is requested, an actor terminates, or a store fault trips
    /// `FailClosedShutdown`.
    pub async fn wait_stopped(&self) {
        self.lifecycle.stopped().await;
    }

    /// Exposed [`WitnessIngress`] actor.
    #[must_use]
    pub const fn witness_ingress(&self) -> &ActorRef<WitnessIngress> {
        &self.witness_ingress
    }

    /// Periodic escrow TTL sweeper handle.
    #[must_use]
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle<Durability::Escrow> {
        &self.escrow_sweeper
    }

    /// Single-writer [`MeshDirectoryHandle`].
    #[must_use]
    pub const fn directory_handle(&self) -> &MeshDirectoryHandle {
        &self.directory_handle
    }

    /// Periodic directory refresher handle (`R2-H2`, pure Bombay `Periodic` timer).
    #[must_use]
    pub const fn directory_refresher(&self) -> &DirectoryRefresherHandle<Id> {
        &self.directory_refresher
    }

    /// Witness-quorum directory sync worker for on-demand refresh (`R2-H2`).
    #[must_use]
    pub const fn sync_worker(&self) -> &DirectorySyncWorker<Id> {
        &self.sync_worker
    }

    /// Live `selo/witness/receipted` topic publisher.
    #[must_use]
    pub const fn receipt_publisher(&self) -> &Arc<TopicPublisher<WitnessReceipted, Id>> {
        &self.receipt_publisher
    }

    /// Runtime mesh control handle.
    #[must_use]
    pub const fn mesh_control(&self) -> &MeshControl<Id> {
        &self.mesh_control
    }

    /// Companion side tables.
    #[must_use]
    pub fn side_tables(&self) -> &Durability::SideTables {
        self.durability.side_tables()
    }

    /// Withdraw topics, shut down actors and mesh session, and close storage cleanly.
    ///
    /// # Errors
    /// Returns `Durability::ShutdownFault` if shutdown or store close fails.
    pub async fn shutdown(self) -> Result<(), Durability::ShutdownFault> {
        let Self {
            lifecycle,
            durability,
            witness_ingress,
            escrow_sweeper,
            kel_logs,
            directory_handle,
            directory_refresher,
            sync_worker,
            mesh_control,
            receipt_publisher,
        } = self;
        drop(receipt_publisher);
        drop(sync_worker);
        drop(directory_refresher);
        drop(directory_handle);
        drop(mesh_control);
        drop(witness_ingress);
        drop(escrow_sweeper);
        drop(kel_logs);
        let stopped = lifecycle.shutdown().await;
        durability.close_after(stopped).await
    }
}

/// Start a role-selective meshed witness node (`--role witness` or `--role witness,router`),
/// opening ONLY witness storage/actors plus [`MeshDirectoryActor`] (`Answer (i)`, `R2-H1`).
///
/// # Errors
/// Returns [`HubStartupError`] if storage, mesh startup, or topic publishing fails.
pub async fn start_meshed_witness<Id, Signer>(
    data_dir: impl AsRef<Path>,
    config: DedicatedWitnessConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedWitnessNode<Id>, HubStartupError>
where
    Id: MeshIdentity + 'static,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let durability = NodeDurability::open(data_dir).await?;
    let started =
        boxed_startup(|| start_witness_over(durability, config, identity, signer, directory)).await;
    Ok(started?)
}

/// Start a dedicated witness node over the opened `durability`, which is closed again if startup
/// fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for dedicated witness role"
)]
pub(crate) async fn start_witness_over<Id, Durability, Signer>(
    durability: Durability,
    config: DedicatedWitnessConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedWitness<Id, Durability>, HubGraphFault>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let init = (|| -> Result<_, HubGraphFault> {
        Ok((
            kel_hosting(
                config.witness.snapshot_cadence,
                config.witness.idle_passivate_after,
            )?,
            TopicName::try_from(SeloTopic::WitnessReceipted)?,
            gated_topic_config("selo-witness-receipted")?,
        ))
    })();
    let (kel_host, receipt_topic, receipt_cfg) = match init {
        Ok(init) => init,
        Err(err) => {
            durability.abandon().await;
            return Err(err);
        }
    };

    let store_config = durability.store_config();
    let receipts = durability.receipts();
    let receipts_for_query = receipts.clone();
    let escrow = durability.escrow(config.witness.escrow_limits);
    let dir_store = durability.mesh_directory();
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let escrow_for_sweeper = escrow.clone();
    let custody_watch = config.witness.custody_watch.clone();

    let snapshot_tx = directory.snapshot_tx;
    let snapshot_rx = snapshot_tx.subscribe();
    let witness_peers = directory.witness_peers;
    let min_quorum = directory.min_quorum;
    let hint_in_flight = MailboxCapacity::new(UNKNOWN_HINT_IN_FLIGHT).unwrap_or_default();

    let base_app = App::new().identity(identity);
    let base_app = match config.routing {
        RoutingMode::DirectOnly => base_app,
        RoutingMode::ForwardingEnabled => base_app.enable_forwarding(),
    };

    let peers_for_writer = witness_peers.clone();
    let peers_for_hints = witness_peers.clone();
    let peers_for_refresh = witness_peers.clone();
    let rx_for_hints = snapshot_rx.clone();
    let rx_for_refresh = snapshot_rx.clone();
    let refresh_interval = directory.refresh_interval;

    let prepared = boxed_startup(|| {
        base_app
            .store(store_config)
            .topic_publisher::<WitnessReceipted>(receipt_topic, receipt_cfg)
            .actor(kel_host)
            .actor_with(move |ctx| {
                let remotes = peers_for_writer
                    .iter()
                    .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                    .collect();
                let pool = WitnessPoolClient::new(remotes, min_quorum);
                let writer =
                    MeshDirectoryWriter::new(dir_store, snapshot_tx, pool, ctx.mesh_control());
                MeshDirectoryActor::default()
                    .stop_on_shutdown()
                    .with_interpreter(move || writer.clone())
            })
            .actor_with(move |ctx| {
                let remotes = peers_for_hints
                    .iter()
                    .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                    .collect();
                let pool = WitnessPoolClient::new(remotes, min_quorum);
                let handle =
                    MeshDirectoryHandle::new(ctx.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
                let worker = DirectorySyncWorker::new(pool, rx_for_hints, handle);
                UnknownAidHintActor::new(hint_in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || worker.clone())
            })
            .actor_with(move |ctx| {
                let remotes = peers_for_refresh
                    .iter()
                    .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                    .collect();
                let pool = WitnessPoolClient::new(remotes, min_quorum);
                let handle =
                    MeshDirectoryHandle::new(ctx.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
                let worker = DirectorySyncWorker::new(pool, rx_for_refresh, handle);
                DirectoryRefreshActor::periodic(worker, refresh_interval, ctx.shutdown_signal())
                    .supervise()
            })
            .actor_with(move |ctx| {
                let logs = ctx.entities::<KelEntity, _>();
                let announcer =
                    TopicReceiptAnnouncer::new(ctx.topic_publisher::<WitnessReceipted, _>());
                let service = compose_witness_service(
                    logs,
                    signer,
                    receipts,
                    escrow,
                    announcer,
                    &witness_cfg,
                );
                WitnessActor::new(witness_cfg.in_flight)
                    .with_max_signable_body_bytes(witness_cfg.max_signable_body_bytes)
                    .stop_on_shutdown()
                    .with_interpreter(move || service.clone())
            })
            .actor_with(move |ctx| {
                let reader = KelReadHandle::new(
                    ctx.entities_read_only::<KelEntity, _>(),
                    witness_aid_for_query,
                );
                let query_service = WitnessKelQuery::new(reader);
                WitnessQueryWorker::new(config.witness.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || query_service.clone())
            })
            .actor({
                let receipt_service = WitnessReceiptQuery::new(receipts_for_query);
                WitnessQueryWorker::<WitnessReceiptsScope>::new(config.witness.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || receipt_service.clone())
            })
            .actor_with(move |ctx| {
                WitnessIngress::with_queries(
                    ctx.actor::<StopOnShutdown<WitnessActor>, _>(),
                    ctx.actor::<StopOnShutdown<WitnessQueryWorker>, _>(),
                    config.witness.clock,
                )
                .with_receipt_queries(
                    ctx.actor::<StopOnShutdown<WitnessQueryWorker<WitnessReceiptsScope>>, _>(),
                )
                .supervise()
                .expose()
            })
            .actor(
                EscrowSweepActor::periodic(
                    config.witness.clock,
                    config.witness.escrow_sweep_interval,
                    escrow_for_sweeper,
                )
                .supervise(),
            )
            .actor_with(move |ctx| {
                custody_watch
                    .probe(EscrowSweeperHandle::new(
                        ctx.actor::<EscrowSweepActor<Durability::Escrow>, _>(),
                    ))
                    .supervise()
            })
            .start_unexposed()
    })
    .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            durability.abandon().await;
            return Err(HubGraphFault::App(err));
        }
    };

    let _ = directory
        .hint_sender_slot
        .set(prepared.actor::<StopOnShutdown<UnknownAidHintActor>, _>());

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            durability.abandon().await;
            return Err(HubGraphFault::App(err));
        }
    };

    let witness_ingress = app.actor::<WitnessIngress, _>();
    let escrow_sweeper =
        EscrowSweeperHandle::new(app.actor::<EscrowSweepActor<Durability::Escrow>, _>());
    let kel_logs = app.entities::<KelEntity, _>();
    let directory_handle =
        MeshDirectoryHandle::new(app.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
    let directory_refresher =
        DirectoryRefresherHandle::new(app.actor::<DirectoryRefreshActor<Id>, _>());
    let remotes = witness_peers
        .iter()
        .map(|peer| app.remote::<WitnessIngress>(peer.clone()))
        .collect();
    let sync_worker = DirectorySyncWorker::new(
        WitnessPoolClient::new(remotes, min_quorum),
        snapshot_rx,
        directory_handle.clone(),
    );
    let mesh_control = app.mesh_control();
    let receipt_publisher = app.registered_topic_publisher::<WitnessReceipted, _>();

    Ok(MeshedWitness {
        lifecycle: app.into_lifecycle(),
        durability,
        witness_ingress,
        escrow_sweeper,
        kel_logs,
        directory_handle,
        directory_refresher,
        sync_worker,
        mesh_control,
        receipt_publisher,
    })
}
