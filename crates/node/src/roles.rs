//! Role-selective pure-Bombay static builders (`Answer (i)`):
//! - [`start_meshed_witness`]: `--role witness` / `witness,router` (hosts ONLY `KelEntity`,
//!   `WitnessIngress`, `EscrowSweepActor`, `MeshDirectoryActor`, `UnknownAidHintActor`, and
//!   `selo/witness/receipted`);
//! - [`start_meshed_service_hub`]: `--role registrar,relay` / `registrar,relay,router` (hosts
//!   ONLY `HandleEntity`, `BadaDirectoryEntity`, `RegistrarIngress` backed by quorum witness
//!   key states + durable device revocation, keyed `DeviceMailboxActor`, `MeshDirectoryActor`,
//!   `UnknownAidHintActor`, and `selo/relay/wake`).
//!
//! Both builders use Bombay Wave 4's declarative `App::topic_publisher`, two-phase
//! `App::start_unexposed()` -> startup reconciliation -> `PreparedApp::expose_mesh()`, and
//! nameable `AppLifecycle<ConfiguredIdentity<Id>>` with zero wrapper traits or slot actors.

use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::ports::identity::{ActorName, NodeAid, TopicName};
use bombay::ports::topic::TopicPublisherConfig;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use bombay::remote::{
    ConfiguredIdentity, MeshControl, MeshIdentity, RemoteActor, TopicPublisher,
    TopicReplayCapacity, TopicSubscriberGate,
};
use mnesis_fjall::FjallStore;
use selo_actors::{
    BadaDirectoryEntity, DeviceMailboxActor, HandleEntity, HostedDirectoryAllowlists, KelCborCodec,
    KelEntity, KelReadHandle, MailboxBackend, MailboxWorker, RegistrarBackend, RegistrarIngress,
    RegistrarWorker, TopicReceiptAnnouncer, TopicWakeAnnouncer, WitnessActor, WitnessIngress,
    WitnessKelQuery, WitnessPoolClient, WitnessQueryWorker, WitnessReceiptQuery,
    WitnessReceiptsScope, WitnessSigner,
};
use selo_bombay::{RelayWakeSignal, SeloTopic, WitnessReceipted};
use selo_core::{ControllerAid, DeviceNodeAid};
use tokio::sync::watch;

use crate::hub::{HubShutdownError, HubStartupError, RoutingMode, combine_shutdown_results};
use crate::mesh_directory::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectoryRefresherHandle,
    DirectorySyncWorker, HintSenderSlot, LiveDeviceControllers, MeshDirectoryActor,
    MeshDirectoryHandle, MeshDirectorySnapshot, MeshDirectoryWriter, PeriodicDirectoryRefresher,
    QuorumRegistrarKeyStates, UnknownAidHintActor, reconcile_bada_withdrawals_on_startup,
};
use crate::registrar::RegistrarRoleConfig;
use crate::relay::RelayRoleConfig;
use crate::storage::{NodeDurability, bada_directory_hosting, handle_hosting, kel_hosting};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, PeriodicEscrowSweeper, WitnessRoleConfig,
    fjall_witness_service,
};

const UNKNOWN_HINT_IN_FLIGHT: usize = 4;

fn gated_topic_config(actor_name: &str) -> Result<TopicPublisherConfig, HubStartupError> {
    let name =
        ActorName::try_from(Box::<str>::from(actor_name)).map_err(HubStartupError::ActorName)?;
    Ok(TopicPublisherConfig::standard()
        .with_subscriber_gate(TopicSubscriberGate::verified_with_replay(
            TopicReplayCapacity::STANDARD,
        ))
        .with_actor_name(name))
}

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

/// Running dedicated witness node (`--role witness` or `--role witness,router`).
pub struct MeshedWitnessNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: NodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, FjallStore, KelCborCodec, Infallible, BackendSnapshots>,
    directory_handle: MeshDirectoryHandle,
    directory_refresher: DirectoryRefresherHandle,
    sync_worker: DirectorySyncWorker<Id>,
    mesh_control: MeshControl<Id>,
    receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
}

impl<Id: MeshIdentity + 'static> MeshedWitnessNode<Id> {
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
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle {
        &self.escrow_sweeper
    }

    /// Single-writer [`MeshDirectoryHandle`].
    #[must_use]
    pub const fn directory_handle(&self) -> &MeshDirectoryHandle {
        &self.directory_handle
    }

    /// Periodic directory refresher handle (`R2-H2`, pure Bombay `Periodic` timer).
    #[must_use]
    pub const fn directory_refresher(&self) -> &DirectoryRefresherHandle {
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

    /// Withdraw topics, shut down actors and mesh session, and close Fjall cleanly.
    ///
    /// # Errors
    /// Returns [`HubShutdownError`] if shutdown or Fjall close fails.
    pub async fn shutdown(self) -> Result<(), HubShutdownError> {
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
        let app_result = lifecycle.shutdown().await;
        let storage_result = durability.close().await;
        combine_shutdown_results(app_result, storage_result)
    }
}

/// Start a role-selective meshed witness node (`--role witness` or `--role witness,router`),
/// opening ONLY witness storage/actors plus [`MeshDirectoryActor`] (`Answer (i)`, `R2-H1`).
///
/// # Errors
/// Returns [`HubStartupError`] if storage, mesh startup, or topic publishing fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for dedicated witness role"
)]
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
    let kel_host = kel_hosting(
        config.witness.snapshot_cadence,
        config.witness.idle_passivate_after,
    )?;
    let receipt_topic = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    let receipt_cfg = gated_topic_config("selo-witness-receipted")?;

    let durability = NodeDurability::open(data_dir).await?;
    let store_config = durability.store_config();

    let receipts = durability.side_tables().receipts();
    let receipts_for_query = receipts.clone();
    let escrow = durability
        .side_tables()
        .escrow(config.witness.escrow_limits);
    let dir_store = durability.side_tables().mesh_directory();
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let escrow_for_sweeper = escrow.clone();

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

    let prepared = base_app
        .store(store_config)
        .topic_publisher::<WitnessReceipted>(receipt_topic, receipt_cfg)
        .actor(kel_host)
        .actor_with(move |ctx| {
            let remotes = peers_for_writer
                .iter()
                .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                .collect();
            let pool = WitnessPoolClient::new(remotes, min_quorum);
            let writer = MeshDirectoryWriter::new(dir_store, snapshot_tx, pool, ctx.mesh_control());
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
            DirectoryRefreshActor::periodic(refresh_interval)
                .stop_on_shutdown()
                .with_interpreter(move || worker.clone())
        })
        .actor_with(move |ctx| {
            let logs = ctx.entities::<KelEntity, _>();
            let announcer =
                TopicReceiptAnnouncer::new(ctx.topic_publisher::<WitnessReceipted, _>());
            let service =
                fjall_witness_service(logs, signer, receipts, escrow, announcer, &witness_cfg);
            WitnessActor::new(witness_cfg.in_flight)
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
            .expose()
        })
        .actor(
            EscrowSweepActor::periodic(config.witness.clock, config.witness.escrow_sweep_interval)
                .stop_on_shutdown()
                .with_interpreter(move || escrow_for_sweeper.clone()),
        )
        .start_unexposed()
        .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };

    let _ = directory
        .hint_sender_slot
        .set(prepared.actor::<StopOnShutdown<UnknownAidHintActor>, _>());

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };

    let witness_ingress = app.actor::<WitnessIngress, _>();
    let escrow_sweeper = EscrowSweeperHandle::new(app.actor::<PeriodicEscrowSweeper, _>());
    let kel_logs = app.entities::<KelEntity, _>();
    let directory_handle =
        MeshDirectoryHandle::new(app.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
    let directory_refresher =
        DirectoryRefresherHandle::new(app.actor::<PeriodicDirectoryRefresher, _>());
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

    Ok(MeshedWitnessNode {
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

/// Configuration for a service hub (`--role registrar,relay` or `--role registrar,relay,router`).
#[derive(Clone, Debug)]
pub struct ServiceHubConfig {
    /// Registrar role parameters.
    pub registrar: RegistrarRoleConfig,
    /// Relay role parameters.
    pub relay: RelayRoleConfig,
    /// Gateway forwarding mode.
    pub routing: RoutingMode,
}

/// Running service hub (`--role registrar,relay` or `--role registrar,relay,router`).
pub struct MeshedServiceHubNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: NodeDurability,
    registrar_ingress: ActorRef<RegistrarIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    directory_handle: MeshDirectoryHandle,
    directory_refresher: DirectoryRefresherHandle,
    sync_worker: DirectorySyncWorker<Id>,
    mesh_control: MeshControl<Id>,
    wake_publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
}

impl<Id: MeshIdentity + 'static> MeshedServiceHubNode<Id> {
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

    /// Exposed [`RegistrarIngress`] actor.
    #[must_use]
    pub const fn registrar_ingress(&self) -> &ActorRef<RegistrarIngress> {
        &self.registrar_ingress
    }

    /// Exposed keyed [`DeviceMailboxActor`] virtual actors.
    #[must_use]
    pub const fn mailboxes(&self) -> &VirtualActors<DeviceMailboxActor, DeviceNodeAid> {
        &self.mailboxes
    }

    /// Single-writer [`MeshDirectoryHandle`].
    #[must_use]
    pub const fn directory_handle(&self) -> &MeshDirectoryHandle {
        &self.directory_handle
    }

    /// Periodic directory refresher handle (`R2-H2`, pure Bombay `Periodic` timer).
    #[must_use]
    pub const fn directory_refresher(&self) -> &DirectoryRefresherHandle {
        &self.directory_refresher
    }

    /// Witness-quorum directory sync worker for on-demand refresh (`R2-H2`).
    #[must_use]
    pub const fn sync_worker(&self) -> &DirectorySyncWorker<Id> {
        &self.sync_worker
    }

    /// Live `selo/relay/wake` topic publisher.
    #[must_use]
    pub const fn wake_publisher(&self) -> &Arc<TopicPublisher<RelayWakeSignal, Id>> {
        &self.wake_publisher
    }

    /// Runtime mesh control handle.
    #[must_use]
    pub const fn mesh_control(&self) -> &MeshControl<Id> {
        &self.mesh_control
    }

    /// Withdraw topics, shut down actors and mesh session, and close Fjall cleanly.
    ///
    /// # Errors
    /// Returns [`HubShutdownError`] if shutdown or Fjall close fails.
    pub async fn shutdown(self) -> Result<(), HubShutdownError> {
        let Self {
            lifecycle,
            durability,
            registrar_ingress,
            mailboxes,
            directory_handle,
            directory_refresher,
            sync_worker,
            mesh_control,
            wake_publisher,
        } = self;
        drop(wake_publisher);
        drop(sync_worker);
        drop(directory_refresher);
        drop(directory_handle);
        drop(mesh_control);
        drop(registrar_ingress);
        drop(mailboxes);
        let app_result = lifecycle.shutdown().await;
        let storage_result = durability.close().await;
        combine_shutdown_results(app_result, storage_result)
    }
}

/// Start a role-selective meshed service hub (`--role registrar,relay` or
/// `--role registrar,relay,router`) backed by the live witness pool (`H3`, `H4`, `R2-H3`,
/// `R2-M1`, `Answer (i)`).
///
/// Runs full startup BADA withdrawal reconciliation via `RawEventStore::read_all` while the
/// mesh is still unexposed (`App::start_unexposed()`), then exposes routes atomically via
/// `PreparedApp::expose_mesh()`.
///
/// # Errors
/// Returns [`HubStartupError`] if storage, startup reconciliation, mesh startup, or topic
/// publishing fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for registrar+relay service hub"
)]
pub async fn start_meshed_service_hub<Id>(
    data_dir: impl AsRef<Path>,
    config: ServiceHubConfig,
    identity: Id,
    directory: RoleDirectoryWiring,
) -> Result<MeshedServiceHubNode<Id>, HubStartupError>
where
    Id: MeshIdentity + 'static,
{
    let handle_host = handle_hosting(config.registrar.idle_passivate_after)?;
    let directory_host = bada_directory_hosting(config.registrar.idle_passivate_after)?;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let wake_cfg = gated_topic_config("selo-relay-wake")?;

    let durability = NodeDurability::open(data_dir).await?;
    let store_config = durability.store_config();

    let relay_queue = durability.side_tables().relay(config.relay.quota_policy);
    let dir_store = durability.side_tables().mesh_directory();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();

    let snapshot_tx = directory.snapshot_tx;
    let snapshot_rx = snapshot_tx.subscribe();
    let known_controllers: Vec<ControllerAid> = snapshot_rx.borrow().known_subjects();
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
    let peers_for_registrar = witness_peers.clone();
    let rx_for_hints = snapshot_rx.clone();
    let rx_for_refresh = snapshot_rx.clone();
    let rx_for_registrar = snapshot_rx.clone();
    let rx_for_relay = snapshot_rx.clone();
    let refresh_interval = directory.refresh_interval;

    let prepared = base_app
        .store(store_config)
        .topic_publisher::<RelayWakeSignal>(wake_topic, wake_cfg)
        .actor(handle_host)
        .actor(directory_host)
        .actor_with(move |ctx| {
            let remotes = peers_for_writer
                .iter()
                .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                .collect();
            let pool = WitnessPoolClient::new(remotes, min_quorum);
            let writer = MeshDirectoryWriter::new(dir_store, snapshot_tx, pool, ctx.mesh_control());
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
            DirectoryRefreshActor::periodic(refresh_interval)
                .stop_on_shutdown()
                .with_interpreter(move || worker.clone())
        })
        .actor_with(move |ctx| {
            let remotes = peers_for_registrar
                .iter()
                .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                .collect();
            let pool = WitnessPoolClient::new(remotes, min_quorum);
            let handle =
                MeshDirectoryHandle::new(ctx.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
            let sync = DirectorySyncWorker::new(pool, rx_for_registrar, handle.clone());
            let key_states = QuorumRegistrarKeyStates::new(sync);
            let revocations = DeviceWithdrawalCoordinator::new(handle);
            let backend = RegistrarBackend::new(
                ctx.entities::<HandleEntity, _>(),
                ctx.entities::<BadaDirectoryEntity, _>(),
                key_states,
                registrar_cfg.directory_entry_limit,
            )
            .with_revocations(revocations);
            RegistrarWorker::new(registrar_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| {
            RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>()).expose()
        })
        .actor_with(move |ctx| {
            let allowlists =
                HostedDirectoryAllowlists::new(ctx.entities_read_only::<BadaDirectoryEntity, _>());
            let ownership = selo_actors::FailSafeOwnershipResolver {
                controllers: LiveDeviceControllers::new(rx_for_relay),
                allowlists,
            };
            let announcer = TopicWakeAnnouncer::new(ctx.topic_publisher::<RelayWakeSignal, _>());
            let backend = MailboxBackend {
                owners: ownership,
                queue: relay_queue,
                wakes: announcer,
            };
            MailboxWorker::new(relay_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(move |ctx| {
            let worker = ctx.actor::<StopOnShutdown<MailboxWorker>, _>();
            VirtualActorsSpec::<DeviceMailboxActor, DeviceNodeAid, _>::with_factory(
                relay_cfg.virtual_actor_policy,
                move |_key: &DeviceNodeAid| DeviceMailboxActor::new(worker.clone()),
            )
            .expose_keyed()
        })
        .start_unexposed()
        .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };

    let _ = directory
        .hint_sender_slot
        .set(prepared.actor::<StopOnShutdown<UnknownAidHintActor>, _>());

    let directory_handle =
        MeshDirectoryHandle::new(prepared.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
    let bada_entities = prepared.entities_read_only::<BadaDirectoryEntity, _>();
    if let Err(err) = reconcile_bada_withdrawals_on_startup(
        durability.events(),
        &bada_entities,
        &directory_handle,
        &known_controllers,
    )
    .await
    {
        drop(bada_entities);
        drop(directory_handle);
        let _ = prepared.shutdown().await;
        let _ = durability.close().await;
        return Err(HubStartupError::Reconciliation {
            reason: err.to_string(),
        });
    }
    drop(bada_entities);

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            drop(directory_handle);
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };

    let directory_refresher =
        DirectoryRefresherHandle::new(app.actor::<PeriodicDirectoryRefresher, _>());
    let registrar_ingress = app.actor::<RegistrarIngress, _>();
    let mailboxes = app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>();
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
    let wake_publisher = app.registered_topic_publisher::<RelayWakeSignal, _>();

    Ok(MeshedServiceHubNode {
        lifecycle: app.into_lifecycle(),
        durability,
        registrar_ingress,
        mailboxes,
        directory_handle,
        directory_refresher,
        sync_worker,
        mesh_control,
        wake_publisher,
    })
}
