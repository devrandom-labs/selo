//! Meshed multi-role `selo-node` hub builders (`start_meshed_hub` and
//! `start_meshed_hub_with_directory`).

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use bombay::MailboxCapacity;
use bombay::actors::external::Service;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::ports::identity::TopicName;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use bombay::remote::{ConfiguredIdentity, MeshControl, MeshIdentity, RemoteActor, TopicPublisher};
use mnesis_fjall::FjallStore;
use selo_actors::{
    BadaDirectoryEntity, DeviceMailboxActor, DuplicityEntity, FailSafeOwnershipResolver,
    HandleEntity, HostedDirectoryAllowlists, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, MeshPrincipalEvictor, RegistrarBackend,
    RegistrarIngress, RegistrarWorker, ResolveDeviceController, StoreFault, TopicReceiptAnnouncer,
    TopicWakeAnnouncer, VerifiedDeviceEvictor, WatcherBackend, WatcherIngress, WatcherWorker,
    WitnessActor, WitnessIngress, WitnessKelQuery, WitnessPoolClient, WitnessQueryWorker,
    WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner, WitnessSyncCoordinator,
};
use selo_bombay::{RelayWakeSignal, SeloTopic, WitnessReceipted};
use selo_core::{ControllerAid, DeviceNodeAid};

use super::{
    HubNodeConfig, HubShutdownError, HubStartupError, RoutingMode, combine_shutdown_results,
    gated_topic_config,
};
use crate::mesh_directory::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectoryRefresherHandle,
    DirectorySyncWorker, LiveDeviceControllers, MeshDirectoryActor, MeshDirectoryHandle,
    MeshDirectoryWriter, PeriodicDirectoryRefresher, QuorumRegistrarKeyStates, UnknownAidHintActor,
    reconcile_bada_withdrawals_on_startup,
};
use crate::roles::RoleDirectoryWiring;
use crate::side_tables::SideTables;
use crate::storage::{
    NodeDurability, bada_directory_hosting, duplicity_hosting, handle_hosting, kel_hosting,
};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, PeriodicEscrowSweeper, fjall_witness_service,
};

const UNKNOWN_HINT_IN_FLIGHT: usize = 4;

/// Running meshed multi-role `selo-node` hub joined to a live mTLS Zenoh deployment.
pub struct MeshedHubNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: NodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    witness_sync: WitnessSyncCoordinator<FjallStore, MeshPrincipalEvictor<Id>>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, FjallStore, KelCborCodec, Infallible, BackendSnapshots>,
    duplicities: Entities<DuplicityEntity, FjallStore, KelCborCodec>,
    mesh_control: MeshControl<Id>,
    receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
    wake_publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
    directory_handle: Option<MeshDirectoryHandle>,
    directory_refresher: Option<DirectoryRefresherHandle>,
    sync_worker: Option<DirectorySyncWorker<Id>>,
}

impl<Id: MeshIdentity + 'static> MeshedHubNode<Id> {
    /// Handle requesting hub stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.lifecycle.stop_handle()
    }

    /// Wait until a stop is requested, an actor terminates, or a store fault trips
    /// [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`].
    pub async fn wait_stopped(&self) {
        self.lifecycle.stopped().await;
    }

    /// Local reference to the exposed [`WitnessIngress`] actor.
    #[must_use]
    pub const fn witness_ingress(&self) -> &ActorRef<WitnessIngress> {
        &self.witness_ingress
    }

    /// Local reference to the exposed [`RegistrarIngress`] actor.
    #[must_use]
    pub const fn registrar_ingress(&self) -> &ActorRef<RegistrarIngress> {
        &self.registrar_ingress
    }

    /// Local reference to the [`WatcherIngress`] actor.
    #[must_use]
    pub const fn watcher_ingress(&self) -> &ActorRef<WatcherIngress> {
        &self.watcher_ingress
    }

    /// Live verified-signature duplicity comparator + permanent mesh evictor wired to this hub.
    #[must_use]
    pub const fn witness_sync(
        &self,
    ) -> &WitnessSyncCoordinator<FjallStore, MeshPrincipalEvictor<Id>> {
        &self.witness_sync
    }

    /// Keyed per-device [`DeviceMailboxActor`] virtual actors exposed on `selo.relay`.
    #[must_use]
    pub const fn mailboxes(&self) -> &VirtualActors<DeviceMailboxActor, DeviceNodeAid> {
        &self.mailboxes
    }

    /// Periodic escrow TTL sweeper handle (`Sharp Edge #3`).
    #[must_use]
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle {
        &self.escrow_sweeper
    }

    /// Hosted snapshotted [`KelEntity`] aggregates.
    #[must_use]
    pub const fn kel_logs(
        &self,
    ) -> &Entities<KelEntity, FjallStore, KelCborCodec, Infallible, BackendSnapshots> {
        &self.kel_logs
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(&self) -> &Entities<DuplicityEntity, FjallStore, KelCborCodec> {
        &self.duplicities
    }

    /// Runtime mesh control handle for principal eviction (`MeshPrincipalEvictor`).
    #[must_use]
    pub const fn mesh_control(&self) -> &MeshControl<Id> {
        &self.mesh_control
    }

    /// Live `selo/witness/receipted` topic publisher.
    #[must_use]
    pub const fn receipt_publisher(&self) -> &Arc<TopicPublisher<WitnessReceipted, Id>> {
        &self.receipt_publisher
    }

    /// Live `selo/relay/wake` topic publisher.
    #[must_use]
    pub const fn wake_publisher(&self) -> &Arc<TopicPublisher<RelayWakeSignal, Id>> {
        &self.wake_publisher
    }

    /// Single-writer [`MeshDirectoryHandle`] when started with live directory wiring.
    #[must_use]
    pub const fn directory_handle(&self) -> Option<&MeshDirectoryHandle> {
        self.directory_handle.as_ref()
    }

    /// Periodic directory refresher handle when started with live directory wiring.
    #[must_use]
    pub const fn directory_refresher(&self) -> Option<&DirectoryRefresherHandle> {
        self.directory_refresher.as_ref()
    }

    /// Witness-quorum directory sync worker when started with live directory wiring.
    #[must_use]
    pub const fn sync_worker(&self) -> Option<&DirectorySyncWorker<Id>> {
        self.sync_worker.as_ref()
    }

    /// Companion Fjall side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &SideTables {
        self.durability.side_tables()
    }

    /// Withdraw topics, shut down the mesh and every actor, and close both Fjall stores.
    ///
    /// # Errors
    /// Returns [`HubShutdownError`] if actor/mesh retirement or Fjall shutdown fails.
    pub async fn shutdown(self) -> Result<(), HubShutdownError> {
        let Self {
            lifecycle,
            durability,
            witness_ingress,
            registrar_ingress,
            watcher_ingress,
            witness_sync,
            mailboxes,
            escrow_sweeper,
            kel_logs,
            duplicities,
            mesh_control,
            receipt_publisher,
            wake_publisher,
            directory_handle,
            directory_refresher,
            sync_worker,
        } = self;
        drop(receipt_publisher);
        drop(wake_publisher);
        drop(sync_worker);
        drop(directory_refresher);
        drop(directory_handle);
        drop(witness_sync);
        drop(mesh_control);
        drop(witness_ingress);
        drop(registrar_ingress);
        drop(watcher_ingress);
        drop(mailboxes);
        drop(escrow_sweeper);
        drop(kel_logs);
        drop(duplicities);
        let app_result = lifecycle.shutdown().await;
        let storage_result = durability.close().await;
        combine_shutdown_results(app_result, storage_result)
    }
}

/// Start a meshed multi-role `selo-node` hub backed by Fjall (`Durability::SyncAll`)
/// under `data_dir`, using declarative Bombay Wave 4 `App::topic_publisher`,
/// `App::start_unexposed()` -> `expose_mesh()`, and `AppLifecycle`.
///
/// # Errors
/// Returns [`HubStartupError`] if storage opening, mesh session startup, actor exposure,
/// or topic publisher creation fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four meshed hub roles"
)]
pub async fn start_meshed_hub<Id, Signer, Controllers>(
    data_dir: impl AsRef<Path>,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<MeshedHubNode<Id>, HubStartupError>
where
    Id: MeshIdentity + 'static,
    Signer: WitnessSigner + Clone + Sync + 'static,
    Controllers: Service<ResolveDeviceController, StoreFault> + Clone + Sync + 'static,
{
    let kel_host = kel_hosting(
        config.witness.snapshot_cadence,
        config.witness.idle_passivate_after,
    )?;
    let handle_host = handle_hosting(config.registrar.idle_passivate_after)?;
    let directory_host = bada_directory_hosting(config.registrar.idle_passivate_after)?;
    let duplicity_host = duplicity_hosting(config.watcher.idle_passivate_after)?;
    let receipt_topic = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let receipt_cfg = gated_topic_config("selo-witness-receipted")?;
    let wake_cfg = gated_topic_config("selo-relay-wake")?;

    let durability = NodeDurability::open(data_dir).await?;
    let store_config = durability.store_config();

    let receipts = durability.side_tables().receipts();
    let receipts_for_query = receipts.clone();
    let escrow = durability
        .side_tables()
        .escrow(config.witness.escrow_limits);
    let relay_queue = durability.side_tables().relay(config.relay.quota_policy);
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let witness_aid_for_registrar = config.witness.witness_aid.clone();
    let device_controllers_for_revocation = device_controllers.clone();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let escrow_for_sweeper = escrow.clone();

    let base_app = App::new().identity(identity);
    let base_app = match config.routing {
        RoutingMode::DirectOnly => base_app,
        RoutingMode::ForwardingEnabled => base_app.enable_forwarding(),
    };

    let prepared = base_app
        .store(store_config)
        .topic_publisher::<WitnessReceipted>(receipt_topic, receipt_cfg)
        .topic_publisher::<RelayWakeSignal>(wake_topic, wake_cfg)
        .actor(kel_host)
        .actor(handle_host)
        .actor(directory_host)
        .actor(duplicity_host)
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
        .actor_with(move |ctx| {
            let key_states = KelReadKeyStates::new(KelReadHandle::new(
                ctx.entities_read_only::<KelEntity, _>(),
                witness_aid_for_registrar,
            ));
            let backend = RegistrarBackend::new(
                ctx.entities::<HandleEntity, _>(),
                ctx.entities::<BadaDirectoryEntity, _>(),
                key_states,
                registrar_cfg.directory_entry_limit,
            )
            .with_revocations(VerifiedDeviceEvictor::new(
                ctx.mesh_control(),
                device_controllers_for_revocation,
            ));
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
            let ownership = FailSafeOwnershipResolver {
                controllers: device_controllers,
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
        .actor_with(move |ctx| {
            let backend = WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
            WatcherWorker::new(watcher_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()))
        .start_unexposed()
        .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };
    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            let _ = durability.close().await;
            return Err(HubStartupError::App(err));
        }
    };

    let witness_ingress = app.actor::<WitnessIngress, _>();
    let registrar_ingress = app.actor::<RegistrarIngress, _>();
    let watcher_ingress = app.actor::<WatcherIngress, _>();
    let mailboxes = app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>();
    let escrow_sweeper = EscrowSweeperHandle::new(app.actor::<PeriodicEscrowSweeper, _>());
    let kel_logs = app.entities::<KelEntity, _>();
    let duplicities = app.entities::<DuplicityEntity, _>();
    let mesh_control = app.mesh_control();
    let witness_sync = WitnessSyncCoordinator {
        duplicity: duplicities.clone(),
        evictor: MeshPrincipalEvictor::new(mesh_control.clone()),
    };
    let receipt_publisher = app.registered_topic_publisher::<WitnessReceipted, _>();
    let wake_publisher = app.registered_topic_publisher::<RelayWakeSignal, _>();

    Ok(MeshedHubNode {
        lifecycle: app.into_lifecycle(),
        durability,
        witness_ingress,
        registrar_ingress,
        watcher_ingress,
        witness_sync,
        mailboxes,
        escrow_sweeper,
        kel_logs,
        duplicities,
        mesh_control,
        receipt_publisher,
        wake_publisher,
        directory_handle: None,
        directory_refresher: None,
        sync_worker: None,
    })
}

/// Start a full `--role all` meshed `selo-node` hub wired with [`RoleDirectoryWiring`]
/// (`MeshDirectoryActor`, `UnknownAidHintActor`, `DirectoryRefreshActor`, durable BADA
/// withdrawal reconciliation BEFORE `expose_mesh()`, and `DeviceWithdrawalCoordinator`).
///
/// `WatcherIngress` stays local-only (not exposed on the mesh) until V0.3 wires a live
/// ambient witness feed (`M6`), preventing false `Unobserved` remote watcher answers.
///
/// # Errors
/// Returns [`HubStartupError`] if storage opening, startup BADA reconciliation, mesh startup,
/// or exposure fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all-roles daemon with live mesh directory"
)]
pub async fn start_meshed_hub_with_directory<Id, Signer>(
    data_dir: impl AsRef<Path>,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedHubNode<Id>, HubStartupError>
where
    Id: MeshIdentity + 'static,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let kel_host = kel_hosting(
        config.witness.snapshot_cadence,
        config.witness.idle_passivate_after,
    )?;
    let handle_host = handle_hosting(config.registrar.idle_passivate_after)?;
    let directory_host = bada_directory_hosting(config.registrar.idle_passivate_after)?;
    let duplicity_host = duplicity_hosting(config.watcher.idle_passivate_after)?;
    let receipt_topic = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let receipt_cfg = gated_topic_config("selo-witness-receipted")?;
    let wake_cfg = gated_topic_config("selo-relay-wake")?;

    let durability = NodeDurability::open(data_dir).await?;
    let store_config = durability.store_config();

    let receipts = durability.side_tables().receipts();
    let receipts_for_query = receipts.clone();
    let escrow = durability
        .side_tables()
        .escrow(config.witness.escrow_limits);
    let relay_queue = durability.side_tables().relay(config.relay.quota_policy);
    let dir_store = durability.side_tables().mesh_directory();
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let escrow_for_sweeper = escrow.clone();

    let snapshot_tx = directory.snapshot_tx;
    let snapshot_rx = snapshot_tx.subscribe();
    let known_controllers: Vec<ControllerAid> = snapshot_rx.borrow().known_subjects();
    let witness_peers = directory.witness_peers;
    let min_quorum = directory.min_quorum;
    let refresh_interval = directory.refresh_interval;
    let hint_in_flight = MailboxCapacity::new(UNKNOWN_HINT_IN_FLIGHT).unwrap_or_default();

    let peers_for_writer = witness_peers.clone();
    let peers_for_hints = witness_peers.clone();
    let peers_for_refresh = witness_peers.clone();
    let peers_for_registrar = witness_peers.clone();
    let rx_for_hints = snapshot_rx.clone();
    let rx_for_refresh = snapshot_rx.clone();
    let rx_for_registrar = snapshot_rx.clone();
    let rx_for_relay = snapshot_rx.clone();

    let base_app = App::new().identity(identity);
    let base_app = match config.routing {
        RoutingMode::DirectOnly => base_app,
        RoutingMode::ForwardingEnabled => base_app.enable_forwarding(),
    };

    let prepared = base_app
        .store(store_config)
        .topic_publisher::<WitnessReceipted>(receipt_topic, receipt_cfg)
        .topic_publisher::<RelayWakeSignal>(wake_topic, wake_cfg)
        .actor(kel_host)
        .actor(handle_host)
        .actor(directory_host)
        .actor(duplicity_host)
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
            let ownership = FailSafeOwnershipResolver {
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
        .actor_with(move |ctx| {
            let backend = WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
            WatcherWorker::new(watcher_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()))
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

    let witness_ingress = app.actor::<WitnessIngress, _>();
    let registrar_ingress = app.actor::<RegistrarIngress, _>();
    let watcher_ingress = app.actor::<WatcherIngress, _>();
    let mailboxes = app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>();
    let escrow_sweeper = EscrowSweeperHandle::new(app.actor::<PeriodicEscrowSweeper, _>());
    let kel_logs = app.entities::<KelEntity, _>();
    let duplicities = app.entities::<DuplicityEntity, _>();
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
    let witness_sync = WitnessSyncCoordinator {
        duplicity: duplicities.clone(),
        evictor: MeshPrincipalEvictor::new(mesh_control.clone()),
    };
    let receipt_publisher = app.registered_topic_publisher::<WitnessReceipted, _>();
    let wake_publisher = app.registered_topic_publisher::<RelayWakeSignal, _>();

    Ok(MeshedHubNode {
        lifecycle: app.into_lifecycle(),
        durability,
        witness_ingress,
        registrar_ingress,
        watcher_ingress,
        witness_sync,
        mailboxes,
        escrow_sweeper,
        kel_logs,
        duplicities,
        mesh_control,
        receipt_publisher,
        wake_publisher,
        directory_handle: Some(directory_handle),
        directory_refresher: Some(directory_refresher),
        sync_worker: Some(sync_worker),
    })
}
