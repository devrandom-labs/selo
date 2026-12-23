//! Multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL side tables
//! (`selo.*`), preserving the exact pure-Bombay actor graph and
//! [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`] contract as the Fjall hub.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bombay::actors::external::Service;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::ports::identity::{ActorName, ConcreteSegmentError, IdentityNameError, TopicName};
use bombay::ports::topic::TopicPublisherConfig;
use bombay::prelude::{
    ActorExt, ActorRef, App, LocalCallError, ShutdownError, StartupError, StopHandle,
    StopOnShutdown, VirtualActors, VirtualActorsSpec,
};
use bombay::remote::{
    MeshControl, MeshIdentity, RemoteActor, TopicPublisher, TopicReplayCapacity,
    TopicSubscriberGate,
};
use mnesis_postgres::PostgresStore;
use selo_actors::{
    BadaDirectoryEntity, DeviceMailboxActor, DuplicityEntity, FailSafeOwnershipResolver,
    HandleEntity, HostedDirectoryAllowlists, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, RegistrarBackend, RegistrarIngress,
    RegistrarWorker, ResolveDeviceController, StoreFault, WatcherBackend, WatcherIngress,
    WatcherWorker, WitnessActor, WitnessIngress, WitnessKelQuery, WitnessQueryWorker,
    WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner,
};
use selo_bombay::{RelayWakeSignal, SeloTopic, WitnessReceipted};
use selo_core::DeviceNodeAid;
use sqlx::PgPool;

use super::{PostgresNodeDurability, PostgresSideTables, PostgresStorageFault};
use crate::hub::{HubLifecycle, HubNodeConfig, RoutingMode};
use crate::storage::{
    NodeStorageFault, bada_directory_hosting, duplicity_hosting, handle_hosting, kel_hosting,
};
use crate::topic_slot::{
    DeferredReceiptAnnouncer, DeferredWakeAnnouncer, LocalSilentReceiptAnnouncer,
    LocalSilentWakeAnnouncer, ReceiptTopicSlot, TopicPublisherSlot, TopicSlotHandle, WakeTopicSlot,
};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, PeriodicEscrowSweeper, compose_witness_service,
};

/// Failure starting a PostgreSQL-backed `selo-node` hub.
#[derive(Debug, thiserror::Error)]
pub enum PostgresHubStartupError {
    /// Opening PostgreSQL storage or validating its schema/durability failed.
    #[error("PostgreSQL storage initialization failed: {0}")]
    Storage(#[from] PostgresStorageFault),
    /// Configuring aggregate stream families failed.
    #[error("aggregate stream family configuration failed: {0}")]
    Family(#[from] NodeStorageFault),
    /// Starting the Bombay actor application or opening its mesh session failed.
    #[error("Bombay application startup failed: {0}")]
    App(#[from] StartupError),
    /// A Selo topic name failed Bombay validation.
    #[error("invalid Selo topic name: {0}")]
    TopicName(#[from] ConcreteSegmentError),
    /// A topic publisher actor name failed Bombay validation.
    #[error("invalid topic publisher actor name: {0:?}")]
    ActorName(IdentityNameError),
    /// Opening one of the node's mesh topic publishers failed.
    #[error("failed to open mesh topic publisher: {reason}")]
    TopicPublisher {
        /// Diagnostic description from the underlying mesh identity error.
        reason: String,
    },
    /// Attaching a live topic publisher to its local actor slot failed.
    #[error("failed to attach topic publisher to actor slot: {0}")]
    TopicSlot(#[from] LocalCallError),
}

/// Failure shutting down a PostgreSQL-backed `selo-node` hub.
#[derive(Debug, thiserror::Error)]
pub enum PostgresHubShutdownError {
    /// Bombay actor/mesh shutdown failed.
    #[error("Bombay application shutdown failed: {0}")]
    App(#[from] ShutdownError),
}

enum StopWatch<Stopped> {
    Running(Pin<Box<Stopped>>),
    Stopped,
}

struct PgAppLifecycle<Stopped, Shut> {
    stop_handle: StopHandle,
    stopped: StopWatch<Stopped>,
    shutdown: Shut,
}

impl<Stopped, Shut, ShutFut> HubLifecycle for PgAppLifecycle<Stopped, Shut>
where
    Stopped: Future<Output = ()> + Send,
    Shut: FnOnce() -> ShutFut + Send,
    ShutFut: Future<Output = Result<(), ShutdownError>> + Send,
{
    fn stop_handle(&self) -> StopHandle {
        self.stop_handle.clone()
    }

    async fn wait_stopped(&mut self) {
        if let StopWatch::Running(stopped) = &mut self.stopped {
            stopped.as_mut().await;
            self.stopped = StopWatch::Stopped;
        }
    }

    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send {
        (self.shutdown)()
    }
}

/// Running local (non-meshed) multi-role `selo-node` hub backed by `mnesis-postgres`
/// and PostgreSQL side tables (`selo.*`).
pub struct LocalPostgresHubNode<S> {
    app: S,
    durability: PostgresNodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, PostgresStore, KelCborCodec, Infallible, BackendSnapshots>,
    handles: Entities<HandleEntity, PostgresStore, KelCborCodec>,
    directories: Entities<BadaDirectoryEntity, PostgresStore, KelCborCodec>,
    duplicities: Entities<DuplicityEntity, PostgresStore, KelCborCodec>,
}

impl<S: HubLifecycle> LocalPostgresHubNode<S> {
    /// Handle requesting hub stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.app.stop_handle()
    }

    /// Wait until a stop is requested, an actor terminates, or a store fault trips
    /// [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`].
    pub async fn wait_stopped(&mut self) {
        self.app.wait_stopped().await;
    }

    /// Witness ingress actor (`submit` + read-only `query_kel_range`).
    #[must_use]
    pub const fn witness_ingress(&self) -> &ActorRef<WitnessIngress> {
        &self.witness_ingress
    }

    /// Registrar ingress actor (`claim_handle`, `publish_directory`, `resolve_handle`,
    /// `resolve_trusted_senders`).
    #[must_use]
    pub const fn registrar_ingress(&self) -> &ActorRef<RegistrarIngress> {
        &self.registrar_ingress
    }

    /// Watcher ingress actor (read-only `query_standing`).
    #[must_use]
    pub const fn watcher_ingress(&self) -> &ActorRef<WatcherIngress> {
        &self.watcher_ingress
    }

    /// Keyed per-device [`DeviceMailboxActor`] virtual actors.
    #[must_use]
    pub const fn mailboxes(&self) -> &VirtualActors<DeviceMailboxActor, DeviceNodeAid> {
        &self.mailboxes
    }

    /// Periodic escrow TTL sweeper handle.
    #[must_use]
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle {
        &self.escrow_sweeper
    }

    /// Hosted snapshotted [`KelEntity`] aggregates.
    #[must_use]
    pub const fn kel_logs(
        &self,
    ) -> &Entities<KelEntity, PostgresStore, KelCborCodec, Infallible, BackendSnapshots> {
        &self.kel_logs
    }

    /// Hosted [`HandleEntity`] aggregates.
    #[must_use]
    pub const fn handles(&self) -> &Entities<HandleEntity, PostgresStore, KelCborCodec> {
        &self.handles
    }

    /// Hosted [`BadaDirectoryEntity`] aggregates.
    #[must_use]
    pub const fn directories(&self) -> &Entities<BadaDirectoryEntity, PostgresStore, KelCborCodec> {
        &self.directories
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(&self) -> &Entities<DuplicityEntity, PostgresStore, KelCborCodec> {
        &self.duplicities
    }

    /// Companion PostgreSQL side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &PostgresSideTables {
        self.durability.side_tables()
    }

    /// Gracefully shut down every actor and close the PostgreSQL pool.
    ///
    /// # Errors
    /// Returns [`PostgresHubShutdownError::App`] if actor retirement fails.
    pub async fn shutdown(self) -> Result<(), PostgresHubShutdownError> {
        let Self {
            app,
            durability,
            witness_ingress,
            registrar_ingress,
            watcher_ingress,
            mailboxes,
            escrow_sweeper,
            kel_logs,
            handles,
            directories,
            duplicities,
        } = self;
        drop(witness_ingress);
        drop(registrar_ingress);
        drop(watcher_ingress);
        drop(mailboxes);
        drop(escrow_sweeper);
        drop(kel_logs);
        drop(handles);
        drop(directories);
        drop(duplicities);
        let app_result = app.shutdown_app().await;
        durability.close().await;
        app_result?;
        Ok(())
    }
}

/// Running meshed multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL
/// side tables (`selo.*`).
pub struct MeshedPostgresHubNode<S, Id: MeshIdentity + 'static> {
    app: S,
    durability: PostgresNodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, PostgresStore, KelCborCodec, Infallible, BackendSnapshots>,
    duplicities: Entities<DuplicityEntity, PostgresStore, KelCborCodec>,
    mesh_control: MeshControl<Id>,
    receipt_slot: TopicSlotHandle<WitnessReceipted, Id>,
    wake_slot: TopicSlotHandle<RelayWakeSignal, Id>,
    receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
    wake_publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
}

impl<S: HubLifecycle, Id: MeshIdentity + 'static> MeshedPostgresHubNode<S, Id> {
    /// Handle requesting hub stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.app.stop_handle()
    }

    /// Wait until a stop is requested, an actor terminates, or a store fault trips
    /// [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`].
    pub async fn wait_stopped(&mut self) {
        self.app.wait_stopped().await;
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

    /// Local reference to the exposed [`WatcherIngress`] actor.
    #[must_use]
    pub const fn watcher_ingress(&self) -> &ActorRef<WatcherIngress> {
        &self.watcher_ingress
    }

    /// Keyed per-device [`DeviceMailboxActor`] virtual actors exposed on `selo.relay`.
    #[must_use]
    pub const fn mailboxes(&self) -> &VirtualActors<DeviceMailboxActor, DeviceNodeAid> {
        &self.mailboxes
    }

    /// Periodic escrow TTL sweeper handle.
    #[must_use]
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle {
        &self.escrow_sweeper
    }

    /// Hosted snapshotted [`KelEntity`] aggregates.
    #[must_use]
    pub const fn kel_logs(
        &self,
    ) -> &Entities<KelEntity, PostgresStore, KelCborCodec, Infallible, BackendSnapshots> {
        &self.kel_logs
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(&self) -> &Entities<DuplicityEntity, PostgresStore, KelCborCodec> {
        &self.duplicities
    }

    /// Runtime mesh control handle for principal eviction.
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

    /// Companion PostgreSQL side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &PostgresSideTables {
        self.durability.side_tables()
    }

    /// Withdraw topics, shut down the mesh and every actor, and close the PostgreSQL pool.
    ///
    /// # Errors
    /// Returns [`PostgresHubShutdownError::App`] if actor/mesh retirement fails.
    pub async fn shutdown(self) -> Result<(), PostgresHubShutdownError> {
        let Self {
            app,
            durability,
            witness_ingress,
            registrar_ingress,
            watcher_ingress,
            mailboxes,
            escrow_sweeper,
            kel_logs,
            duplicities,
            mesh_control,
            receipt_slot,
            wake_slot,
            receipt_publisher,
            wake_publisher,
        } = self;
        let _detached_receipt = receipt_slot.detach().await;
        let _detached_wake = wake_slot.detach().await;
        drop(receipt_publisher);
        drop(wake_publisher);
        drop(receipt_slot);
        drop(wake_slot);
        drop(mesh_control);
        drop(witness_ingress);
        drop(registrar_ingress);
        drop(watcher_ingress);
        drop(mailboxes);
        drop(escrow_sweeper);
        drop(kel_logs);
        drop(duplicities);
        let app_result = app.shutdown_app().await;
        durability.close().await;
        app_result?;
        Ok(())
    }
}

/// Start a local (non-meshed) multi-role `selo-node` hub over an already-migrated
/// PostgreSQL `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, family configuration, or
/// Bombay startup fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four local Postgres hub roles"
)]
pub async fn start_local_postgres_hub<Signer, Controllers>(
    pool: PgPool,
    config: HubNodeConfig,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<LocalPostgresHubNode<impl HubLifecycle>, PostgresHubStartupError>
where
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
    let durability = PostgresNodeDurability::from_pool(pool).await?;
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
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let escrow_for_sweeper = escrow.clone();

    let app = App::new()
        .store(store_config)
        .actor(kel_host)
        .actor(handle_host)
        .actor(directory_host)
        .actor(duplicity_host)
        .actor_with(move |ctx| {
            let logs = ctx.entities::<KelEntity, _>();
            let service = compose_witness_service(
                logs,
                signer,
                receipts,
                escrow,
                LocalSilentReceiptAnnouncer,
                &witness_cfg,
            );
            WitnessActor::new(witness_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || service.clone())
        })
        .actor_with(move |ctx| {
            let reader = KelReadHandle::new(ctx.entities::<KelEntity, _>(), witness_aid_for_query);
            let query_service = WitnessKelQuery::new(reader);
            WitnessQueryWorker::new(config.witness.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || query_service.clone())
        })
        .actor_with(move |_ctx| {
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
        })
        .actor(
            EscrowSweepActor::periodic(config.witness.clock, config.witness.escrow_sweep_interval)
                .stop_on_shutdown()
                .with_interpreter(move || escrow_for_sweeper.clone()),
        )
        .actor_with(move |ctx| {
            let key_states = KelReadKeyStates::new(KelReadHandle::new(
                ctx.entities::<KelEntity, _>(),
                witness_aid_for_registrar,
            ));
            let backend = RegistrarBackend {
                handles: ctx.entities::<HandleEntity, _>(),
                directories: ctx.entities::<BadaDirectoryEntity, _>(),
                key_states,
                entry_limit: registrar_cfg.directory_entry_limit,
            };
            RegistrarWorker::new(registrar_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>()))
        .actor_with(move |ctx| {
            let allowlists =
                HostedDirectoryAllowlists::new(ctx.entities::<BadaDirectoryEntity, _>());
            let ownership = FailSafeOwnershipResolver {
                controllers: device_controllers,
                allowlists,
            };
            let backend = MailboxBackend {
                owners: ownership,
                queue: relay_queue,
                wakes: LocalSilentWakeAnnouncer,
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
        })
        .actor_with(move |ctx| {
            let backend = WatcherBackend::new(ctx.entities::<DuplicityEntity, _>());
            WatcherWorker::new(watcher_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()))
        .start()
        .await;
    let app = match app {
        Ok(app) => app,
        Err(err) => {
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };

    let witness_ingress = app.actor::<WitnessIngress, _>();
    let registrar_ingress = app.actor::<RegistrarIngress, _>();
    let watcher_ingress = app.actor::<WatcherIngress, _>();
    let mailboxes = app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>();
    let escrow_sweeper = EscrowSweeperHandle::new(app.actor::<PeriodicEscrowSweeper, _>());
    let kel_logs = app.entities::<KelEntity, _>();
    let handles = app.entities::<HandleEntity, _>();
    let directories = app.entities::<BadaDirectoryEntity, _>();
    let duplicities = app.entities::<DuplicityEntity, _>();

    let stop_handle = app.stop_handle();
    let stopped = Box::pin(app.stopped());

    Ok(LocalPostgresHubNode {
        app: PgAppLifecycle {
            stop_handle,
            stopped: StopWatch::Running(stopped),
            shutdown: move || app.shutdown(),
        },
        durability,
        witness_ingress,
        registrar_ingress,
        watcher_ingress,
        mailboxes,
        escrow_sweeper,
        kel_logs,
        handles,
        directories,
        duplicities,
    })
}

/// Start a meshed multi-role `selo-node` hub over an already-migrated PostgreSQL `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, mesh startup, actor exposure,
/// or topic publisher creation fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four meshed Postgres hub roles"
)]
pub async fn start_meshed_postgres_hub<Id, Signer, Controllers>(
    pool: PgPool,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<MeshedPostgresHubNode<impl HubLifecycle, Id>, PostgresHubStartupError>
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
    let durability = PostgresNodeDurability::from_pool(pool).await?;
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
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let escrow_for_sweeper = escrow.clone();

    let base_app = App::new().identity(identity);
    let base_app = match config.routing {
        RoutingMode::DirectOnly => base_app,
        RoutingMode::ForwardingEnabled => base_app.enable_forwarding(),
    };

    let app = base_app
        .store(store_config)
        .actor(kel_host)
        .actor(handle_host)
        .actor(directory_host)
        .actor(duplicity_host)
        .actor(TopicPublisherSlot::<WitnessReceipted, Id>::default().stop_on_shutdown())
        .actor(TopicPublisherSlot::<RelayWakeSignal, Id>::default().stop_on_shutdown())
        .actor_with(move |ctx| {
            let logs = ctx.entities::<KelEntity, _>();
            let announcer = DeferredReceiptAnnouncer::new(ctx.actor::<ReceiptTopicSlot<Id>, _>());
            let service =
                compose_witness_service(logs, signer, receipts, escrow, announcer, &witness_cfg);
            WitnessActor::new(witness_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || service.clone())
        })
        .actor_with(move |ctx| {
            let reader = KelReadHandle::new(ctx.entities::<KelEntity, _>(), witness_aid_for_query);
            let query_service = WitnessKelQuery::new(reader);
            WitnessQueryWorker::new(config.witness.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || query_service.clone())
        })
        .actor_with(move |_ctx| {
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
                ctx.entities::<KelEntity, _>(),
                witness_aid_for_registrar,
            ));
            let backend = RegistrarBackend {
                handles: ctx.entities::<HandleEntity, _>(),
                directories: ctx.entities::<BadaDirectoryEntity, _>(),
                key_states,
                entry_limit: registrar_cfg.directory_entry_limit,
            };
            RegistrarWorker::new(registrar_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| {
            RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>()).expose()
        })
        .actor_with(move |ctx| {
            let allowlists =
                HostedDirectoryAllowlists::new(ctx.entities::<BadaDirectoryEntity, _>());
            let ownership = FailSafeOwnershipResolver {
                controllers: device_controllers,
                allowlists,
            };
            let announcer = DeferredWakeAnnouncer::new(ctx.actor::<WakeTopicSlot<Id>, _>());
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
            let backend = WatcherBackend::new(ctx.entities::<DuplicityEntity, _>());
            WatcherWorker::new(watcher_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| {
            WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()).expose()
        })
        .start()
        .await;
    let app = match app {
        Ok(app) => app,
        Err(err) => {
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };

    let topic_setup = async {
        let gated = TopicPublisherConfig::standard().with_subscriber_gate(
            TopicSubscriberGate::verified_with_replay(TopicReplayCapacity::STANDARD),
        );
        let receipt_actor = ActorName::try_from(Box::<str>::from("selo-witness-receipted"))
            .map_err(PostgresHubStartupError::ActorName)?;
        let wake_actor = ActorName::try_from(Box::<str>::from("selo-relay-wake"))
            .map_err(PostgresHubStartupError::ActorName)?;
        let receipt_topic = TopicName::try_from(SeloTopic::WitnessReceipted)?;
        let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;

        let receipt_publisher = Arc::new(
            app.topic_publisher::<WitnessIngress, WitnessReceipted, _>(
                receipt_topic,
                gated.clone().with_actor_name(receipt_actor),
            )
            .await
            .map_err(|err| PostgresHubStartupError::TopicPublisher {
                reason: err.to_string(),
            })?,
        );
        let wake_publisher = Arc::new(
            app.topic_publisher::<WakeTopicSlot<Id>, RelayWakeSignal, _>(
                wake_topic,
                gated.with_actor_name(wake_actor),
            )
            .await
            .map_err(|err| PostgresHubStartupError::TopicPublisher {
                reason: err.to_string(),
            })?,
        );

        let receipt_slot = TopicSlotHandle::new(app.actor::<ReceiptTopicSlot<Id>, _>());
        let wake_slot = TopicSlotHandle::new(app.actor::<WakeTopicSlot<Id>, _>());
        receipt_slot.attach(Arc::clone(&receipt_publisher)).await?;
        if let Err(err) = wake_slot.attach(Arc::clone(&wake_publisher)).await {
            let _ = receipt_slot.detach().await;
            return Err(PostgresHubStartupError::TopicSlot(err));
        }
        Ok::<_, PostgresHubStartupError>((
            receipt_slot,
            wake_slot,
            receipt_publisher,
            wake_publisher,
        ))
    }
    .await;

    let (receipt_slot, wake_slot, receipt_publisher, wake_publisher) = match topic_setup {
        Ok(handles) => handles,
        Err(err) => {
            let _ = app.shutdown().await;
            durability.close().await;
            return Err(err);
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
    let stop_handle = app.stop_handle();
    let stopped = Box::pin(app.stopped());

    Ok(MeshedPostgresHubNode {
        app: PgAppLifecycle {
            stop_handle,
            stopped: StopWatch::Running(stopped),
            shutdown: move || app.shutdown(),
        },
        durability,
        witness_ingress,
        registrar_ingress,
        watcher_ingress,
        mailboxes,
        escrow_sweeper,
        kel_logs,
        duplicities,
        mesh_control,
        receipt_slot,
        wake_slot,
        receipt_publisher,
        wake_publisher,
    })
}
