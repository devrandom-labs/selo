//! Multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL side tables
//! (`selo.*`), preserving the exact pure-Bombay actor graph, declarative Wave 4 topic
//! publishers, `AppLifecycle`, and
//! [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`] contract as the Fjall hub.

use std::convert::Infallible;
use std::sync::Arc;

use bombay::actors::external::Service;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::ports::identity::{ActorName, ConcreteSegmentError, IdentityNameError, TopicName};
use bombay::ports::topic::TopicPublisherConfig;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, ShutdownError, StartupError, StopHandle, StopOnShutdown,
    VirtualActors, VirtualActorsSpec,
};
use bombay::remote::{
    ConfiguredIdentity, MeshControl, MeshIdentity, RemoteActor, TopicPublisher,
    TopicReplayCapacity, TopicSubscriberGate,
};
use mnesis_postgres::PostgresStore;
use selo_actors::{
    BadaDirectoryEntity, DeviceMailboxActor, DuplicityEntity, FailSafeOwnershipResolver,
    HandleEntity, HostedDirectoryAllowlists, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, MeshPrincipalEvictor, RegistrarBackend,
    RegistrarIngress, RegistrarWorker, ResolveDeviceController, StoreFault, TopicReceiptAnnouncer,
    TopicWakeAnnouncer, VerifiedDeviceEvictor, WatcherBackend, WatcherIngress, WatcherWorker,
    WitnessActor, WitnessIngress, WitnessKelQuery, WitnessQueryWorker, WitnessReceiptQuery,
    WitnessReceiptsScope, WitnessSigner, WitnessSyncCoordinator,
};
use selo_bombay::{RelayWakeSignal, SeloTopic, WitnessReceipted};
use selo_core::DeviceNodeAid;
use sqlx::PgPool;

use super::{PostgresNodeDurability, PostgresSideTables, PostgresStorageFault};
use crate::hub::{HubNodeConfig, RoutingMode};
use crate::relay::LocalSilentWakeAnnouncer;
use crate::storage::{
    NodeStorageFault, bada_directory_hosting, duplicity_hosting, handle_hosting, kel_hosting,
};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, LocalSilentReceiptAnnouncer, PeriodicEscrowSweeper,
    compose_witness_service,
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
}

/// Failure shutting down a PostgreSQL-backed `selo-node` hub.
#[derive(Debug, thiserror::Error)]
pub enum PostgresHubShutdownError {
    /// Bombay actor/mesh shutdown failed.
    #[error("Bombay application shutdown failed: {0}")]
    App(#[from] ShutdownError),
}

fn gated_topic_config(actor_name: &str) -> Result<TopicPublisherConfig, PostgresHubStartupError> {
    let name = ActorName::try_from(Box::<str>::from(actor_name))
        .map_err(PostgresHubStartupError::ActorName)?;
    Ok(TopicPublisherConfig::standard()
        .with_subscriber_gate(TopicSubscriberGate::verified_with_replay(
            TopicReplayCapacity::STANDARD,
        ))
        .with_actor_name(name))
}

/// Running local (non-meshed) multi-role `selo-node` hub backed by `mnesis-postgres`
/// and PostgreSQL side tables (`selo.*`).
pub struct LocalPostgresHubNode {
    lifecycle: AppLifecycle<()>,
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

impl LocalPostgresHubNode {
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

    /// Witness ingress actor (`submit` + read-only `query_kel_range`).
    #[must_use]
    pub const fn witness_ingress(&self) -> &ActorRef<WitnessIngress> {
        &self.witness_ingress
    }

    /// Registrar ingress actor (`claim_handle`, `publish_directory`, `resolve_handle`,
    /// `resolve_trusted_senders`, `device_standing`).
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
            lifecycle,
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
        let app_result = lifecycle.shutdown().await;
        durability.close().await;
        app_result?;
        Ok(())
    }
}

/// Running meshed multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL
/// side tables (`selo.*`).
pub struct MeshedPostgresHubNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: PostgresNodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    witness_sync: WitnessSyncCoordinator<PostgresStore, MeshPrincipalEvictor<Id>>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, PostgresStore, KelCborCodec, Infallible, BackendSnapshots>,
    duplicities: Entities<DuplicityEntity, PostgresStore, KelCborCodec>,
    mesh_control: MeshControl<Id>,
    receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
    wake_publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
}

impl<Id: MeshIdentity + 'static> MeshedPostgresHubNode<Id> {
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

    /// Live verified-signature duplicity comparator + permanent mesh evictor.
    #[must_use]
    pub const fn witness_sync(
        &self,
    ) -> &WitnessSyncCoordinator<PostgresStore, MeshPrincipalEvictor<Id>> {
        &self.witness_sync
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
        } = self;
        drop(receipt_publisher);
        drop(wake_publisher);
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
        durability.close().await;
        app_result?;
        Ok(())
    }
}

/// Start a local (non-meshed) multi-role `selo-node` hub backed by `mnesis-postgres` and
/// PostgreSQL side tables over an already-migrated `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, family configuration, or
/// Bombay startup fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four local PostgreSQL hub roles"
)]
pub async fn start_local_postgres_hub<Signer, Controllers>(
    pool: PgPool,
    config: HubNodeConfig,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<LocalPostgresHubNode, PostgresHubStartupError>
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
            );
            RegistrarWorker::new(registrar_cfg.in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || backend.clone())
        })
        .actor_with(|ctx| RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>()))
        .actor_with(move |ctx| {
            let allowlists =
                HostedDirectoryAllowlists::new(ctx.entities_read_only::<BadaDirectoryEntity, _>());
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
            let backend = WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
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

    Ok(LocalPostgresHubNode {
        lifecycle: app.into_lifecycle(),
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

/// Start a meshed multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL
/// side tables over an already-migrated `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, mesh session startup, actor
/// exposure, or topic publisher creation fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four meshed PostgreSQL hub roles"
)]
pub async fn start_meshed_postgres_hub<Id, Signer, Controllers>(
    pool: PgPool,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<MeshedPostgresHubNode<Id>, PostgresHubStartupError>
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
                compose_witness_service(logs, signer, receipts, escrow, announcer, &witness_cfg);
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
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };
    let app = match prepared.expose_mesh().await {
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
    let duplicities = app.entities::<DuplicityEntity, _>();
    let mesh_control = app.mesh_control();
    let witness_sync = WitnessSyncCoordinator {
        duplicity: duplicities.clone(),
        evictor: MeshPrincipalEvictor::new(mesh_control.clone()),
    };
    let receipt_publisher = app.registered_topic_publisher::<WitnessReceipted, _>();
    let wake_publisher = app.registered_topic_publisher::<RelayWakeSignal, _>();

    Ok(MeshedPostgresHubNode {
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
    })
}
