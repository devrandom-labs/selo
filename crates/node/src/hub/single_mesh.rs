//! Meshed multi-role `selo-node` hub reading its own hosted key event logs, over whichever
//! durable storage it is given.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use bombay::actors::external::Service;
use bombay::durable::{AggregateHosting, BackendSnapshots, Entities};
use bombay::ports::identity::TopicName;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, MethodCalls, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use bombay::remote::{ConfiguredIdentity, MeshControl, MeshIdentity, TopicPublisher};
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DeviceMailboxActor, DuplicityEntity,
    ExnExternalSenderVerifier, FailSafeOwnershipResolver, HandleEntity, HostedDirectoryAllowlists,
    HostedWitnessKels, IssuerTelQuotaEntity, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, MeshPrincipalEvictor, OAuthGrantBackend,
    OAuthGrantIngress, OAuthGrantSweepActor, OAuthGrantWorker, RegistrarBackend, RegistrarIngress,
    RegistrarWorker, ResolveDeviceController, SeloTopicOutboxTransport, StoreFault,
    TelRegistryBackend, TelRegistryEntity, TelRegistryIngress, TelRegistryWorker,
    TopicReceiptAnnouncer, TopicRegistrarCutAnnouncer, TopicWakeAnnouncer, VerifiedDeviceEvictor,
    WatcherBackend, WatcherIngress, WatcherWorker, WitnessActor, WitnessIngress, WitnessKelQuery,
    WitnessQueryWorker, WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner,
    WitnessSyncCoordinator,
};
use selo_bombay::{
    RegistrarCutNotice, RelayWakeSignal, SeloTopic, TelRevokedNotice, WitnessReceipted,
};
use selo_core::DeviceNodeAid;

use super::durability::{HubDurability, HubGraphFault};
use super::meshed::DirectoryHandles;
use super::{HubNodeConfig, HubStartupError, RoutingMode, boxed_startup, gated_topic_config};
use crate::external_replay_sweep::ExternalReplaySweepActor;
use crate::storage::{
    NodeDurability, bada_directory_hosting, credential_status_hosting, duplicity_hosting,
    handle_hosting, kel_hosting, tel_quota_hosting, tel_registry_hosting,
};
use crate::witness::{EscrowSweepActor, EscrowSweeperHandle, compose_witness_service};

/// Running meshed multi-role `selo-node` hub over `Durability`, joined to a live mTLS Zenoh
/// deployment.
pub struct MeshedHub<Id: MeshIdentity + 'static, Durability: HubDurability> {
    pub(super) lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    pub(super) durability: Durability,
    pub(super) services: MeshedServices<Id, Durability>,
    /// Present when the hub was started with live directory wiring.
    pub(super) directory: Option<DirectoryHandles<Id>>,
}

/// The meshed hub over `Durability::SyncAll` Fjall.
pub type MeshedHubNode<Id> = MeshedHub<Id, NodeDurability>;

/// What a meshed hub serves, as its application registered it.
pub(super) struct MeshedServices<Id: MeshIdentity + 'static, Durability: HubDurability> {
    pub(super) witness_ingress: ActorRef<WitnessIngress>,
    pub(super) registrar_ingress: ActorRef<RegistrarIngress>,
    pub(super) watcher_ingress: ActorRef<WatcherIngress>,
    pub(super) tel_registry_ingress: ActorRef<TelRegistryIngress>,
    pub(super) oauth_grant_ingress: ActorRef<OAuthGrantIngress>,
    pub(super) witness_sync: WitnessSyncCoordinator<Durability::Events, MeshPrincipalEvictor<Id>>,
    pub(super) mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    pub(super) escrow_sweeper: EscrowSweeperHandle<Durability::Escrow>,
    pub(super) kel_logs:
        Entities<KelEntity, Durability::Events, KelCborCodec, Infallible, BackendSnapshots>,
    pub(super) duplicities: Entities<DuplicityEntity, Durability::Events, KelCborCodec>,
    pub(super) mesh_control: MeshControl<Id>,
    pub(super) receipt_publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
    pub(super) wake_publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
}

impl<Id: MeshIdentity + 'static, Durability: HubDurability> MeshedHub<Id, Durability> {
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
        &self.services.witness_ingress
    }

    /// Local reference to the exposed [`RegistrarIngress`] actor.
    #[must_use]
    pub const fn registrar_ingress(&self) -> &ActorRef<RegistrarIngress> {
        &self.services.registrar_ingress
    }

    /// Local reference to the [`WatcherIngress`] actor.
    #[must_use]
    pub const fn watcher_ingress(&self) -> &ActorRef<WatcherIngress> {
        &self.services.watcher_ingress
    }

    /// Live verified-signature duplicity comparator + permanent mesh evictor wired to this hub.
    #[must_use]
    pub const fn witness_sync(
        &self,
    ) -> &WitnessSyncCoordinator<Durability::Events, MeshPrincipalEvictor<Id>> {
        &self.services.witness_sync
    }

    /// Local reference to the exposed transaction event log ingress actor.
    #[must_use]
    pub const fn tel_registry_ingress(&self) -> &ActorRef<TelRegistryIngress> {
        &self.services.tel_registry_ingress
    }

    /// Local reference to the exposed OAuth grant record ingress actor.
    #[must_use]
    pub const fn oauth_grant_ingress(&self) -> &ActorRef<OAuthGrantIngress> {
        &self.services.oauth_grant_ingress
    }

    /// Keyed per-device [`DeviceMailboxActor`] virtual actors exposed on `selo.relay`.
    #[must_use]
    pub const fn mailboxes(&self) -> &VirtualActors<DeviceMailboxActor, DeviceNodeAid> {
        &self.services.mailboxes
    }

    /// Periodic escrow TTL sweeper handle (`Sharp Edge #3`).
    #[must_use]
    pub const fn escrow_sweeper(&self) -> &EscrowSweeperHandle<Durability::Escrow> {
        &self.services.escrow_sweeper
    }

    /// Hosted snapshotted [`KelEntity`] aggregates.
    #[must_use]
    pub const fn kel_logs(
        &self,
    ) -> &Entities<KelEntity, Durability::Events, KelCborCodec, Infallible, BackendSnapshots> {
        &self.services.kel_logs
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(
        &self,
    ) -> &Entities<DuplicityEntity, Durability::Events, KelCborCodec> {
        &self.services.duplicities
    }

    /// Runtime mesh control handle for principal eviction (`MeshPrincipalEvictor`).
    #[must_use]
    pub const fn mesh_control(&self) -> &MeshControl<Id> {
        &self.services.mesh_control
    }

    /// Live `selo/witness/receipted` topic publisher.
    #[must_use]
    pub const fn receipt_publisher(&self) -> &Arc<TopicPublisher<WitnessReceipted, Id>> {
        &self.services.receipt_publisher
    }

    /// Live `selo/relay/wake` topic publisher.
    #[must_use]
    pub const fn wake_publisher(&self) -> &Arc<TopicPublisher<RelayWakeSignal, Id>> {
        &self.services.wake_publisher
    }

    /// Companion side tables (receipts, escrow, relay mailboxes, OAuth grant records).
    #[must_use]
    pub fn side_tables(&self) -> &Durability::SideTables {
        self.durability.side_tables()
    }

    /// Withdraw topics, shut down the mesh and every actor, and close the storage.
    ///
    /// # Errors
    /// Returns the storage's shutdown fault if actor/mesh retirement or closing the storage
    /// fails.
    pub async fn shutdown(self) -> Result<(), Durability::ShutdownFault> {
        let Self {
            lifecycle,
            durability,
            services,
            directory,
        } = self;
        drop(directory);
        drop(services);
        let stopped = lifecycle.shutdown().await;
        durability.close_after(stopped).await
    }
}

/// Start a meshed multi-role `selo-node` hub backed by Fjall (`Durability::SyncAll`)
/// under `data_dir`, using declarative Bombay Wave 4 `App::topic_publisher`,
/// `App::start_unexposed()` -> `expose_mesh()`, and `AppLifecycle`.
///
/// # Errors
/// Returns [`HubStartupError`] if storage opening, mesh session startup, actor exposure,
/// or topic publisher creation fails.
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
    let durability = NodeDurability::open(data_dir).await?;
    let started = boxed_startup(|| {
        start_meshed_over(durability, config, identity, signer, device_controllers)
    })
    .await;
    Ok(started?)
}

/// Start a meshed multi-role hub over the opened `durability`, which is closed again if the
/// hub does not start.
///
/// # Errors
/// Returns [`HubGraphFault`] if family or topic configuration, mesh session startup or actor
/// exposure fails.
pub(crate) async fn start_meshed_over<Id, Durability, Signer, Controllers>(
    durability: Durability,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<MeshedHub<Id, Durability>, HubGraphFault>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    Signer: WitnessSigner + Clone + Sync + 'static,
    Controllers: Service<ResolveDeviceController, StoreFault> + Clone + Sync + 'static,
{
    let started = boxed_startup(|| {
        start_meshed_app(&durability, config, identity, signer, device_controllers)
    })
    .await;
    match started {
        Ok(StartedMeshed {
            lifecycle,
            services,
        }) => Ok(MeshedHub {
            lifecycle,
            durability,
            services,
            directory: None,
        }),
        Err(fault) => {
            durability.abandon().await;
            Err(fault)
        }
    }
}

/// A started meshed application, and what it serves.
struct StartedMeshed<Id: MeshIdentity + 'static, Durability: HubDurability> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    services: MeshedServices<Id, Durability>,
}

#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for every meshed hub role"
)]
async fn start_meshed_app<Id, Durability, Signer, Controllers>(
    durability: &Durability,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<StartedMeshed<Id, Durability>, HubGraphFault>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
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
    let quota_host = tel_quota_hosting(config.gateway.idle_passivate_after)?;
    let cred_host = credential_status_hosting(config.gateway.idle_passivate_after)?;
    let tel_host = tel_registry_hosting(config.gateway.idle_passivate_after)?;
    let receipt_topic = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    let receipt_cfg = gated_topic_config("selo-witness-receipted")?;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let wake_cfg = gated_topic_config("selo-relay-wake")?;
    let cut_topic = TopicName::try_from(SeloTopic::RegistrarCut)?;
    let cut_cfg = gated_topic_config("selo-registrar-cut")?;
    let revoked_topic = TopicName::try_from(SeloTopic::TelRevoked)?;
    let revoked_cfg = gated_topic_config("selo-tel-revoked")?;
    let store_config = durability.store_config();

    let receipts = durability.receipts();
    let receipts_for_query = receipts.clone();
    let receipts_for_senders = receipts.clone();
    let receipts_for_issuers = receipts.clone();
    let escrow = durability.escrow(config.witness.escrow_limits);
    let escrow_for_sweeper = escrow.clone();
    let relay_queue = durability.relay(config.relay.quota_policy);
    let relay_for_sweeper = relay_queue.clone();
    let grants = durability.oauth_grants(config.gateway.oauth_limits);
    let grants_for_sweeper = grants.clone();
    let tel_events = durability.event_store();
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let witness_aid_for_registrar = config.witness.witness_aid.clone();
    let witness_aid_for_senders = config.witness.witness_aid.clone();
    let witness_aid_for_issuers = config.witness.witness_aid.clone();
    let device_controllers_for_revocation = device_controllers.clone();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let custody_watch = config.witness.custody_watch.clone();
    let gateway_cfg = config.gateway.clone();
    let gateways_for_oauth = config.gateway.gateway_aids.clone();
    let gateways_for_mailboxes = Arc::new(config.gateway.gateway_aids.clone());

    let base_app = App::new().identity(identity);
    let base_app = match config.routing {
        RoutingMode::DirectOnly => base_app,
        RoutingMode::ForwardingEnabled => base_app.enable_forwarding(),
    };

    let prepared = boxed_startup(|| {
        base_app
            .store(store_config)
            .topic_publisher::<WitnessReceipted>(receipt_topic, receipt_cfg)
            .topic_publisher::<RelayWakeSignal>(wake_topic, wake_cfg)
            .topic_publisher::<RegistrarCutNotice>(cut_topic, cut_cfg)
            .topic_publisher::<TelRevokedNotice>(revoked_topic, revoked_cfg)
            .actor(kel_host)
            .actor(handle_host)
            .actor(directory_host)
            .actor(duplicity_host)
            .actor(quota_host)
            .actor_with(|ctx| {
                AggregateHosting::with_outbox_target(
                    cred_host,
                    SeloTopicOutboxTransport::new(ctx.topic_publisher::<TelRevokedNotice, _>()),
                )
            })
            .actor_with(|ctx| {
                AggregateHosting::with_outbox_target(
                    tel_host,
                    SeloTopicOutboxTransport::new(ctx.topic_publisher::<TelRevokedNotice, _>()),
                )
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
                ))
                .with_cut_announcer(TopicRegistrarCutAnnouncer::new(
                    ctx.topic_publisher::<RegistrarCutNotice, _>(),
                ));
                RegistrarWorker::new(registrar_cfg.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(move |ctx| {
                let allowlists = HostedDirectoryAllowlists::new(
                    ctx.entities_read_only::<BadaDirectoryEntity, _>(),
                );
                let ownership = FailSafeOwnershipResolver {
                    controllers: device_controllers,
                    allowlists,
                };
                let announcer =
                    TopicWakeAnnouncer::new(ctx.topic_publisher::<RelayWakeSignal, _>());
                let senders = ExnExternalSenderVerifier {
                    directory_kels: HostedWitnessKels::new(
                        KelReadHandle::new(
                            ctx.entities_read_only::<KelEntity, _>(),
                            witness_aid_for_senders,
                        ),
                        receipts_for_senders,
                    ),
                    gateway_aids: gateway_cfg.gateway_aids,
                    min_external_sender_witnesses: gateway_cfg.min_external_sender_witnesses,
                    max_past_age_s: gateway_cfg.max_exn_past_age_s,
                    max_future_drift_s: gateway_cfg.max_exn_future_drift_s,
                    clock: config.witness.clock,
                };
                let backend = MailboxBackend {
                    owners: ownership,
                    queue: relay_queue,
                    wakes: announcer,
                }
                .with_external(senders);
                MailboxWorker::new(relay_cfg.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(move |ctx| {
                let worker = ctx.actor::<StopOnShutdown<MailboxWorker>, _>();
                VirtualActorsSpec::<DeviceMailboxActor, DeviceNodeAid, _>::with_factory(
                    relay_cfg.virtual_actor_policy,
                    move |_key: &DeviceNodeAid| {
                        DeviceMailboxActor::new(worker.clone())
                            .with_gateway_aids(Arc::clone(&gateways_for_mailboxes))
                    },
                )
                .expose_keyed()
            })
            .actor_with(move |ctx| {
                let backend = TelRegistryBackend {
                    quotas: ctx.entities::<IssuerTelQuotaEntity, _>(),
                    credentials: ctx.entities::<CredentialStatusEntity, _>(),
                    registries: ctx.entities::<TelRegistryEntity, _>(),
                    events: tel_events,
                    key_states: HostedWitnessKels::new(
                        KelReadHandle::new(
                            ctx.entities_read_only::<KelEntity, _>(),
                            witness_aid_for_issuers,
                        ),
                        receipts_for_issuers,
                    ),
                    max_registries_per_issuer: config.gateway.max_registries_per_issuer,
                };
                TelRegistryWorker::new(config.gateway.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor({
                let backend = OAuthGrantBackend::new(grants, config.witness.clock);
                OAuthGrantWorker::new(config.gateway.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(move |ctx| {
                let backend = WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
                WatcherWorker::new(watcher_cfg.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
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
            .actor_with(|ctx| {
                RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>())
                    .supervise()
                    .expose()
            })
            .actor_with(|ctx| {
                TelRegistryIngress::new(ctx.actor::<StopOnShutdown<TelRegistryWorker>, _>())
                    .supervise()
                    .expose()
            })
            .actor_with(move |ctx| {
                OAuthGrantIngress::new(
                    ctx.actor::<StopOnShutdown<OAuthGrantWorker>, _>(),
                    gateways_for_oauth,
                )
                .supervise()
                .expose()
            })
            .actor(
                OAuthGrantSweepActor::periodic(
                    config.witness.clock,
                    config.gateway.oauth_sweep_interval,
                    grants_for_sweeper,
                )
                .supervise(),
            )
            .actor(
                ExternalReplaySweepActor::periodic(
                    config.witness.clock,
                    config.gateway.external_replay_sweep_interval,
                    relay_for_sweeper,
                )
                .supervise(),
            )
            .actor_with(|ctx| {
                WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()).supervise()
            })
            .start_unexposed()
    })
    .await?;
    let app = prepared.expose_mesh().await?;

    let duplicities = app.entities::<DuplicityEntity, _>();
    let mesh_control = app.mesh_control();
    let services = MeshedServices {
        witness_ingress: app.actor::<WitnessIngress, _>(),
        registrar_ingress: app.actor::<RegistrarIngress, _>(),
        watcher_ingress: app.actor::<WatcherIngress, _>(),
        tel_registry_ingress: app.actor::<TelRegistryIngress, _>(),
        oauth_grant_ingress: app.actor::<OAuthGrantIngress, _>(),
        witness_sync: WitnessSyncCoordinator {
            duplicity: duplicities.clone(),
            evictor: MeshPrincipalEvictor::new(mesh_control.clone()),
        },
        mailboxes: app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>(),
        escrow_sweeper: EscrowSweeperHandle::new(
            app.actor::<EscrowSweepActor<Durability::Escrow>, _>(),
        ),
        kel_logs: app.entities::<KelEntity, _>(),
        duplicities,
        mesh_control,
        receipt_publisher: app.registered_topic_publisher::<WitnessReceipted, _>(),
        wake_publisher: app.registered_topic_publisher::<RelayWakeSignal, _>(),
    };
    Ok(StartedMeshed {
        lifecycle: app.into_lifecycle(),
        services,
    })
}
