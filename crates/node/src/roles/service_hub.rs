//! The service hub (`--role registrar,relay` / `registrar,relay,router`): registrar, relay,
//! transaction event logs, OAuth grant records, and mail from senders outside the mesh, all
//! resolved against the live witness pool.

use std::path::Path;
use std::sync::Arc;

use bombay::MailboxCapacity;
use bombay::durable::AggregateHosting;
use bombay::ports::identity::TopicName;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, MethodCalls, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use bombay::remote::{ConfiguredIdentity, MeshControl, MeshIdentity, TopicPublisher};
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DeviceMailboxActor, ExnExternalSenderVerifier,
    FailSafeOwnershipResolver, HandleEntity, HostedDirectoryAllowlists, IssuerTelQuotaEntity,
    MailboxBackend, MailboxWorker, OAuthGrantBackend, OAuthGrantIngress, OAuthGrantSweepActor,
    OAuthGrantWorker, RegistrarBackend, RegistrarIngress, RegistrarWorker,
    SeloTopicOutboxTransport, TelRegistryBackend, TelRegistryEntity, TelRegistryIngress,
    TelRegistryWorker, TopicRegistrarCutAnnouncer, TopicWakeAnnouncer, WitnessClock,
    WitnessIngress, WitnessPoolClient, system_clock,
};
use selo_bombay::{RegistrarCutNotice, RelayWakeSignal, SeloTopic, TelRevokedNotice};
use selo_core::{ControllerAid, DeviceNodeAid};

use super::{RoleDirectoryWiring, UNKNOWN_HINT_IN_FLIGHT};
use crate::external_replay_sweep::ExternalReplaySweepActor;
use crate::hub::{
    GatewayServicesConfig, HubShutdownError, HubStartupError, RoutingMode, WitnessPoolKels,
    boxed_startup, combine_shutdown_results, gated_topic_config,
};
use crate::mesh_directory::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectoryRefresherHandle,
    DirectorySyncWorker, LiveDeviceControllers, MeshDirectoryActor, MeshDirectoryHandle,
    MeshDirectoryWriter, QuorumRegistrarKeyStates, UnknownAidHintActor,
    reconcile_bada_withdrawals_on_startup,
};
use crate::registrar::RegistrarRoleConfig;
use crate::relay::RelayRoleConfig;
use crate::storage::{
    NodeDurability, bada_directory_hosting, credential_status_hosting, handle_hosting,
    tel_quota_hosting, tel_registry_hosting,
};

/// Configuration for a service hub (`--role registrar,relay` or `--role registrar,relay,router`).
#[derive(Clone, Debug)]
pub struct ServiceHubConfig {
    /// Registrar role parameters.
    pub registrar: RegistrarRoleConfig,
    /// Relay role parameters.
    pub relay: RelayRoleConfig,
    /// Gateway forwarding mode.
    pub routing: RoutingMode,
    /// Transaction event logs, OAuth grant records and external mail served to gateways.
    pub gateway: GatewayServicesConfig,
    /// Wall-clock reader stamping OAuth grants, external `exn` windows and their sweeps.
    pub clock: WitnessClock,
}

impl ServiceHubConfig {
    /// Standard defaults for a service hub forwarding as `routing` says, serving no gateway.
    #[must_use]
    pub fn standard(routing: RoutingMode) -> Self {
        Self {
            registrar: RegistrarRoleConfig::standard(),
            relay: RelayRoleConfig::standard(),
            routing,
            gateway: GatewayServicesConfig::standard(),
            clock: system_clock,
        }
    }
}

/// Running service hub (`--role registrar,relay` or `--role registrar,relay,router`).
pub struct MeshedServiceHubNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    durability: NodeDurability,
    registrar_ingress: ActorRef<RegistrarIngress>,
    tel_registry_ingress: ActorRef<TelRegistryIngress>,
    oauth_grant_ingress: ActorRef<OAuthGrantIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    directory_handle: MeshDirectoryHandle,
    directory_refresher: DirectoryRefresherHandle<Id>,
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

    /// Exposed [`TelRegistryIngress`] actor.
    #[must_use]
    pub const fn tel_registry_ingress(&self) -> &ActorRef<TelRegistryIngress> {
        &self.tel_registry_ingress
    }

    /// Exposed [`OAuthGrantIngress`] actor.
    #[must_use]
    pub const fn oauth_grant_ingress(&self) -> &ActorRef<OAuthGrantIngress> {
        &self.oauth_grant_ingress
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
    pub const fn directory_refresher(&self) -> &DirectoryRefresherHandle<Id> {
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
            tel_registry_ingress,
            oauth_grant_ingress,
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
        drop(tel_registry_ingress);
        drop(oauth_grant_ingress);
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
/// Runs full startup BADA withdrawal reconciliation over the streams
/// `StreamLister::list_streams()` names while the mesh is still unexposed (`App::start_unexposed()`), then exposes routes atomically via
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
    let quota_host = tel_quota_hosting(config.gateway.idle_passivate_after)?;
    let credential_host = credential_status_hosting(config.gateway.idle_passivate_after)?;
    let tel_registry_host = tel_registry_hosting(config.gateway.idle_passivate_after)?;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let wake_cfg = gated_topic_config("selo-relay-wake")?;
    let revoked_topic = TopicName::try_from(SeloTopic::TelRevoked)?;
    let revoked_cfg = gated_topic_config("selo-tel-revoked")?;
    let cut_topic = TopicName::try_from(SeloTopic::RegistrarCut)?;
    let cut_cfg = gated_topic_config("selo-registrar-cut")?;

    let durability = NodeDurability::open(data_dir).await?;
    let store_config = durability.store_config();

    let relay_queue = durability.side_tables().relay(config.relay.quota_policy);
    let dir_store = durability.side_tables().mesh_directory();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let tel_events = durability.event_store();
    let oauth_store = durability
        .side_tables()
        .oauth_grants(config.gateway.oauth_limits);
    let oauth_for_sweeper = oauth_store.clone();
    let relay_for_sweeper = relay_queue.clone();
    let gateway_cfg = config.gateway.clone();
    let gateways_for_oauth = config.gateway.gateway_aids.clone();
    let gateways_for_mailboxes = Arc::new(config.gateway.gateway_aids.clone());
    let clock = config.clock;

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
    let peers_for_tel = witness_peers.clone();
    let peers_for_senders = witness_peers.clone();
    let refresh_interval = directory.refresh_interval;

    let prepared = boxed_startup(|| {
        base_app
            .store(store_config)
            .topic_publisher::<RelayWakeSignal>(wake_topic, wake_cfg)
            .topic_publisher::<TelRevokedNotice>(revoked_topic, revoked_cfg)
            .topic_publisher::<RegistrarCutNotice>(cut_topic, cut_cfg)
            .actor(handle_host)
            .actor(directory_host)
            .actor(quota_host)
            .actor_with(|ctx| {
                AggregateHosting::with_outbox_target(
                    credential_host,
                    SeloTopicOutboxTransport::new(ctx.topic_publisher::<TelRevokedNotice, _>()),
                )
            })
            .actor_with(|ctx| {
                AggregateHosting::with_outbox_target(
                    tel_registry_host,
                    SeloTopicOutboxTransport::new(ctx.topic_publisher::<TelRevokedNotice, _>()),
                )
            })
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
                .with_revocations(revocations)
                .with_cut_announcer(TopicRegistrarCutAnnouncer::new(
                    ctx.topic_publisher::<RegistrarCutNotice, _>(),
                ));
                RegistrarWorker::new(registrar_cfg.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(|ctx| {
                RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>())
                    .supervise()
                    .expose()
            })
            .actor_with(move |ctx| {
                let allowlists = HostedDirectoryAllowlists::new(
                    ctx.entities_read_only::<BadaDirectoryEntity, _>(),
                );
                let ownership = FailSafeOwnershipResolver {
                    controllers: LiveDeviceControllers::new(rx_for_relay),
                    allowlists,
                };
                let announcer =
                    TopicWakeAnnouncer::new(ctx.topic_publisher::<RelayWakeSignal, _>());
                let remotes = peers_for_senders
                    .iter()
                    .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                    .collect();
                let senders = ExnExternalSenderVerifier {
                    directory_kels: WitnessPoolKels::new(WitnessPoolClient::new(
                        remotes, min_quorum,
                    )),
                    gateway_aids: gateway_cfg.gateway_aids.clone(),
                    min_external_sender_witnesses: gateway_cfg.min_external_sender_witnesses,
                    max_past_age_s: gateway_cfg.max_exn_past_age_s,
                    max_future_drift_s: gateway_cfg.max_exn_future_drift_s,
                    clock,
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
                let remotes = peers_for_tel
                    .iter()
                    .map(|peer| ctx.remote::<WitnessIngress>(peer.clone()))
                    .collect();
                let backend = TelRegistryBackend {
                    quotas: ctx.entities::<IssuerTelQuotaEntity, _>(),
                    credentials: ctx.entities::<CredentialStatusEntity, _>(),
                    registries: ctx.entities::<TelRegistryEntity, _>(),
                    events: tel_events,
                    key_states: WitnessPoolKels::new(WitnessPoolClient::new(remotes, min_quorum)),
                    max_registries_per_issuer: config.gateway.max_registries_per_issuer,
                };
                TelRegistryWorker::new(config.gateway.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(|ctx| {
                TelRegistryIngress::new(ctx.actor::<StopOnShutdown<TelRegistryWorker>, _>())
                    .supervise()
                    .expose()
            })
            .actor({
                let backend = OAuthGrantBackend::new(oauth_store, clock);
                OAuthGrantWorker::new(config.gateway.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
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
                    clock,
                    config.gateway.oauth_sweep_interval,
                    oauth_for_sweeper,
                )
                .supervise(),
            )
            .actor(
                ExternalReplaySweepActor::periodic(
                    clock,
                    config.gateway.external_replay_sweep_interval,
                    relay_for_sweeper,
                )
                .supervise(),
            )
            .start_unexposed()
    })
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
        return Err(HubStartupError::Reconciliation(err));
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
        DirectoryRefresherHandle::new(app.actor::<DirectoryRefreshActor<Id>, _>());
    let registrar_ingress = app.actor::<RegistrarIngress, _>();
    let tel_registry_ingress = app.actor::<TelRegistryIngress, _>();
    let oauth_grant_ingress = app.actor::<OAuthGrantIngress, _>();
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
        tel_registry_ingress,
        oauth_grant_ingress,
        mailboxes,
        directory_handle,
        directory_refresher,
        sync_worker,
        mesh_control,
        wake_publisher,
    })
}
