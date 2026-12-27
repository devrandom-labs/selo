//! Meshed all-roles `selo-node` hub wired to a live mesh directory
//! (`start_meshed_hub_with_directory`).

use std::path::Path;
use std::sync::Arc;

use bombay::MailboxCapacity;
use bombay::durable::AggregateHosting;
use bombay::ports::identity::TopicName;
use bombay::prelude::{ActorExt, App, MethodCalls, StopOnShutdown, VirtualActorsSpec};
use bombay::remote::MeshIdentity;
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DeviceMailboxActor, DuplicityEntity,
    ExnExternalSenderVerifier, FailSafeOwnershipResolver, HandleEntity, HostedDirectoryAllowlists,
    IssuerTelQuotaEntity, KelEntity, KelReadHandle, MailboxBackend, MailboxWorker,
    MeshPrincipalEvictor, OAuthGrantBackend, OAuthGrantIngress, OAuthGrantSweepActor,
    OAuthGrantWorker, RegistrarBackend, RegistrarIngress, RegistrarWorker,
    SeloTopicOutboxTransport, TelRegistryBackend, TelRegistryEntity, TelRegistryIngress,
    TelRegistryWorker, TopicReceiptAnnouncer, TopicRegistrarCutAnnouncer, TopicWakeAnnouncer,
    WatcherBackend, WatcherIngress, WatcherWorker, WitnessActor, WitnessIngress, WitnessKelQuery,
    WitnessPoolClient, WitnessQueryWorker, WitnessReceiptQuery, WitnessReceiptsScope,
    WitnessSigner, WitnessSyncCoordinator,
};
use selo_bombay::{
    RegistrarCutNotice, RelayWakeSignal, SeloTopic, TelRevokedNotice, WitnessReceipted,
};
use selo_core::{ControllerAid, DeviceNodeAid};

use super::durability::{HubDurability, HubGraphFault};
use super::single_mesh::{MeshedHub, MeshedHubNode, MeshedServices};
use super::{
    HubNodeConfig, HubStartupError, RoutingMode, WitnessPoolKels, boxed_startup, gated_topic_config,
};
use crate::external_replay_sweep::ExternalReplaySweepActor;
use crate::mesh_directory::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectoryRefresherHandle,
    DirectorySyncWorker, LiveDeviceControllers, MeshDirectoryActor, MeshDirectoryHandle,
    MeshDirectoryWriter, QuorumRegistrarKeyStates, UnknownAidHintActor,
    reconcile_bada_withdrawals_on_startup,
};
use crate::roles::RoleDirectoryWiring;
use crate::storage::{
    NodeDurability, bada_directory_hosting, credential_status_hosting, duplicity_hosting,
    handle_hosting, kel_hosting, tel_quota_hosting, tel_registry_hosting,
};
use crate::witness::{EscrowSweepActor, EscrowSweeperHandle, compose_witness_service};

const UNKNOWN_HINT_IN_FLIGHT: usize = 4;

/// The live directory actors of a hub started with [`RoleDirectoryWiring`].
pub(super) struct DirectoryHandles<Id: MeshIdentity + 'static> {
    directory: MeshDirectoryHandle,
    refresher: DirectoryRefresherHandle<Id>,
    sync_worker: DirectorySyncWorker<Id>,
}

impl<Id: MeshIdentity + 'static, Durability: HubDurability> MeshedHub<Id, Durability> {
    /// Single-writer [`MeshDirectoryHandle`] when started with live directory wiring.
    #[must_use]
    pub fn directory_handle(&self) -> Option<&MeshDirectoryHandle> {
        self.directory.as_ref().map(|wired| &wired.directory)
    }

    /// Periodic directory refresher handle when started with live directory wiring.
    #[must_use]
    pub fn directory_refresher(&self) -> Option<&DirectoryRefresherHandle<Id>> {
        self.directory.as_ref().map(|wired| &wired.refresher)
    }

    /// Witness-quorum directory sync worker when started with live directory wiring.
    #[must_use]
    pub fn sync_worker(&self) -> Option<&DirectorySyncWorker<Id>> {
        self.directory.as_ref().map(|wired| &wired.sync_worker)
    }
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
    let durability = NodeDurability::open(data_dir).await?;
    let started = boxed_startup(|| {
        start_directory_wired_over(durability, config, identity, signer, directory)
    })
    .await;
    Ok(started?)
}

/// Start a directory-wired `--role all` meshed hub over the opened `durability`, which is
/// closed again if startup or BADA withdrawal reconciliation fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all-roles daemon with live mesh directory"
)]
pub(crate) async fn start_directory_wired_over<Id, Durability, Signer>(
    durability: Durability,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedHub<Id, Durability>, HubGraphFault>
where
    Id: MeshIdentity + 'static,
    Durability: HubDurability,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let hostings = match (
        kel_hosting(
            config.witness.snapshot_cadence,
            config.witness.idle_passivate_after,
        ),
        handle_hosting(config.registrar.idle_passivate_after),
        bada_directory_hosting(config.registrar.idle_passivate_after),
        duplicity_hosting(config.watcher.idle_passivate_after),
        tel_quota_hosting(config.gateway.idle_passivate_after),
        credential_status_hosting(config.gateway.idle_passivate_after),
        tel_registry_hosting(config.gateway.idle_passivate_after),
    ) {
        (
            Ok(kel),
            Ok(handle),
            Ok(directory_host),
            Ok(duplicity),
            Ok(quota),
            Ok(credential),
            Ok(tel_registry),
        ) => (
            kel,
            handle,
            directory_host,
            duplicity,
            quota,
            credential,
            tel_registry,
        ),
        (Err(err), _, _, _, _, _, _)
        | (_, Err(err), _, _, _, _, _)
        | (_, _, Err(err), _, _, _, _)
        | (_, _, _, Err(err), _, _, _)
        | (_, _, _, _, Err(err), _, _)
        | (_, _, _, _, _, Err(err), _)
        | (_, _, _, _, _, _, Err(err)) => {
            durability.abandon().await;
            return Err(HubGraphFault::Family(err));
        }
    };
    let (
        kel_host,
        handle_host,
        directory_host,
        duplicity_host,
        quota_host,
        credential_host,
        tel_registry_host,
    ) = hostings;
    let topics = (|| -> Result<_, HubGraphFault> {
        Ok((
            TopicName::try_from(SeloTopic::WitnessReceipted)?,
            gated_topic_config("selo-witness-receipted")?,
            TopicName::try_from(SeloTopic::RelayWakeSignal)?,
            gated_topic_config("selo-relay-wake")?,
            TopicName::try_from(SeloTopic::RegistrarCut)?,
            gated_topic_config("selo-registrar-cut")?,
            TopicName::try_from(SeloTopic::TelRevoked)?,
            gated_topic_config("selo-tel-revoked")?,
        ))
    })();
    let (
        receipt_topic,
        receipt_cfg,
        wake_topic,
        wake_cfg,
        cut_topic,
        cut_cfg,
        revoked_topic,
        revoked_cfg,
    ) = match topics {
        Ok(topics) => topics,
        Err(err) => {
            durability.abandon().await;
            return Err(err);
        }
    };

    let store_config = durability.store_config();
    let receipts = durability.receipts();
    let receipts_for_query = receipts.clone();
    let escrow = durability.escrow(config.witness.escrow_limits);
    let relay_queue = durability.relay(config.relay.quota_policy);
    let dir_store = durability.mesh_directory();
    let witness_cfg = config.witness.clone();
    let witness_aid_for_query = config.witness.witness_aid.clone();
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let escrow_for_sweeper = escrow.clone();
    let custody_watch = config.witness.custody_watch.clone();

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
    let peers_for_tel = witness_peers.clone();
    let peers_for_senders = witness_peers.clone();
    let tel_events = durability.event_store();
    let oauth_store = durability.oauth_grants(config.gateway.oauth_limits);
    let oauth_for_sweeper = oauth_store.clone();
    let relay_for_sweeper = relay_queue.clone();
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
            .actor({
                let backend = OAuthGrantBackend::new(oauth_store, config.witness.clock);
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
                    oauth_for_sweeper,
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
        durability.abandon().await;
        return Err(HubGraphFault::Reconciliation(err));
    }
    drop(bada_entities);

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            drop(directory_handle);
            durability.abandon().await;
            return Err(HubGraphFault::App(err));
        }
    };

    let remotes = witness_peers
        .iter()
        .map(|peer| app.remote::<WitnessIngress>(peer.clone()))
        .collect();
    let wired = DirectoryHandles {
        refresher: DirectoryRefresherHandle::new(app.actor::<DirectoryRefreshActor<Id>, _>()),
        sync_worker: DirectorySyncWorker::new(
            WitnessPoolClient::new(remotes, min_quorum),
            snapshot_rx,
            directory_handle.clone(),
        ),
        directory: directory_handle,
    };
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

    Ok(MeshedHub {
        lifecycle: app.into_lifecycle(),
        durability,
        services,
        directory: Some(wired),
    })
}
