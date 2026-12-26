//! Role-selective meshed `selo-node` builders over PostgreSQL: the dedicated witness and the
//! service hub, each with the actor graph of its Fjall counterpart.

use std::sync::Arc;

use bombay::MailboxCapacity;
use bombay::durable::AggregateHosting;
use bombay::ports::identity::TopicName;
use bombay::prelude::{ActorExt, App, MethodCalls, StopOnShutdown, VirtualActorsSpec};
use bombay::remote::MeshIdentity;
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DeviceMailboxActor, ExnExternalSenderVerifier,
    FailSafeOwnershipResolver, HandleEntity, HostedDirectoryAllowlists, IssuerTelQuotaEntity,
    KelEntity, KelReadHandle, MailboxBackend, MailboxWorker, OAuthGrantBackend, OAuthGrantIngress,
    OAuthGrantSweepActor, OAuthGrantWorker, RegistrarBackend, RegistrarIngress, RegistrarWorker,
    SeloTopicOutboxTransport, TelRegistryBackend, TelRegistryEntity, TelRegistryIngress,
    TelRegistryWorker, TopicReceiptAnnouncer, TopicRegistrarCutAnnouncer, TopicWakeAnnouncer,
    WitnessActor, WitnessIngress, WitnessKelQuery, WitnessPoolClient, WitnessQueryWorker,
    WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner,
};
use selo_bombay::{
    RegistrarCutNotice, RelayWakeSignal, SeloTopic, TelRevokedNotice, WitnessReceipted,
};
use selo_core::{ControllerAid, DeviceNodeAid};
use sqlx::PgPool;

use super::meshed::{GatewayIngresses, PostgresRoleNode, UNKNOWN_HINT_IN_FLIGHT};
use super::{PostgresEscrowStore, PostgresHubStartupError, PostgresNodeDurability};
use crate::external_replay_sweep::ExternalReplaySweepActor;
use crate::hub::{RoutingMode, WitnessPoolKels, boxed_startup, gated_topic_config};
use crate::mesh_directory::{
    DeviceWithdrawalCoordinator, DirectoryRefreshActor, DirectorySyncWorker, LiveDeviceControllers,
    MeshDirectoryActor, MeshDirectoryHandle, MeshDirectoryWriter, QuorumRegistrarKeyStates,
    UnknownAidHintActor, reconcile_bada_withdrawals_on_startup,
};
use crate::roles::{DedicatedWitnessConfig, RoleDirectoryWiring, ServiceHubConfig};
use crate::storage::{
    bada_directory_hosting, credential_status_hosting, handle_hosting, kel_hosting,
    tel_quota_hosting, tel_registry_hosting,
};
use crate::witness::{EscrowSweepActor, EscrowSweeperHandle, compose_witness_service};

/// Start a role-selective meshed witness node (`--role witness` or `--role witness,router`)
/// over an already-migrated PostgreSQL `pool`, with the actor graph of the Fjall
/// [`start_meshed_witness`](crate::roles::start_meshed_witness).
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if schema or durability validation, mesh startup, or
/// topic publishing fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for dedicated witness role"
)]
pub async fn start_meshed_postgres_witness<Id, Signer>(
    pool: PgPool,
    config: DedicatedWitnessConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<PostgresRoleNode<Id>, PostgresHubStartupError>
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

    let durability = PostgresNodeDurability::from_pool(pool).await?;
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
                        ctx.actor::<EscrowSweepActor<PostgresEscrowStore>, _>(),
                    ))
                    .supervise()
            })
            .start_unexposed()
    })
    .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };

    let _ = directory
        .hint_sender_slot
        .set(prepared.actor::<StopOnShutdown<UnknownAidHintActor>, _>());

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };

    Ok(PostgresRoleNode {
        lifecycle: app.into_lifecycle(),
        durability,
        gateway: None,
    })
}

/// Start a role-selective meshed service hub (`--role registrar,relay` or
/// `--role registrar,relay,router`) over an already-migrated PostgreSQL `pool`, with the actor
/// graph of the Fjall [`start_meshed_service_hub`](crate::roles::start_meshed_service_hub).
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if schema or durability validation, startup BADA
/// reconciliation, mesh startup, or topic publishing fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for registrar+relay service hub"
)]
pub async fn start_meshed_postgres_service_hub<Id>(
    pool: PgPool,
    config: ServiceHubConfig,
    identity: Id,
    directory: RoleDirectoryWiring,
) -> Result<PostgresRoleNode<Id>, PostgresHubStartupError>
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

    let durability = PostgresNodeDurability::from_pool(pool).await?;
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
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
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
        durability.close().await;
        return Err(PostgresHubStartupError::Reconciliation(err));
    }
    drop(bada_entities);

    let app = match prepared.expose_mesh().await {
        Ok(app) => app,
        Err(err) => {
            drop(directory_handle);
            durability.close().await;
            return Err(PostgresHubStartupError::App(err));
        }
    };

    drop(directory_handle);
    let gateway = GatewayIngresses {
        tel_registry: app.actor::<TelRegistryIngress, _>(),
        oauth_grants: app.actor::<OAuthGrantIngress, _>(),
    };
    Ok(PostgresRoleNode {
        lifecycle: app.into_lifecycle(),
        durability,
        gateway: Some(gateway),
    })
}
