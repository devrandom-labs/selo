//! Local (non-meshed) multi-role `selo-node` hub, over whichever durable storage it is given.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use bombay::actors::external::Service;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, MethodCalls, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use selo_actors::{
    BadaDirectoryEntity, CredentialStatusEntity, DeviceMailboxActor, DuplicityEntity,
    ExnExternalSenderVerifier, FailSafeOwnershipResolver, HandleEntity, HostedDirectoryAllowlists,
    HostedWitnessKels, IssuerTelQuotaEntity, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, OAuthGrantBackend, OAuthGrantIngress,
    OAuthGrantSweepActor, OAuthGrantWorker, RegistrarBackend, RegistrarIngress, RegistrarWorker,
    ResolveDeviceController, StoreFault, TelRegistryBackend, TelRegistryEntity, TelRegistryIngress,
    TelRegistryWorker, WatcherBackend, WatcherIngress, WatcherWorker, WitnessActor, WitnessIngress,
    WitnessKelQuery, WitnessQueryWorker, WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner,
};
use selo_core::DeviceNodeAid;

use super::durability::{HubDurability, HubGraphFault};
use super::{HubNodeConfig, HubStartupError, boxed_startup};
use crate::external_replay_sweep::ExternalReplaySweepActor;
use crate::relay::LocalSilentWakeAnnouncer;
use crate::storage::{
    NodeDurability, bada_directory_hosting, credential_status_hosting, duplicity_hosting,
    handle_hosting, kel_hosting, tel_quota_hosting, tel_registry_hosting,
};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, LocalSilentReceiptAnnouncer, compose_witness_service,
};

/// Running local (non-meshed) multi-role `selo-node` hub over `Durability`.
pub struct LocalHub<Durability: HubDurability> {
    lifecycle: AppLifecycle<()>,
    durability: Durability,
    services: LocalServices<Durability>,
}

/// The local hub over `Durability::SyncAll` Fjall.
pub type LocalHubNode = LocalHub<NodeDurability>;

/// What a local hub serves, as its application registered it.
struct LocalServices<Durability: HubDurability> {
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    tel_registry_ingress: ActorRef<TelRegistryIngress>,
    oauth_grant_ingress: ActorRef<OAuthGrantIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle<Durability::Escrow>,
    kel_logs: Entities<KelEntity, Durability::Events, KelCborCodec, Infallible, BackendSnapshots>,
    handles: Entities<HandleEntity, Durability::Events, KelCborCodec>,
    directories: Entities<BadaDirectoryEntity, Durability::Events, KelCborCodec>,
    duplicities: Entities<DuplicityEntity, Durability::Events, KelCborCodec>,
}

impl<Durability: HubDurability> LocalHub<Durability> {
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
        &self.services.witness_ingress
    }

    /// Registrar ingress actor (`claim_handle`, `publish_directory`, `resolve_handle`,
    /// `resolve_trusted_senders`, `device_standing`).
    #[must_use]
    pub const fn registrar_ingress(&self) -> &ActorRef<RegistrarIngress> {
        &self.services.registrar_ingress
    }

    /// Watcher ingress actor (read-only `query_standing`).
    #[must_use]
    pub const fn watcher_ingress(&self) -> &ActorRef<WatcherIngress> {
        &self.services.watcher_ingress
    }

    /// Transaction event log ingress actor (issuance, revocation, and credential status).
    #[must_use]
    pub const fn tel_registry_ingress(&self) -> &ActorRef<TelRegistryIngress> {
        &self.services.tel_registry_ingress
    }

    /// OAuth grant record ingress actor, answering the configured gateways only.
    #[must_use]
    pub const fn oauth_grant_ingress(&self) -> &ActorRef<OAuthGrantIngress> {
        &self.services.oauth_grant_ingress
    }

    /// Keyed per-device [`DeviceMailboxActor`] virtual actors.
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

    /// Hosted [`HandleEntity`] aggregates.
    #[must_use]
    pub const fn handles(&self) -> &Entities<HandleEntity, Durability::Events, KelCborCodec> {
        &self.services.handles
    }

    /// Hosted [`BadaDirectoryEntity`] aggregates.
    #[must_use]
    pub const fn directories(
        &self,
    ) -> &Entities<BadaDirectoryEntity, Durability::Events, KelCborCodec> {
        &self.services.directories
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(
        &self,
    ) -> &Entities<DuplicityEntity, Durability::Events, KelCborCodec> {
        &self.services.duplicities
    }

    /// Companion side tables (receipts, escrow, relay mailboxes, OAuth grant records).
    #[must_use]
    pub fn side_tables(&self) -> &Durability::SideTables {
        self.durability.side_tables()
    }

    /// Gracefully shut down every actor and close the storage, so that it can be opened again.
    ///
    /// # Errors
    /// Returns the storage's shutdown fault if actor retirement or closing the storage fails.
    pub async fn shutdown(self) -> Result<(), Durability::ShutdownFault> {
        let Self {
            lifecycle,
            durability,
            services,
        } = self;
        drop(services);
        let stopped = lifecycle.shutdown().await;
        durability.close_after(stopped).await
    }
}

/// Start a local (non-meshed) multi-role `selo-node` hub backed by Fjall (`Durability::SyncAll`)
/// under `data_dir`.
///
/// # Errors
/// Returns [`HubStartupError`] if storage opening, family configuration, or Bombay startup fails.
pub async fn start_local_hub<Signer, Controllers>(
    data_dir: impl AsRef<Path>,
    config: HubNodeConfig,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<LocalHubNode, HubStartupError>
where
    Signer: WitnessSigner + Clone + Sync + 'static,
    Controllers: Service<ResolveDeviceController, StoreFault> + Clone + Sync + 'static,
{
    let durability = NodeDurability::open(data_dir).await?;
    let started =
        boxed_startup(|| start_local_over(durability, config, signer, device_controllers)).await;
    Ok(started?)
}

/// Start a local multi-role hub over the opened `durability`, which is closed again if the hub
/// does not start.
///
/// # Errors
/// Returns [`HubGraphFault`] if family configuration or Bombay startup fails.
pub(crate) async fn start_local_over<Durability, Signer, Controllers>(
    durability: Durability,
    config: HubNodeConfig,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<LocalHub<Durability>, HubGraphFault>
where
    Durability: HubDurability,
    Signer: WitnessSigner + Clone + Sync + 'static,
    Controllers: Service<ResolveDeviceController, StoreFault> + Clone + Sync + 'static,
{
    let started =
        boxed_startup(|| start_local_app(&durability, config, signer, device_controllers)).await;
    match started {
        Ok(StartedLocal {
            lifecycle,
            services,
        }) => Ok(LocalHub {
            lifecycle,
            durability,
            services,
        }),
        Err(fault) => {
            durability.abandon().await;
            Err(fault)
        }
    }
}

/// A started local application, and what it serves.
struct StartedLocal<Durability: HubDurability> {
    lifecycle: AppLifecycle<()>,
    services: LocalServices<Durability>,
}

#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for every local hub role"
)]
async fn start_local_app<Durability, Signer, Controllers>(
    durability: &Durability,
    config: HubNodeConfig,
    signer: Signer,
    device_controllers: Controllers,
) -> Result<StartedLocal<Durability>, HubGraphFault>
where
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
    let registrar_cfg = config.registrar.clone();
    let relay_cfg = config.relay.clone();
    let watcher_cfg = config.watcher.clone();
    let custody_watch = config.witness.custody_watch.clone();
    let gateway_cfg = config.gateway.clone();
    let gateways_for_oauth = config.gateway.gateway_aids.clone();
    let gateways_for_mailboxes = Arc::new(config.gateway.gateway_aids.clone());

    let app = boxed_startup(|| {
        App::new()
            .store(store_config)
            .actor(kel_host)
            .actor(handle_host)
            .actor(directory_host)
            .actor(duplicity_host)
            .actor(quota_host)
            .actor(cred_host)
            .actor(tel_host)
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
            .actor_with(|ctx| {
                RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>()).supervise()
            })
            .actor_with(move |ctx| {
                let allowlists = HostedDirectoryAllowlists::new(
                    ctx.entities_read_only::<BadaDirectoryEntity, _>(),
                );
                let ownership = FailSafeOwnershipResolver {
                    controllers: device_controllers,
                    allowlists,
                };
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
                    wakes: LocalSilentWakeAnnouncer,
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
            .actor_with(|ctx| {
                TelRegistryIngress::new(ctx.actor::<StopOnShutdown<TelRegistryWorker>, _>())
                    .supervise()
            })
            .actor({
                let backend = OAuthGrantBackend::new(grants, config.witness.clock);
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
            .actor_with(move |ctx| {
                let backend = WatcherBackend::new(ctx.entities_read_only::<DuplicityEntity, _>());
                WatcherWorker::new(watcher_cfg.in_flight)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(|ctx| {
                WatcherIngress::new(ctx.actor::<StopOnShutdown<WatcherWorker>, _>()).supervise()
            })
            .start()
    })
    .await?;

    let services = LocalServices {
        witness_ingress: app.actor::<WitnessIngress, _>(),
        registrar_ingress: app.actor::<RegistrarIngress, _>(),
        watcher_ingress: app.actor::<WatcherIngress, _>(),
        tel_registry_ingress: app.actor::<TelRegistryIngress, _>(),
        oauth_grant_ingress: app.actor::<OAuthGrantIngress, _>(),
        mailboxes: app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>(),
        escrow_sweeper: EscrowSweeperHandle::new(
            app.actor::<EscrowSweepActor<Durability::Escrow>, _>(),
        ),
        kel_logs: app.entities::<KelEntity, _>(),
        handles: app.entities::<HandleEntity, _>(),
        directories: app.entities::<BadaDirectoryEntity, _>(),
        duplicities: app.entities::<DuplicityEntity, _>(),
    };
    Ok(StartedLocal {
        lifecycle: app.into_lifecycle(),
        services,
    })
}
