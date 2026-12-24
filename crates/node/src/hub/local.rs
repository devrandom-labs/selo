//! Local (non-meshed) multi-role `selo-node` hub backed by `Durability::SyncAll` Fjall.

use std::convert::Infallible;
use std::path::Path;

use bombay::actors::external::Service;
use bombay::durable::{BackendSnapshots, Entities};
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, StopHandle, StopOnShutdown, VirtualActors,
    VirtualActorsSpec,
};
use mnesis_fjall::FjallStore;
use selo_actors::{
    BadaDirectoryEntity, DeviceMailboxActor, DuplicityEntity, FailSafeOwnershipResolver,
    HandleEntity, HostedDirectoryAllowlists, KelCborCodec, KelEntity, KelReadHandle,
    KelReadKeyStates, MailboxBackend, MailboxWorker, RegistrarBackend, RegistrarIngress,
    RegistrarWorker, ResolveDeviceController, StoreFault, WatcherBackend, WatcherIngress,
    WatcherWorker, WitnessActor, WitnessIngress, WitnessKelQuery, WitnessQueryWorker,
    WitnessReceiptQuery, WitnessReceiptsScope, WitnessSigner,
};
use selo_core::DeviceNodeAid;

use super::{HubNodeConfig, HubShutdownError, HubStartupError, combine_shutdown_results};
use crate::relay::LocalSilentWakeAnnouncer;
use crate::side_tables::SideTables;
use crate::storage::{
    NodeDurability, bada_directory_hosting, duplicity_hosting, handle_hosting, kel_hosting,
};
use crate::witness::{
    EscrowSweepActor, EscrowSweeperHandle, LocalSilentReceiptAnnouncer, PeriodicEscrowSweeper,
    fjall_witness_service,
};

/// Running local (non-meshed) multi-role `selo-node` hub backed by `Durability::SyncAll` Fjall.
pub struct LocalHubNode {
    lifecycle: AppLifecycle<()>,
    durability: NodeDurability,
    witness_ingress: ActorRef<WitnessIngress>,
    registrar_ingress: ActorRef<RegistrarIngress>,
    watcher_ingress: ActorRef<WatcherIngress>,
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    escrow_sweeper: EscrowSweeperHandle,
    kel_logs: Entities<KelEntity, FjallStore, KelCborCodec, Infallible, BackendSnapshots>,
    handles: Entities<HandleEntity, FjallStore, KelCborCodec>,
    directories: Entities<BadaDirectoryEntity, FjallStore, KelCborCodec>,
    duplicities: Entities<DuplicityEntity, FjallStore, KelCborCodec>,
}

impl LocalHubNode {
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

    /// Hosted [`HandleEntity`] aggregates.
    #[must_use]
    pub const fn handles(&self) -> &Entities<HandleEntity, FjallStore, KelCborCodec> {
        &self.handles
    }

    /// Hosted [`BadaDirectoryEntity`] aggregates.
    #[must_use]
    pub const fn directories(&self) -> &Entities<BadaDirectoryEntity, FjallStore, KelCborCodec> {
        &self.directories
    }

    /// Hosted [`DuplicityEntity`] aggregates.
    #[must_use]
    pub const fn duplicities(&self) -> &Entities<DuplicityEntity, FjallStore, KelCborCodec> {
        &self.duplicities
    }

    /// Companion Fjall side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &SideTables {
        self.durability.side_tables()
    }

    /// Gracefully shut down every actor and close both Fjall databases so the directory
    /// can be reopened cleanly.
    ///
    /// # Errors
    /// Returns [`HubShutdownError`] if actor retirement or Fjall shutdown fails.
    pub async fn shutdown(self) -> Result<(), HubShutdownError> {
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
        let storage_result = durability.close().await;
        combine_shutdown_results(app_result, storage_result)
    }
}

/// Start a local (non-meshed) multi-role `selo-node` hub backed by Fjall (`Durability::SyncAll`)
/// under `data_dir`.
///
/// # Errors
/// Returns [`HubStartupError`] if storage opening, family configuration, or Bombay startup fails.
#[allow(
    clippy::too_many_lines,
    reason = "single unified static Bombay App builder graph for all four local hub roles"
)]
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
    let kel_host = kel_hosting(
        config.witness.snapshot_cadence,
        config.witness.idle_passivate_after,
    )?;
    let handle_host = handle_hosting(config.registrar.idle_passivate_after)?;
    let directory_host = bada_directory_hosting(config.registrar.idle_passivate_after)?;
    let duplicity_host = duplicity_hosting(config.watcher.idle_passivate_after)?;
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
            let service = fjall_witness_service(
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
    let handles = app.entities::<HandleEntity, _>();
    let directories = app.entities::<BadaDirectoryEntity, _>();
    let duplicities = app.entities::<DuplicityEntity, _>();

    Ok(LocalHubNode {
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
