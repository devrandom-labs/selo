//! Unified multi-role pure-Bombay `selo-node` hub (`witness + registrar + relay + watcher`,
//! plus optional mesh `router` forwarding).
//!
//! Hosts all four Mnesis aggregates (`KelEntity`, `HandleEntity`, `BadaDirectoryEntity`,
//! `DuplicityEntity`) on one `Durability::SyncAll` `FjallStore` with isolated stream
//! families and [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`], alongside
//! one companion `SideTables` database (`FjallReceiptStore`, `FjallEscrowStore`,
//! `FjallRelayQueue`, `FjallMeshDirectoryStore`).

mod local;
mod meshed;

use bombay::ports::identity::{ActorName, ConcreteSegmentError, IdentityNameError};
use bombay::ports::topic::TopicPublisherConfig;
use bombay::prelude::{ShutdownError, StartupError};
use bombay::remote::{TopicReplayCapacity, TopicSubscriberGate};
use selo_core::InfraNodeAid;

use crate::registrar::RegistrarRoleConfig;
use crate::relay::RelayRoleConfig;
use crate::storage::NodeStorageFault;
use crate::watcher::WatcherRoleConfig;
use crate::witness::WitnessRoleConfig;

pub use self::local::{LocalHubNode, start_local_hub};
pub use self::meshed::{MeshedHubNode, start_meshed_hub, start_meshed_hub_with_directory};

/// Whether a meshed node forwards two-hop authenticated gateway traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingMode {
    /// Direct peer and client connections only.
    DirectOnly,
    /// Enable Bombay's two-hop authenticated gateway forwarding (`--role router`).
    ForwardingEnabled,
}

/// Complete configuration for a multi-role `selo-node` hub.
#[derive(Clone, Debug)]
pub struct HubNodeConfig {
    /// Witness role parameters.
    pub witness: WitnessRoleConfig,
    /// Registrar role parameters.
    pub registrar: RegistrarRoleConfig,
    /// Relay role parameters.
    pub relay: RelayRoleConfig,
    /// Watcher role parameters.
    pub watcher: WatcherRoleConfig,
    /// Gateway forwarding mode for meshed hubs.
    pub routing: RoutingMode,
}

impl HubNodeConfig {
    /// Standard defaults for a multi-role hub whose witness identity is `witness_aid`.
    ///
    /// Witness admission defaults fail-closed to
    /// [`selo_actors::WitnessAdmissionPolicy::DesignatedWitnessOnly`] so non-designated
    /// throwaway inceptions and delegations cannot consume witness storage or escrow quota.
    #[must_use]
    pub fn standard(witness_aid: InfraNodeAid) -> Self {
        Self {
            witness: WitnessRoleConfig::standard(witness_aid),
            registrar: RegistrarRoleConfig::standard(),
            relay: RelayRoleConfig::standard(),
            watcher: WatcherRoleConfig::standard(),
            routing: RoutingMode::DirectOnly,
        }
    }
}

/// Failure starting a local or meshed `selo-node` hub.
#[derive(Debug, thiserror::Error)]
pub enum HubStartupError {
    /// Opening Fjall storage or configuring aggregate stream families failed.
    #[error("node storage initialization failed: {0}")]
    Storage(#[from] NodeStorageFault),
    /// Starting the Bombay actor application or opening its mesh session failed.
    #[error("Bombay application startup failed: {0}")]
    App(#[from] StartupError),
    /// A Selo topic name failed Bombay validation.
    #[error("invalid Selo topic name: {0}")]
    TopicName(#[from] ConcreteSegmentError),
    /// A topic publisher actor name failed Bombay validation.
    #[error("invalid topic publisher actor name: {0:?}")]
    ActorName(IdentityNameError),
    /// Startup reconciliation failed fail-closed before exposing the mesh.
    #[error("startup reconciliation failed before exposing mesh: {reason}")]
    Reconciliation {
        /// Diagnostic description of the startup reconciliation failure.
        reason: String,
    },
}

/// Failure shutting down a running hub and closing its durable Fjall stores.
#[derive(Debug, thiserror::Error)]
pub enum HubShutdownError {
    /// Bombay actor/mesh shutdown failed.
    #[error("Bombay application shutdown failed: {0}")]
    App(#[from] ShutdownError),
    /// Closing the durable Fjall event store failed.
    #[error("durable store close failed: {0}")]
    Storage(#[from] NodeStorageFault),
    /// Both Bombay shutdown and durable Fjall close failed; neither error is discarded.
    #[error(
        "Bombay application shutdown failed ({app}) and durable store close failed ({storage})"
    )]
    AppAndStorage {
        /// Error from actor/mesh retirement.
        #[source]
        app: Box<ShutdownError>,
        /// Error from closing the Fjall store.
        storage: Box<NodeStorageFault>,
    },
}

pub(crate) fn combine_shutdown_results(
    app_result: Result<(), ShutdownError>,
    storage_result: Result<(), NodeStorageFault>,
) -> Result<(), HubShutdownError> {
    match (app_result, storage_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(app), Ok(())) => Err(HubShutdownError::App(app)),
        (Ok(()), Err(storage)) => Err(HubShutdownError::Storage(storage)),
        (Err(app), Err(storage)) => Err(HubShutdownError::AppAndStorage {
            app: Box::new(app),
            storage: Box::new(storage),
        }),
    }
}

pub(super) fn gated_topic_config(
    actor_name: &str,
) -> Result<TopicPublisherConfig, HubStartupError> {
    let name =
        ActorName::try_from(Box::<str>::from(actor_name)).map_err(HubStartupError::ActorName)?;
    Ok(TopicPublisherConfig::standard()
        .with_subscriber_gate(TopicSubscriberGate::verified_with_replay(
            TopicReplayCapacity::STANDARD,
        ))
        .with_actor_name(name))
}
