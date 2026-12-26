//! Unified multi-role pure-Bombay `selo-node` hub (`witness + registrar + relay + watcher`
//! and the gateway services, plus optional mesh `router` forwarding).
//!
//! Hosts every Mnesis aggregate (`KelEntity`, `HandleEntity`, `BadaDirectoryEntity`,
//! `DuplicityEntity`, `IssuerTelQuotaEntity`, `CredentialStatusEntity`, `TelRegistryEntity`)
//! on one `Durability::SyncAll` `FjallStore` with isolated stream
//! families and [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`], alongside
//! one companion `SideTables` database (`FjallReceiptStore`, `FjallEscrowStore`,
//! `FjallRelayQueue`, `FjallMeshDirectoryStore`).

mod durability;
mod gateway;
mod local;
mod meshed;
mod single_mesh;

use std::future::Future;
use std::pin::Pin;

use bombay::ports::identity::{ActorName, ConcreteSegmentError, IdentityNameError};
use bombay::ports::topic::TopicPublisherConfig;
use bombay::prelude::{ShutdownError, StartupError};
use bombay::remote::{TopicReplayCapacity, TopicSubscriberGate};
use selo_actors::StoreFault;
use selo_core::InfraNodeAid;

use crate::registrar::RegistrarRoleConfig;
use crate::relay::RelayRoleConfig;
use crate::storage::NodeStorageFault;
use crate::watcher::WatcherRoleConfig;
use crate::witness::WitnessRoleConfig;

pub use self::durability::HubDurability;
pub(crate) use self::durability::HubGraphFault;
#[cfg(feature = "postgres")]
pub(crate) use self::durability::sealed;
pub use self::gateway::{
    DEFAULT_EXTERNAL_REPLAY_SWEEP_INTERVAL, DEFAULT_GATEWAY_IN_FLIGHT,
    DEFAULT_MAX_REGISTRIES_PER_ISSUER, DEFAULT_OAUTH_GRANT_LIMITS, DEFAULT_OAUTH_SWEEP_INTERVAL,
    GatewayServicesConfig, WitnessPoolKels,
};
#[cfg(feature = "postgres")]
pub(crate) use self::local::start_local_over;
pub use self::local::{LocalHub, LocalHubNode, start_local_hub};
#[cfg(feature = "postgres")]
pub(crate) use self::meshed::start_directory_wired_over;
pub use self::meshed::start_meshed_hub_with_directory;
#[cfg(feature = "postgres")]
pub(crate) use self::single_mesh::start_meshed_over;
pub use self::single_mesh::{MeshedHub, MeshedHubNode, start_meshed_hub};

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
    /// Transaction event logs, OAuth grant records and external mail served to gateways.
    pub gateway: GatewayServicesConfig,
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
            gateway: GatewayServicesConfig::standard(),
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
    #[error("startup reconciliation failed before exposing mesh: {0}")]
    Reconciliation(#[source] StoreFault),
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

/// Build a startup future and box it, in a stack frame that is gone before it is awaited.
///
/// A debug build keeps every intermediate value in the frame that made it, and a caller keeps a
/// copy of each future it awaits. A node role registers enough actors for those copies to
/// overflow a 2 MiB thread stack unless its application, and the all-roles builder around it,
/// start from the heap.
///
/// Bombay starts the registrations before a registration from within that registration's start,
/// so the first one registered starts deepest. A supervised actor needs the most stack to
/// start, so the meshed builders register those last.
pub(crate) fn boxed_startup<Startup: Future>(
    assemble: impl FnOnce() -> Startup,
) -> Pin<Box<Startup>> {
    Box::pin(assemble())
}

/// A topic publisher under `actor_name` that only verified subscribers reach.
pub(crate) fn gated_topic_config(actor_name: &str) -> Result<TopicPublisherConfig, HubGraphFault> {
    let name =
        ActorName::try_from(Box::<str>::from(actor_name)).map_err(HubGraphFault::ActorName)?;
    Ok(TopicPublisherConfig::standard()
        .with_subscriber_gate(TopicSubscriberGate::verified_with_replay(
            TopicReplayCapacity::STANDARD,
        ))
        .with_actor_name(name))
}
