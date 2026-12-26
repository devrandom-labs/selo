//! Multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL side tables
//! (`selo.*`): the same application graphs as the Fjall hub, over [`PostgresNodeDurability`].

use bombay::actors::external::Service;
use bombay::durable::StoreConfig;
use bombay::ports::identity::{ConcreteSegmentError, IdentityNameError};
use bombay::prelude::{ShutdownError, StartupError};
use bombay::remote::MeshIdentity;
use mnesis_postgres::PostgresStore;
use mnesis_store::Store;
use selo_actors::{
    EscrowLimits, KelCborCodec, MailboxQuotaPolicy, OAuthGrantLimits, ResolveDeviceController,
    StoreFault, WitnessSigner,
};
use sqlx::PgPool;

use super::{
    PostgresEscrowStore, PostgresMeshDirectoryStore, PostgresNodeDurability,
    PostgresOAuthGrantStore, PostgresReceiptStore, PostgresRelayQueue, PostgresSideTables,
    PostgresStorageFault,
};
use crate::hub::{
    HubDurability, HubGraphFault, HubNodeConfig, LocalHub, MeshedHub, boxed_startup, sealed,
    start_directory_wired_over, start_local_over, start_meshed_over,
};
use crate::roles::{
    DedicatedWitnessConfig, MeshedServiceHub, MeshedWitness, RoleDirectoryWiring, ServiceHubConfig,
    start_service_hub_over, start_witness_over,
};
use crate::storage::NodeStorageFault;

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
    /// Startup reconciliation failed fail-closed before exposing the mesh.
    #[error("startup reconciliation failed before exposing mesh: {0}")]
    Reconciliation(#[source] StoreFault),
}

/// Failure shutting down a PostgreSQL-backed `selo-node` hub.
#[derive(Debug, thiserror::Error)]
pub enum PostgresHubShutdownError {
    /// Bombay actor/mesh shutdown failed.
    #[error("Bombay application shutdown failed: {0}")]
    App(#[from] ShutdownError),
}

impl From<HubGraphFault> for PostgresHubStartupError {
    fn from(fault: HubGraphFault) -> Self {
        match fault {
            HubGraphFault::Family(source) => Self::Family(source),
            HubGraphFault::App(source) => Self::App(source),
            HubGraphFault::TopicName(source) => Self::TopicName(source),
            HubGraphFault::ActorName(refused) => Self::ActorName(refused),
            HubGraphFault::Reconciliation(source) => Self::Reconciliation(source),
        }
    }
}

impl sealed::Sealed for PostgresNodeDurability {}

impl HubDurability for PostgresNodeDurability {
    type Events = PostgresStore;
    type SideTables = PostgresSideTables;
    type Receipts = PostgresReceiptStore;
    type Escrow = PostgresEscrowStore;
    type Relay = PostgresRelayQueue;
    type Grants = PostgresOAuthGrantStore;
    type MeshDirectory = PostgresMeshDirectoryStore;
    type ShutdownFault = PostgresHubShutdownError;

    fn events(&self) -> &PostgresStore {
        self.events()
    }

    fn side_tables(&self) -> &PostgresSideTables {
        self.side_tables()
    }

    fn store_config(&self) -> StoreConfig<PostgresStore, KelCborCodec> {
        self.store_config()
    }

    fn event_store(&self) -> Store<PostgresStore> {
        self.event_store()
    }

    fn receipts(&self) -> PostgresReceiptStore {
        self.side_tables().receipts()
    }

    fn escrow(&self, limits: EscrowLimits) -> PostgresEscrowStore {
        self.side_tables().escrow(limits)
    }

    fn relay(&self, policy: MailboxQuotaPolicy) -> PostgresRelayQueue {
        self.side_tables().relay(policy)
    }

    fn oauth_grants(&self, limits: OAuthGrantLimits) -> PostgresOAuthGrantStore {
        self.side_tables().oauth_grants(limits)
    }

    fn mesh_directory(&self) -> PostgresMeshDirectoryStore {
        self.side_tables().mesh_directory()
    }

    async fn close_after(
        self,
        stopped: Result<(), ShutdownError>,
    ) -> Result<(), PostgresHubShutdownError> {
        self.close().await;
        Ok(stopped?)
    }

    async fn abandon(self) {
        self.close().await;
    }
}

/// Running local (non-meshed) multi-role `selo-node` hub backed by `mnesis-postgres`
/// and PostgreSQL side tables (`selo.*`).
pub type LocalPostgresHubNode = LocalHub<PostgresNodeDurability>;

/// Running meshed multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL
/// side tables (`selo.*`).
pub type MeshedPostgresHubNode<Id> = MeshedHub<Id, PostgresNodeDurability>;

/// Running dedicated witness node (`--role witness` / `--role witness,router`) backed by
/// `mnesis-postgres` and PostgreSQL side tables (`selo.*`).
pub type MeshedPostgresWitnessNode<Id> = MeshedWitness<Id, PostgresNodeDurability>;

/// Running service hub (`--role registrar,relay` / `--role registrar,relay,router`) backed by
/// `mnesis-postgres` and PostgreSQL side tables (`selo.*`).
pub type MeshedPostgresServiceHubNode<Id> = MeshedServiceHub<Id, PostgresNodeDurability>;

/// Start a local (non-meshed) multi-role `selo-node` hub backed by `mnesis-postgres` and
/// PostgreSQL side tables over an already-migrated `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, family configuration, or
/// Bombay startup fails.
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
    let durability = PostgresNodeDurability::from_pool(pool).await?;
    let started =
        boxed_startup(|| start_local_over(durability, config, signer, device_controllers)).await;
    Ok(started?)
}

/// Start a meshed multi-role `selo-node` hub backed by `mnesis-postgres` and PostgreSQL
/// side tables over an already-migrated `pool`.
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if storage validation, mesh session startup, actor
/// exposure, or topic publisher creation fails.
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
    let durability = PostgresNodeDurability::from_pool(pool).await?;
    let started = boxed_startup(|| {
        start_meshed_over(durability, config, identity, signer, device_controllers)
    })
    .await;
    Ok(started?)
}

/// Start a full `--role all` meshed `selo-node` hub over an already-migrated PostgreSQL
/// `pool`, sharing the exact [`start_meshed_hub_with_directory`](crate::hub::start_meshed_hub_with_directory)
/// actor graph over [`PostgresNodeDurability`].
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if schema or durability validation, startup BADA
/// reconciliation, mesh startup, or exposure fails.
pub async fn start_meshed_postgres_hub_with_directory<Id, Signer>(
    pool: PgPool,
    config: HubNodeConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedPostgresHubNode<Id>, PostgresHubStartupError>
where
    Id: MeshIdentity + 'static,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let durability = PostgresNodeDurability::from_pool(pool).await?;
    let started = boxed_startup(|| {
        start_directory_wired_over(durability, config, identity, signer, directory)
    })
    .await;
    Ok(started?)
}

/// Start a role-selective meshed witness node (`--role witness` or `--role witness,router`)
/// over an already-migrated PostgreSQL `pool`, sharing the exact
/// [`start_meshed_witness`](crate::roles::start_meshed_witness) actor graph over
/// [`PostgresNodeDurability`].
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if schema or durability validation, mesh startup, or
/// topic publishing fails.
pub async fn start_meshed_postgres_witness<Id, Signer>(
    pool: PgPool,
    config: DedicatedWitnessConfig,
    identity: Id,
    signer: Signer,
    directory: RoleDirectoryWiring,
) -> Result<MeshedPostgresWitnessNode<Id>, PostgresHubStartupError>
where
    Id: MeshIdentity + 'static,
    Signer: WitnessSigner + Clone + Sync + 'static,
{
    let durability = PostgresNodeDurability::from_pool(pool).await?;
    let started =
        boxed_startup(|| start_witness_over(durability, config, identity, signer, directory)).await;
    Ok(started?)
}

/// Start a role-selective meshed service hub (`--role registrar,relay` or
/// `--role registrar,relay,router`) over an already-migrated PostgreSQL `pool`, sharing the
/// exact [`start_meshed_service_hub`](crate::roles::start_meshed_service_hub) actor graph over
/// [`PostgresNodeDurability`].
///
/// # Errors
/// Returns [`PostgresHubStartupError`] if schema or durability validation, startup BADA
/// reconciliation, mesh startup, or topic publishing fails.
pub async fn start_meshed_postgres_service_hub<Id>(
    pool: PgPool,
    config: ServiceHubConfig,
    identity: Id,
    directory: RoleDirectoryWiring,
) -> Result<MeshedPostgresServiceHubNode<Id>, PostgresHubStartupError>
where
    Id: MeshIdentity + 'static,
{
    let durability = PostgresNodeDurability::from_pool(pool).await?;
    let started =
        boxed_startup(|| start_service_hub_over(durability, config, identity, directory)).await;
    Ok(started?)
}
