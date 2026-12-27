//! Serving a role over a PostgreSQL store: connecting, bringing the schema up to date when
//! asked (`--migrate-on-start`, `--migrate-only`), and otherwise refusing a schema that is not
//! migrated or a server whose durability is weakened.

use bombay::actors::external::{Outcome, Service};
use selo_actors::{LoadDirectoryState, StoreFault};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor as _, PgPool};

use super::inputs::ValidatedInputs;
use super::serve::{BootstrappedNode, RoleStore, bootstrap_launch, serve_role};
use super::{DaemonError, ShutdownSignals};
use crate::cli::{DaemonCliConfig, MigrationMode, PostgresUrl};
use crate::mesh_directory::LoadedDirectoryState;
use crate::postgres::{PostgresMeshDirectoryStore, PostgresNodeDurability};
use crate::readiness::ReadinessGate;

/// Raises a session that would acknowledge a commit before every flush its server waits for by
/// default. The daemon chooses its own sessions' durability, so a weaker default of the server,
/// the database or the role does not keep it from starting.
const DURABLE_SESSION: &str = "SELECT pg_catalog.set_config('synchronous_commit', 'on', false) \
     WHERE pg_catalog.current_setting('synchronous_commit') IN ('off', 'local', 'remote_write')";

/// Connect to the PostgreSQL store at `url`, over sessions that commit durably.
async fn connect(config: &DaemonCliConfig, url: &PostgresUrl) -> Result<PgPool, DaemonError> {
    PgPoolOptions::new()
        .acquire_timeout(config.open_timeout)
        .after_connect(|session, _pool| {
            Box::pin(async move { session.execute(DURABLE_SESSION).await.map(drop) })
        })
        .connect(url.expose())
        .await
        .map_err(DaemonError::PostgresConnect)
}

/// Migrate the PostgreSQL store at `url`, for `--migrate-only`.
///
/// # Errors
/// Returns [`DaemonError`] if the database is unreachable or migration fails.
pub(super) async fn migrate_store(
    config: &DaemonCliConfig,
    url: &PostgresUrl,
) -> Result<(), DaemonError> {
    let pool = connect(config, url).await?;
    let migrated = PostgresNodeDurability::migrate(&pool)
        .await
        .map_err(DaemonError::PostgresStorage);
    pool.close().await;
    migrated?;
    println!("selo-node migrated store=postgres");
    Ok(())
}

/// Connect to the PostgreSQL store at `url`, settle its schema as `config` asks, and serve the
/// configured role over it.
///
/// # Errors
/// Returns [`DaemonError`] if the database is unreachable, migration fails, the schema is not
/// migrated or durability is weakened, or serving the role fails.
pub(super) async fn run_postgres_daemon(
    config: &DaemonCliConfig,
    url: &PostgresUrl,
    inputs: ValidatedInputs,
    readiness: ReadinessGate,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let pool = connect(config, url).await?;
    let settled = settle_schema(config.migration, &pool).await;
    closing_on_error(&pool, settled).await?;
    let loaded = load_directory(&pool).await;
    let loaded = closing_on_error(&pool, loaded).await?;
    let launched = bootstrap_launch(config, inputs, loaded, readiness);
    let BootstrappedNode {
        launch,
        witness_key,
    } = closing_on_error(&pool, launched).await?;
    serve_role(launch, RoleStore::Postgres(pool), witness_key, signals).await
}

/// Migrate both schemas when `mode` asks for it; a validating start checks the schema when the
/// store is opened.
async fn settle_schema(mode: MigrationMode, pool: &PgPool) -> Result<(), DaemonError> {
    match mode {
        MigrationMode::ValidateOnly => Ok(()),
        MigrationMode::MigrateThenServe | MigrationMode::MigrateThenExit => {
            PostgresNodeDurability::migrate(pool)
                .await
                .map_err(DaemonError::PostgresStorage)
        }
    }
}

/// Open the store over `pool`, failing closed on an unmigrated schema or weakened durability,
/// and read the node's mesh directory.
async fn load_directory(pool: &PgPool) -> Result<LoadedDirectoryState, DaemonError> {
    let durability = PostgresNodeDurability::from_pool(pool.clone())
        .await
        .map_err(DaemonError::PostgresStorage)?;
    let mut directory = durability.side_tables().mesh_directory();
    let runner = Service::<LoadDirectoryState, StoreFault>::prepare(&mut directory);
    match <PostgresMeshDirectoryStore as Service<LoadDirectoryState, StoreFault>>::run(
        runner,
        LoadDirectoryState,
    )
    .await
    {
        Outcome::Completed(loaded) => Ok(loaded),
        Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
            Err(DaemonError::PostgresDirectory(reason))
        }
    }
}

/// `result`, after closing `pool` if it is an error.
async fn closing_on_error<T>(
    pool: &PgPool,
    result: Result<T, DaemonError>,
) -> Result<T, DaemonError> {
    if result.is_err() {
        pool.close().await;
    }
    result
}
