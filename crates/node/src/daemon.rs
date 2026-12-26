//! PID-1 daemon lifecycle for `selo-node` (`M5`: pre-storage SIGINT+SIGTERM installation,
//! stale readiness cleanup, zero-write `--check-config`, `NamedTempFile` atomic readiness
//! marker hidden while the witness key custody cannot sign, guaranteed shutdown on readiness
//! failure, periodic directory refresh, non-zero exit on `FailClosedShutdown`, and PostgreSQL
//! schema migration or fail-closed validation before serving).

mod inputs;
#[cfg(feature = "postgres")]
mod postgres;
mod serve;
mod signer;

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bombay::prelude::{ShutdownError, StartupError};
#[cfg(feature = "postgres")]
use selo_actors::StoreFault;
use selo_bombay::SeloIdentityError;
use selo_core::InfraNodeAid;
use tokio::task::{JoinError, spawn_blocking};

use self::inputs::{ValidatedInputs, load_validated_inputs};
use self::serve::{BootstrappedNode, RoleStore, bootstrap_launch, serve_role};
#[cfg(feature = "postgres")]
use crate::cli::MigrationMode;
use crate::cli::{DaemonCliConfig, NodeRoleProfile, StoreTarget};
use crate::hub::HubStartupError;
use crate::kms_custody::KmsCustodyError;
use crate::mesh_directory::GrantBundleError;
#[cfg(feature = "postgres")]
use crate::postgres::{PostgresHubShutdownError, PostgresHubStartupError, PostgresStorageFault};
use crate::readiness::{ReadinessError, ReadinessGate, StartedReadiness};
use crate::side_tables::SideTables;
use crate::storage::NodeStorageLayout;
use crate::telemetry::{
    OtlpTelemetryConfig, OtlpTelemetryError, OtlpTelemetryGuard, init_otlp_telemetry,
};

const OTLP_SERVICE_NAME: &str = "selo-node";
const OTLP_EXPORT_INTERVAL: Duration = Duration::from_secs(60);
const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure validating or running a `selo-node` daemon instance.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Reading a required config, seed, TLS, or roots file failed.
    #[error("failed reading `{path}`: {source}")]
    ReadFile {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The readiness marker could not be brought in line with the node's state.
    #[error("readiness marker error: {0}")]
    Readiness(#[from] ReadinessError),
    /// The readiness actor did not start.
    #[error("readiness actor startup error: {0}")]
    ReadinessStart(#[source] StartupError),
    /// The readiness actor did not stop cleanly.
    #[error("readiness actor shutdown error: {0}")]
    ReadinessStop(#[source] ShutdownError),
    /// Signer seed file was not 32 raw bytes or 64 valid hex characters, or had unsafe mode.
    #[error("invalid signer seed in `{path}`: {detail}")]
    InvalidSeed {
        /// Seed file path.
        path: PathBuf,
        /// Diagnostic reason (never includes secret bytes).
        detail: &'static str,
    },
    /// Trusted roots file was empty or contained a malformed `InfraNodeAid`.
    #[error("invalid trusted root AID `{value}`")]
    InvalidTrustedRoot {
        /// Offending line/token.
        value: String,
    },
    /// Bombay identity or deployment root verification failed fail-closed.
    #[error("mesh identity error: {0}")]
    Identity(#[source] SeloIdentityError),
    /// Converting a KERI AID to a Bombay mesh node identifier failed.
    #[error("mesh AID error: {0}")]
    MeshAid(#[source] selo_bombay::MeshAidError),
    /// Signing key or custody error.
    #[error("signer error: {0}")]
    Custody(#[source] selo_core::CustodyError),
    /// Loading signed delegation grants failed.
    #[error("delegation grant bundle error: {0}")]
    Grants(#[source] GrantBundleError),
    /// Invalid Bombay deployment/tenant/topic name.
    #[error("invalid mesh name `{value}`: {detail}")]
    InvalidName {
        /// Input text.
        value: String,
        /// Validation error detail.
        detail: String,
    },
    /// Opening side tables or starting the role application failed.
    #[error("node startup error: {0}")]
    Startup(Box<HubStartupError>),
    /// Opening side tables failed before startup.
    #[error("side-table initialization error: {0}")]
    SideTables(#[from] crate::side_tables::SideTableFault),
    /// Graceful shutdown reported an error.
    #[error("node shutdown error: {0}")]
    Shutdown(#[from] crate::hub::HubShutdownError),
    /// Node stopped unexpectedly (e.g., `FailClosedShutdown` on a durable store fault, `M5`).
    #[error("node stopped unexpectedly before shutdown signal (store fault or actor failure)")]
    UnexpectedStop,
    /// The KMS witness key could not be reached or is not the expected witness's.
    #[error("KMS witness signer error: {0}")]
    KmsCustody(#[source] KmsCustodyError),
    /// Starting or stopping the OTLP telemetry export failed.
    #[error("OTLP telemetry error: {0}")]
    Telemetry(#[source] OtlpTelemetryError),
    /// The thread flushing the OTLP telemetry export at shutdown did not finish.
    #[error("OTLP telemetry flush thread failed: {0}")]
    TelemetryFlush(#[source] JoinError),
    /// The configuration asks for something this build does not serve.
    #[error("this build of selo-node does not serve {option}")]
    UnservedOption {
        /// What it asks for.
        option: &'static str,
    },
    /// The node's mesh authority would expire past the end of representable time.
    #[error("the node's mesh authority expiry overflows")]
    AuthorityExpiryOverflow,
    /// The readiness marker's contents did not encode.
    #[error("the readiness marker did not encode: {0}")]
    ReadinessEncoding(#[source] serde_json::Error),
    /// The PostgreSQL store could not be reached.
    #[cfg(feature = "postgres")]
    #[error("connecting to the PostgreSQL store failed: {0}")]
    PostgresConnect(#[source] sqlx::Error),
    /// Migrating, or validating the schema and durability of, the PostgreSQL store failed.
    #[cfg(feature = "postgres")]
    #[error("PostgreSQL store error: {0}")]
    PostgresStorage(#[source] PostgresStorageFault),
    /// Reading the node's mesh directory from the PostgreSQL store failed.
    #[cfg(feature = "postgres")]
    #[error("reading the mesh directory from PostgreSQL failed: {0}")]
    PostgresDirectory(#[source] StoreFault),
    /// Starting a role over the PostgreSQL store failed.
    #[cfg(feature = "postgres")]
    #[error("node startup error: {0}")]
    PostgresStartup(Box<PostgresHubStartupError>),
    /// Stopping a role over the PostgreSQL store reported an error.
    #[cfg(feature = "postgres")]
    #[error("node shutdown error: {0}")]
    PostgresShutdown(#[from] PostgresHubShutdownError),
}

impl From<HubStartupError> for DaemonError {
    fn from(err: HubStartupError) -> Self {
        Self::Startup(Box::new(err))
    }
}

#[cfg(feature = "postgres")]
impl From<PostgresHubStartupError> for DaemonError {
    fn from(err: PostgresHubStartupError) -> Self {
        Self::PostgresStartup(Box::new(err))
    }
}

/// Validated non-secret inputs produced by [`validate_daemon_config`] (`--check-config`).
#[derive(Clone, Debug)]
pub struct ValidatedNodeSummary {
    /// Non-transferable infrastructure AID derived from `--signer-seed-file`.
    pub aid: InfraNodeAid,
    /// Validated operational role profile.
    pub profile: NodeRoleProfile,
    /// Number of pinned deployment infrastructure roots.
    pub trusted_root_count: usize,
}

/// Validate every CLI option, seed file (`0600` on Unix), TLS file readability, trusted
/// roots pin, and optional grant bundle with ZERO filesystem writes and ZERO sockets opened (`M5`).
///
/// # Errors
/// Returns [`DaemonError`] if any file is unreadable, malformed, or not pinned in trusted roots.
pub fn validate_daemon_config(
    config: &DaemonCliConfig,
) -> Result<ValidatedNodeSummary, DaemonError> {
    let inputs = load_validated_inputs(config)?;
    Ok(ValidatedNodeSummary {
        aid: inputs.self_aid,
        profile: config.profile,
        trusted_root_count: inputs.trusted_roots.len(),
    })
}

/// Run the live `selo-node` daemon until `SIGINT`/`SIGTERM` or unexpected `FailClosedShutdown`.
///
/// With a PostgreSQL store and `--migrate-only`, migrate the schema and return without opening
/// a mesh socket or touching the readiness marker.
///
/// # Errors
/// Returns [`DaemonError`] on invalid config, store migration or validation failure, startup
/// failure, unexpected store-fault stop (ensuring non-zero exit code per `M5`), or shutdown
/// error.
pub async fn run_daemon(config: DaemonCliConfig) -> Result<(), DaemonError> {
    // A migration runs beside a node that may be serving, whose marker is not its to remove.
    #[cfg(feature = "postgres")]
    if let (MigrationMode::MigrateThenExit, StoreTarget::Postgres { url }) =
        (config.migration, &config.store)
    {
        load_validated_inputs(&config).map(drop)?;
        return postgres::migrate_store(&config, url).await;
    }

    // M5: Delete any stale readiness marker before opening storage or sockets.
    remove_ready_file(config.ready_file.as_deref());

    // M5: Install both SIGINT and SIGTERM handlers BEFORE opening storage (PID 1 safety).
    let mut signals = ShutdownSignals::install()?;

    let inputs = load_validated_inputs(&config)?;
    let telemetry = start_telemetry(&config)?;
    let started = match ReadinessGate::start(config.ready_file.clone()).await {
        Ok(started) => started,
        Err(refused) => {
            let flushed = stop_telemetry(telemetry).await;
            return Err::<(), _>(DaemonError::ReadinessStart(refused)).and(flushed);
        }
    };
    let StartedReadiness {
        gate: readiness,
        host: readiness_host,
    } = started;
    let outcome = match &config.store {
        StoreTarget::Fjall(data_dir) => {
            Box::pin(run_fjall_daemon(
                &config,
                data_dir,
                inputs,
                readiness,
                &mut signals,
            ))
            .await
        }
        #[cfg(feature = "postgres")]
        StoreTarget::Postgres { url } => {
            Box::pin(postgres::run_postgres_daemon(
                &config,
                url,
                inputs,
                readiness,
                &mut signals,
            ))
            .await
        }
        #[cfg(not(feature = "postgres"))]
        StoreTarget::Postgres { .. } => Err(DaemonError::UnservedOption {
            option: "a PostgreSQL store",
        }),
    };
    let readiness_stopped = readiness_host
        .stop()
        .await
        .map_err(DaemonError::ReadinessStop);
    let flushed = stop_telemetry(telemetry).await;
    outcome.and(readiness_stopped).and(flushed)
}

fn start_telemetry(config: &DaemonCliConfig) -> Result<Option<OtlpTelemetryGuard>, DaemonError> {
    config
        .otlp_endpoint
        .as_ref()
        .map(|endpoint| {
            init_otlp_telemetry(&OtlpTelemetryConfig {
                endpoint: endpoint.clone(),
                service_name: OTLP_SERVICE_NAME.to_owned(),
                export_interval: OTLP_EXPORT_INTERVAL,
                export_timeout: OTLP_EXPORT_TIMEOUT,
            })
            .map_err(DaemonError::Telemetry)
        })
        .transpose()
}

async fn stop_telemetry(telemetry: Option<OtlpTelemetryGuard>) -> Result<(), DaemonError> {
    let Some(guard) = telemetry else {
        return Ok(());
    };
    spawn_blocking(move || guard.shutdown())
        .await
        .map_err(DaemonError::TelemetryFlush)?
        .map_err(DaemonError::Telemetry)
}

async fn run_fjall_daemon(
    config: &DaemonCliConfig,
    data_dir: &Path,
    inputs: ValidatedInputs,
    readiness: ReadinessGate,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let layout = NodeStorageLayout::under(data_dir);
    let loaded = {
        let side_tables = SideTables::open(layout.side_tables_dir()).await?;
        side_tables.mesh_directory().load_all().await?
    };
    let BootstrappedNode {
        launch,
        witness_key,
    } = bootstrap_launch(config, inputs, loaded, readiness)?;
    serve_role(launch, RoleStore::Fjall(data_dir), witness_key, signals).await
}

/// The signals that stop the daemon.
pub(super) struct ShutdownSignals {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> Result<Self, DaemonError> {
        #[cfg(unix)]
        let sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .map_err(|source| DaemonError::ReadFile {
                path: PathBuf::from("SIGINT"),
                source,
            })?;
        #[cfg(unix)]
        let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|source| DaemonError::ReadFile {
                path: PathBuf::from("SIGTERM"),
                source,
            })?;
        Ok(Self {
            #[cfg(unix)]
            sigint,
            #[cfg(unix)]
            sigterm,
        })
    }

    pub(super) async fn recv(&mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => {}
                _ = self.sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

fn remove_ready_file(ready_file: Option<&Path>) {
    let Some(path) = ready_file else { return };
    match fs::remove_file(path) {
        Err(fault) if fault.kind() != io::ErrorKind::NotFound => tracing::warn!(
            path = %path.display(),
            error = &fault as &(dyn Error + 'static),
            "a stale readiness marker was not removed"
        ),
        Ok(()) | Err(_) => {}
    }
}
