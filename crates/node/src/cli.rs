//! `clap` CLI and environment configuration parser for `selo-node` (`HLD §8.4`).
//!
//! Uses `clap`'s builder API (compatible with workspace `#[forbid(clippy::cognitive_complexity)]`)
//! with automatic `--help`, `--version`, `SELO_*` environment bindings, strict unknown-flag
//! rejection, and cross-validated role/network topology rules.

use std::ffi::OsString;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::PossibleValuesParser;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use selo_actors::WitnessAdmissionPolicy;
use selo_core::InfraNodeAid;

use crate::{NodeRole, RoleParseError, RoutingMode, parse_roles};

/// Default deployment identifier when `--deployment` / `SELO_DEPLOYMENT` is omitted.
pub const DEFAULT_DEPLOYMENT: &str = "selo";

/// Default tenant identifier when `--tenant` / `SELO_TENANT` is omitted.
pub const DEFAULT_TENANT: &str = "selo";

/// Default fixed deployment verification epoch (`H1`: never bumped per KEL rotation).
pub const DEFAULT_VERIFICATION_EPOCH: u64 = 1;

/// Default maximum concurrent mesh sessions (`M4`).
pub const DEFAULT_MAX_SESSIONS: usize = 64;

/// Default directory refresh interval in seconds (`R2-H2`).
pub const DEFAULT_DIRECTORY_REFRESH_SECS: u64 = 30;

/// Default maximum directory record age in seconds (`R2-H2`).
pub const DEFAULT_DIRECTORY_MAX_AGE_SECS: u64 = 300;

/// Supported operational role profiles for a running `selo-node` daemon (`Answer (i)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRoleProfile {
    /// Dedicated KERI witness (`--role witness`, optional `router`).
    Witness {
        /// Whether Bombay two-hop forwarding is enabled (`witness,router`).
        routing: RoutingMode,
    },
    /// Service hub hosting registrar + E2EE relay (`--role registrar,relay`, optional `router`).
    ServiceHub {
        /// Whether Bombay two-hop forwarding is enabled (`registrar,relay,router`).
        routing: RoutingMode,
    },
    /// Single-box all-in-one node hosting witness + registrar + relay + router.
    AllRoles,
}

impl NodeRoleProfile {
    /// Validate a parsed role list into one supported role profile.
    ///
    /// # Errors
    /// Returns [`CliError::UnsupportedRoleCombination`] for unsupported role mixes
    /// (including standalone `watcher`, which has no feed and would report false `Unobserved`).
    pub fn from_roles(roles: &[NodeRole]) -> Result<Self, CliError> {
        let has = |role: NodeRole| roles.contains(&role);
        let witness = has(NodeRole::Witness);
        let registrar = has(NodeRole::Registrar);
        let relay = has(NodeRole::Relay);
        let watcher = has(NodeRole::Watcher);
        let routing = if has(NodeRole::Router) {
            RoutingMode::ForwardingEnabled
        } else {
            RoutingMode::DirectOnly
        };

        if witness && registrar && relay && watcher {
            return Ok(Self::AllRoles);
        }
        if witness && !registrar && !relay && !watcher {
            return Ok(Self::Witness { routing });
        }
        if !witness && registrar && relay && !watcher {
            return Ok(Self::ServiceHub { routing });
        }
        Err(CliError::UnsupportedRoleCombination {
            roles: roles.to_vec(),
        })
    }

    /// Routing policy for this role profile (`ForwardingEnabled` when `NodeRole::Router` is active).
    #[must_use]
    pub const fn routing_mode(self) -> RoutingMode {
        match self {
            Self::Witness { routing } | Self::ServiceHub { routing } => routing,
            Self::AllRoles => RoutingMode::ForwardingEnabled,
        }
    }

    /// Whether this role profile requires Bombay two-hop forwarding (`NodeRole::Router`).
    #[must_use]
    pub const fn forwarding_enabled(self) -> bool {
        matches!(self.routing_mode(), RoutingMode::ForwardingEnabled)
    }

    /// Canonical display string for readiness output and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Witness {
                routing: RoutingMode::DirectOnly,
            } => "witness",
            Self::Witness {
                routing: RoutingMode::ForwardingEnabled,
            } => "witness,router",
            Self::ServiceHub {
                routing: RoutingMode::DirectOnly,
            } => "registrar,relay",
            Self::ServiceHub {
                routing: RoutingMode::ForwardingEnabled,
            } => "registrar,relay,router",
            Self::AllRoles => "all",
        }
    }
}

/// Network topology mode selected via `--network` / `SELO_NETWORK`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkMode {
    /// Embedded mTLS Zenoh router (`Network::router`).
    Router,
    /// Peer-to-peer mesh node (`Network::peer`, default for dedicated witnesses).
    Peer,
    /// Outbound-only client (`Network::client`, forbids `--listen` and `router` role).
    Client,
}

/// Storage backend location selected via `--store` / `--data-dir` / `SELO_DATA_DIR`.
///
/// The V0.1a CLI daemon supports `Durability::SyncAll` Fjall (`fjall://<path>` or a local
/// directory path) so every meshed node runs full live `MeshDirectory` persistence, startup
/// BADA revocation reconciliation, and role-selective hosting (`F1`, `H2`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreTarget {
    /// Local `Durability::SyncAll` Fjall directory (`fjall://<path>` or plain `<path>`).
    Fjall(PathBuf),
}

/// Signer key material location selected via `--signer` / `--signer-seed-file`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignerSource {
    /// 32-byte raw or 64-char hex seed file for a non-transferable `Ed25519N` infra key.
    SeedFile(PathBuf),
}

/// Named witness endpoint entry (`<infra_aid>`) queried by the quorum resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessPeerRef {
    /// Non-transferable infrastructure AID of the witness node.
    pub witness_aid: InfraNodeAid,
}

/// Parsed CLI invocation action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CliAction {
    /// Validate configuration (including reading required config files) with zero writes.
    CheckConfig(Box<DaemonCliConfig>),
    /// Run the live `selo-node` daemon until stopped by signal or store fault.
    RunDaemon(Box<DaemonCliConfig>),
}

/// Fully parsed and cross-validated daemon configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonCliConfig {
    /// Validated operational role profile.
    pub profile: NodeRoleProfile,
    /// Durable storage backend target.
    pub store: StoreTarget,
    /// Non-transferable node identity signer source.
    pub signer: SignerSource,
    /// Mesh network layout mode.
    pub network_mode: NetworkMode,
    /// Loopback/network listen addresses (`host:port`).
    pub listen: Vec<String>,
    /// Upstream/peer connect addresses (`host:port`).
    pub connect: Vec<String>,
    /// PEM certificate path for mTLS.
    pub tls_cert: PathBuf,
    /// PEM private key path for mTLS.
    pub tls_key: PathBuf,
    /// PEM deployment root CA bundle path for mTLS.
    pub tls_ca: PathBuf,
    /// Path to file listing trusted deployment infrastructure AIDs.
    pub trusted_roots_file: PathBuf,
    /// Optional path to file carrying host-signed delegation grants for outbound calls.
    pub grants_file: Option<PathBuf>,
    /// Witness pool members queried by this node's quorum resolver.
    pub witnesses: Vec<WitnessPeerRef>,
    /// Witness admission policy (`designated-only` by default).
    pub admission: WitnessAdmissionPolicy,
    /// Deployment identifier.
    pub deployment: String,
    /// Tenant identifier.
    pub tenant: String,
    /// Optional tenant restriction enforced by Desktop routers on forwarding (`HLD §2.5`).
    pub tenant_scope: Option<String>,
    /// Fixed deployment-wide verification epoch (`H1`).
    pub verification_epoch: u64,
    /// Maximum concurrent mesh sessions (`M4`).
    pub max_sessions: NonZeroUsize,
    /// Optional readiness marker file written atomically once listening and exposed.
    pub ready_file: Option<PathBuf>,
    /// Periodic refresh cadence for known active directory entries (`R2-H2`).
    pub directory_refresh: Duration,
    /// Maximum age of a cached directory entry before `KeyLookupError::Stale` (`R2-H2`).
    pub directory_max_age: Duration,
}

/// Failure validating `selo-node` CLI arguments and domain constraints.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CliError {
    /// `clap` argument parsing failed (unknown flag, missing required option, bad value).
    #[error("{0}")]
    Clap(String),
    /// Parsing `--role` failed.
    #[error("invalid --role value: {0}")]
    InvalidRole(#[from] RoleParseError),
    /// Role combination is not supported by the daemon.
    #[error("unsupported role combination: {roles:?}")]
    UnsupportedRoleCombination {
        /// Parsed roles that could not be matched to a supported profile.
        roles: Vec<NodeRole>,
    },
    /// Missing signer flag (`--signer` or `--signer-seed-file`).
    #[error("missing required option: {0}")]
    MissingRequired(&'static str),
    /// Invalid `--store` URI scheme.
    #[error("unsupported --store target `{0}` (expected fjall://<path> or a local path)")]
    UnsupportedStore(String),
    /// Invalid `--signer` URI scheme.
    #[error(
        "unsupported --signer source `{0}` (expected seed-file://<path> or --signer-seed-file)"
    )]
    UnsupportedSigner(String),
    /// Invalid witness AID in `--witnesses`.
    #[error("invalid witness AID `{0}`")]
    InvalidWitnessAid(String),
    /// Contradictory network / role / endpoint combination.
    #[error("invalid network configuration: {0}")]
    InvalidNetworkTopology(&'static str),
    /// `ServiceHub` requires at least one witness pool member (`--witnesses`).
    #[error("role `{0}` requires at least one witness peer via --witnesses / SELO_WITNESSES")]
    MissingWitnessPool(&'static str),
}

/// Build the `clap` [`Command`] defining all `selo-node` flags, env vars, help, and version.
#[must_use]
pub fn build_cli_command() -> Command {
    Command::new("selo-node")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Pure-Bombay KERI witness, registrar, relay, and mesh router (zero HTTP/Axum)")
        .args(core_role_and_storage_args())
        .args(network_and_tls_args())
        .args(mesh_policy_args())
}

fn core_role_and_storage_args() -> [Arg; 7] {
    [
        Arg::new("role")
            .long("role")
            .env("SELO_ROLES")
            .required(true)
            .help("Role profile: witness | witness,router | registrar,relay | registrar,relay,router | all"),
        Arg::new("store")
            .long("store")
            .env("SELO_STORE")
            .help("Storage target URI (fjall://<path> or local path)"),
        Arg::new("data_dir")
            .long("data-dir")
            .env("SELO_DATA_DIR")
            .value_parser(value_parser!(PathBuf))
            .help("Fjall data directory when --store is not specified"),
        Arg::new("signer")
            .long("signer")
            .env("SELO_SIGNER")
            .help("Signer URI (seed-file://<path>)"),
        Arg::new("signer_seed_file")
            .long("signer-seed-file")
            .env("SELO_SIGNER_SEED_FILE")
            .value_parser(value_parser!(PathBuf))
            .help("Non-transferable Ed25519N seed file (32 raw bytes or 64 hex chars)"),
        Arg::new("ready_file")
            .long("ready-file")
            .env("SELO_READY_FILE")
            .value_parser(value_parser!(PathBuf))
            .help("Atomic JSON readiness marker file path"),
        Arg::new("check_config")
            .long("check-config")
            .action(ArgAction::SetTrue)
            .help("Validate flags and files without opening sockets or writing to disk"),
    ]
}

fn network_and_tls_args() -> [Arg; 8] {
    [
        Arg::new("network")
            .long("network")
            .env("SELO_NETWORK")
            .value_parser(PossibleValuesParser::new(["router", "peer", "client"]))
            .help("Mesh network layout (defaults to router when router role is active, else peer)"),
        Arg::new("listen")
            .long("listen")
            .env("SELO_LISTEN")
            .action(ArgAction::Append)
            .value_delimiter(',')
            .help("Repeatable listen address ([tls/]host:port)"),
        Arg::new("connect")
            .long("connect")
            .env("SELO_CONNECT")
            .action(ArgAction::Append)
            .value_delimiter(',')
            .help("Repeatable connect address ([tls/]host:port)"),
        Arg::new("tls_cert")
            .long("tls-cert")
            .env("SELO_TLS_CERT")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("PEM certificate path for mTLS"),
        Arg::new("tls_key")
            .long("tls-key")
            .env("SELO_TLS_KEY")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("PEM private key path for mTLS"),
        Arg::new("tls_ca")
            .long("tls-ca")
            .env("SELO_TLS_CA")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("PEM deployment root CA bundle path for mTLS"),
        Arg::new("trusted_roots_file")
            .long("trusted-roots-file")
            .env("SELO_TRUSTED_ROOTS_FILE")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("File listing pinned non-transferable deployment infrastructure roots"),
        Arg::new("grants_file")
            .long("grants-file")
            .env("SELO_GRANTS_FILE")
            .value_parser(value_parser!(PathBuf))
            .help("Optional JSON bundle of host-signed delegation grants (zero host private keys)"),
    ]
}

fn mesh_policy_args() -> [Arg; 9] {
    [
        Arg::new("witnesses")
            .long("witnesses")
            .env("SELO_WITNESSES")
            .action(ArgAction::Append)
            .value_delimiter(',')
            .help("Repeatable or comma-separated witness InfraNodeAid pool members"),
        Arg::new("admission")
            .long("admission")
            .env("SELO_ADMISSION")
            .default_value("designated-only")
            .value_parser(PossibleValuesParser::new(["designated-only", "accept-any"]))
            .help("Witness event admission policy"),
        Arg::new("deployment")
            .long("deployment")
            .env("SELO_DEPLOYMENT")
            .default_value(DEFAULT_DEPLOYMENT)
            .help("Deployment identifier"),
        Arg::new("tenant")
            .long("tenant")
            .env("SELO_TENANT")
            .default_value(DEFAULT_TENANT)
            .help("Tenant identifier"),
        Arg::new("tenant_scope")
            .long("tenant-scope")
            .env("SELO_TENANT_SCOPE")
            .help("Restrict Desktop Router forwarding strictly to one tenant (HLD §2.5)"),
        Arg::new("verification_epoch")
            .long("verification-epoch")
            .env("SELO_VERIFICATION_EPOCH")
            .default_value("1")
            .value_parser(value_parser!(u64))
            .help("Fixed deployment-wide verification epoch (H1)"),
        Arg::new("max_sessions")
            .long("max-sessions")
            .env("SELO_MAX_SESSIONS")
            .default_value("64")
            .value_parser(value_parser!(NonZeroUsize))
            .help("Maximum concurrent mesh sessions (M4)"),
        Arg::new("directory_refresh_secs")
            .long("directory-refresh-secs")
            .env("SELO_DIRECTORY_REFRESH_SECS")
            .default_value("30")
            .value_parser(value_parser!(NonZeroU64))
            .help("Periodic directory refresh cadence in seconds (R2-H2)"),
        Arg::new("directory_max_age_secs")
            .long("directory-max-age-secs")
            .env("SELO_DIRECTORY_MAX_AGE_SECS")
            .default_value("300")
            .value_parser(value_parser!(NonZeroU64))
            .help("Maximum cached key record age in seconds before Stale (R2-H2)"),
    ]
}

/// Parse an argument slice (including `argv[0]`) through `clap` into a validated [`CliAction`].
///
/// # Errors
/// Returns [`CliError`] on invalid flags, roles, URIs, witness AIDs, or network topology.
pub fn parse_cli_from<I, T>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = build_cli_command()
        .try_get_matches_from(args)
        .map_err(|err| CliError::Clap(err.to_string()))?;
    action_from_matches(&matches)
}

/// Convert `clap` [`ArgMatches`] into a cross-validated [`CliAction`].
///
/// # Errors
/// Returns [`CliError`] on invalid roles, URIs, witness AIDs, or contradictory network topology.
pub fn action_from_matches(matches: &ArgMatches) -> Result<CliAction, CliError> {
    let role_raw = matches
        .get_one::<String>("role")
        .ok_or(CliError::MissingRequired("--role"))?;
    let roles = parse_roles(role_raw)?;
    let profile = NodeRoleProfile::from_roles(&roles)?;
    let store = resolve_store(
        matches.get_one::<String>("store").cloned(),
        matches.get_one::<PathBuf>("data_dir").cloned(),
    )?;
    let signer = resolve_signer(
        matches.get_one::<String>("signer").cloned(),
        matches.get_one::<PathBuf>("signer_seed_file").cloned(),
    )?;
    let network_mode = resolve_network_mode(matches.get_one::<String>("network"), profile);
    let listen = collect_endpoints(matches, "listen");
    let connect = collect_endpoints(matches, "connect");
    validate_topology(profile, network_mode, &listen, &connect)?;

    let config = build_config_from_matches(
        matches,
        profile,
        store,
        signer,
        network_mode,
        listen,
        connect,
    )?;
    Ok(if matches.get_flag("check_config") {
        CliAction::CheckConfig(Box::new(config))
    } else {
        CliAction::RunDaemon(Box::new(config))
    })
}

fn build_config_from_matches(
    matches: &ArgMatches,
    profile: NodeRoleProfile,
    store: StoreTarget,
    signer: SignerSource,
    network_mode: NetworkMode,
    listen: Vec<String>,
    connect: Vec<String>,
) -> Result<DaemonCliConfig, CliError> {
    let tls_cert = required_path(matches, "tls_cert", "--tls-cert")?;
    let tls_key = required_path(matches, "tls_key", "--tls-key")?;
    let tls_ca = required_path(matches, "tls_ca", "--tls-ca")?;
    let trusted_roots_file = required_path(matches, "trusted_roots_file", "--trusted-roots-file")?;
    let witnesses = parse_witness_refs(collect_strings(matches, "witnesses"))?;
    if matches!(profile, NodeRoleProfile::ServiceHub { .. }) && witnesses.is_empty() {
        return Err(CliError::MissingWitnessPool(profile.label()));
    }
    let admission = match matches.get_one::<String>("admission").map(String::as_str) {
        Some("accept-any") => WitnessAdmissionPolicy::AcceptAnyValidEvent,
        _ => WitnessAdmissionPolicy::DesignatedWitnessOnly,
    };
    let deployment = matches
        .get_one::<String>("deployment")
        .cloned()
        .unwrap_or_else(|| DEFAULT_DEPLOYMENT.to_owned());
    let tenant = matches
        .get_one::<String>("tenant")
        .cloned()
        .unwrap_or_else(|| DEFAULT_TENANT.to_owned());
    let verification_epoch = matches
        .get_one::<u64>("verification_epoch")
        .copied()
        .unwrap_or(DEFAULT_VERIFICATION_EPOCH);
    let max_sessions = matches
        .get_one::<NonZeroUsize>("max_sessions")
        .copied()
        .unwrap_or(NonZeroUsize::new(DEFAULT_MAX_SESSIONS).unwrap_or(NonZeroUsize::MIN));
    let refresh_secs = matches
        .get_one::<NonZeroU64>("directory_refresh_secs")
        .copied()
        .unwrap_or(NonZeroU64::new(DEFAULT_DIRECTORY_REFRESH_SECS).unwrap_or(NonZeroU64::MIN));
    let max_age_secs = matches
        .get_one::<NonZeroU64>("directory_max_age_secs")
        .copied()
        .unwrap_or(NonZeroU64::new(DEFAULT_DIRECTORY_MAX_AGE_SECS).unwrap_or(NonZeroU64::MIN));

    Ok(DaemonCliConfig {
        profile,
        store,
        signer,
        network_mode,
        listen,
        connect,
        tls_cert,
        tls_key,
        tls_ca,
        trusted_roots_file,
        grants_file: matches.get_one::<PathBuf>("grants_file").cloned(),
        witnesses,
        admission,
        deployment,
        tenant,
        tenant_scope: matches.get_one::<String>("tenant_scope").cloned(),
        verification_epoch,
        max_sessions,
        ready_file: matches.get_one::<PathBuf>("ready_file").cloned(),
        directory_refresh: Duration::from_secs(refresh_secs.get()),
        directory_max_age: Duration::from_secs(max_age_secs.get()),
    })
}

fn required_path(matches: &ArgMatches, id: &str, flag: &'static str) -> Result<PathBuf, CliError> {
    matches
        .get_one::<PathBuf>(id)
        .cloned()
        .ok_or(CliError::MissingRequired(flag))
}

fn collect_strings(matches: &ArgMatches, id: &str) -> Vec<String> {
    matches
        .get_many::<String>(id)
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default()
}

fn collect_endpoints(matches: &ArgMatches, id: &str) -> Vec<String> {
    collect_strings(matches, id)
        .into_iter()
        .map(|entry| {
            let trimmed = entry.trim();
            trimmed.strip_prefix("tls/").unwrap_or(trimmed).to_owned()
        })
        .filter(|entry| !entry.is_empty())
        .collect()
}

fn resolve_network_mode(raw: Option<&String>, profile: NodeRoleProfile) -> NetworkMode {
    match raw.map(String::as_str) {
        Some("router") => NetworkMode::Router,
        Some("peer") => NetworkMode::Peer,
        Some("client") => NetworkMode::Client,
        _ if profile.forwarding_enabled() => NetworkMode::Router,
        _ => NetworkMode::Peer,
    }
}

/// Strip credentials, authority, and path from a URI so error messages never leak
/// embedded passwords or query tokens to container logs (`N3`).
fn redact_uri_scheme(uri: &str) -> String {
    if let Some((scheme, _rest)) = uri.split_once("://") {
        format!("{scheme}://<redacted>")
    } else {
        String::from("<redacted>")
    }
}

fn resolve_store(
    store_uri: Option<String>,
    data_dir: Option<PathBuf>,
) -> Result<StoreTarget, CliError> {
    if let Some(uri) = store_uri {
        if let Some(path) = uri.strip_prefix("fjall://") {
            if path.is_empty() {
                return Err(CliError::UnsupportedStore(String::from("fjall://")));
            }
            return Ok(StoreTarget::Fjall(PathBuf::from(path)));
        }
        if uri.starts_with("postgres://") || uri.starts_with("postgresql://") {
            let scheme = uri.split_once("://").map_or("postgres", |(s, _)| s);
            return Err(CliError::UnsupportedStore(format!(
                "{scheme}://<redacted> (selo-node CLI daemon currently requires fjall://<path>; \
                 PostgreSQL storage is available via the selo-node library API pending V0.1b \
                 Postgres MeshDirectoryStore)"
            )));
        }
        if uri.contains("://") {
            return Err(CliError::UnsupportedStore(redact_uri_scheme(&uri)));
        }
        return Ok(StoreTarget::Fjall(PathBuf::from(uri)));
    }
    Ok(StoreTarget::Fjall(
        data_dir.unwrap_or_else(|| PathBuf::from("./selo-data")),
    ))
}

fn resolve_signer(
    signer_uri: Option<String>,
    seed_file: Option<PathBuf>,
) -> Result<SignerSource, CliError> {
    if let Some(path) = seed_file {
        return Ok(SignerSource::SeedFile(path));
    }
    let Some(uri) = signer_uri else {
        return Err(CliError::MissingRequired("--signer-seed-file"));
    };
    if let Some(path) = uri.strip_prefix("seed-file://") {
        if path.is_empty() {
            return Err(CliError::UnsupportedSigner(String::from("seed-file://")));
        }
        return Ok(SignerSource::SeedFile(PathBuf::from(path)));
    }
    Err(CliError::UnsupportedSigner(redact_uri_scheme(&uri)))
}

fn validate_topology(
    profile: NodeRoleProfile,
    mode: NetworkMode,
    listen: &[String],
    connect: &[String],
) -> Result<(), CliError> {
    if profile.forwarding_enabled() && mode != NetworkMode::Router {
        return Err(CliError::InvalidNetworkTopology(
            "router role requires --network router",
        ));
    }
    match mode {
        NetworkMode::Router if listen.is_empty() => Err(CliError::InvalidNetworkTopology(
            "--network router requires at least one --listen address",
        )),
        NetworkMode::Peer if listen.is_empty() && connect.is_empty() => {
            Err(CliError::InvalidNetworkTopology(
                "--network peer requires at least one --listen or --connect address",
            ))
        }
        NetworkMode::Client if !listen.is_empty() => Err(CliError::InvalidNetworkTopology(
            "--network client forbids --listen addresses",
        )),
        NetworkMode::Client if connect.is_empty() => Err(CliError::InvalidNetworkTopology(
            "--network client requires at least one --connect address",
        )),
        NetworkMode::Router | NetworkMode::Peer | NetworkMode::Client => Ok(()),
    }
}

fn parse_witness_refs(raw: Vec<String>) -> Result<Vec<WitnessPeerRef>, CliError> {
    let mut witnesses = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let witness_aid = InfraNodeAid::parse(trimmed)
            .map_err(|_malformed| CliError::InvalidWitnessAid(trimmed.to_owned()))?;
        if !witnesses
            .iter()
            .any(|existing: &WitnessPeerRef| existing.witness_aid == witness_aid)
        {
            witnesses.push(WitnessPeerRef { witness_aid });
        }
    }
    Ok(witnesses)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{
        CliAction, CliError, NetworkMode, NodeRoleProfile, RoutingMode, StoreTarget, parse_cli_from,
    };

    #[test]
    fn clap_rejects_unknown_argument() {
        let err = parse_cli_from(["selo-node", "--role", "witness", "--bogus"]);
        assert!(matches!(err, Err(CliError::Clap(_))));
    }

    #[test]
    fn rejects_standalone_watcher_role() {
        let err = parse_cli_from([
            "selo-node",
            "--role",
            "watcher",
            "--signer-seed-file",
            "/tmp/seed",
            "--tls-cert",
            "/tmp/c",
            "--tls-key",
            "/tmp/k",
            "--tls-ca",
            "/tmp/ca",
            "--trusted-roots-file",
            "/tmp/roots",
            "--connect",
            "127.0.0.1:7447",
        ]);
        assert!(matches!(
            err,
            Err(CliError::UnsupportedRoleCombination { .. })
        ));
    }

    #[test]
    fn witness_defaults_to_peer_mode_and_strips_tls_prefix() -> Result<(), Box<dyn Error>> {
        let action = parse_cli_from([
            "selo-node",
            "--role",
            "witness",
            "--store",
            "fjall:///var/lib/selo",
            "--signer",
            "seed-file:///run/secrets/seed",
            "--connect",
            "tls/10.0.1.2:7447",
            "--tls-cert",
            "/etc/tls/cert.pem",
            "--tls-key",
            "/etc/tls/key.pem",
            "--tls-ca",
            "/etc/tls/ca.pem",
            "--trusted-roots-file",
            "/etc/selo/roots.txt",
            "--check-config",
        ])?;
        let CliAction::CheckConfig(cfg) = action else {
            return Err("expected CheckConfig".into());
        };
        assert_eq!(
            cfg.profile,
            NodeRoleProfile::Witness {
                routing: RoutingMode::DirectOnly
            }
        );
        assert_eq!(cfg.network_mode, NetworkMode::Peer);
        assert_eq!(cfg.connect, vec!["10.0.1.2:7447".to_owned()]);
        assert_eq!(cfg.store, StoreTarget::Fjall("/var/lib/selo".into()));
        Ok(())
    }

    #[test]
    fn postgres_uri_fails_closed_in_cli_daemon() {
        let err = parse_cli_from([
            "selo-node",
            "--role",
            "witness",
            "--store",
            "postgres://selo:pass@localhost/selo",
            "--signer-seed-file",
            "/tmp/seed",
            "--connect",
            "127.0.0.1:7447",
            "--tls-cert",
            "/tmp/c",
            "--tls-key",
            "/tmp/k",
            "--tls-ca",
            "/tmp/ca",
            "--trusted-roots-file",
            "/tmp/roots",
            "--check-config",
        ]);
        assert!(matches!(err, Err(CliError::UnsupportedStore(_))));
        if let Err(err) = err {
            let rendered = err.to_string();
            assert!(
                !rendered.contains("pass") && !rendered.contains("localhost"),
                "error output must redact Postgres credentials/host: {rendered}"
            );
            assert!(rendered.contains("postgres://<redacted>"));
        }
    }

    #[test]
    fn client_mode_forbids_listen_and_router_role() {
        let listen_err = parse_cli_from([
            "selo-node",
            "--role",
            "witness",
            "--network",
            "client",
            "--listen",
            "127.0.0.1:7447",
            "--connect",
            "127.0.0.1:7448",
            "--signer-seed-file",
            "/tmp/seed",
            "--tls-cert",
            "/tmp/c",
            "--tls-key",
            "/tmp/k",
            "--tls-ca",
            "/tmp/ca",
            "--trusted-roots-file",
            "/tmp/roots",
        ]);
        assert!(matches!(
            listen_err,
            Err(CliError::InvalidNetworkTopology(_))
        ));

        let router_err = parse_cli_from([
            "selo-node",
            "--role",
            "witness,router",
            "--network",
            "client",
            "--connect",
            "127.0.0.1:7448",
            "--signer-seed-file",
            "/tmp/seed",
            "--tls-cert",
            "/tmp/c",
            "--tls-key",
            "/tmp/k",
            "--tls-ca",
            "/tmp/ca",
            "--trusted-roots-file",
            "/tmp/roots",
        ]);
        assert!(matches!(
            router_err,
            Err(CliError::InvalidNetworkTopology(_))
        ));
    }
}
