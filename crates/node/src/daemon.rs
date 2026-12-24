//! PID-1 daemon lifecycle for `selo-node` (`M5`: pre-storage SIGINT+SIGTERM installation,
//! stale readiness cleanup, zero-write `--check-config`, `0600` seed permission check with
//! `Zeroizing` + `hex` decoding, `NamedTempFile` atomic readiness marker, guaranteed shutdown
//! on readiness failure, periodic directory refresh, and non-zero exit on `FailClosedShutdown`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, DeploymentId, DiscoveryEpoch, IdentityNameError, NodeAid, PrincipalAid,
    TenantId, TopicName, VerificationEpoch,
};
use bombay::remote::{ConnectionEndpoints, CredentialSource, Network, WireProfile};
use selo_actors::SoftwareWitnessSigner;
use selo_bombay::{
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, SeloIdentityError, SeloMeshConfig, SeloMeshIdentity,
    SeloTopic, TopicPublicationGrant, bootstrap_infra_node_aid, infra_mesh_node,
    verify_deployment_roots,
};
use selo_core::{InfraNodeAid, KeyAlgorithm, KeyTransferability, SecretSeed, SoftwareKeyPair};
use serde::Serialize;
use tempfile::NamedTempFile;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::cli::{DaemonCliConfig, NetworkMode, NodeRoleProfile, SignerSource, StoreTarget};
use crate::hub::{HubNodeConfig, HubStartupError, RoutingMode, start_meshed_hub_with_directory};
use crate::mesh_directory::{
    FileDelegationSource, GrantBundleError, LiveDirectoryConfig, LiveKeyDirectory,
    MeshDirectorySnapshot, NodeAuthorityConfig, NodeMeshAuthority, unix_authority_now,
};
use crate::registrar::RegistrarRoleConfig;
use crate::relay::RelayRoleConfig;
use crate::roles::{
    DedicatedWitnessConfig, RoleDirectoryWiring, ServiceHubConfig, start_meshed_service_hub,
    start_meshed_witness,
};
use crate::side_tables::SideTables;
use crate::storage::NodeStorageLayout;
use crate::witness::WitnessRoleConfig;

const PROOF_TTL_SECS: NonZeroU64 = match NonZeroU64::new(60) {
    Some(secs) => secs,
    None => unreachable!(),
};
const DISCOVERY_TTL_MILLIS: NonZeroU64 = match NonZeroU64::new(30_000) {
    Some(ms) => ms,
    None => unreachable!(),
};
const AUTHORITY_VALIDITY_SECS: u64 = 365 * 24 * 3_600;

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
        source: std::io::Error,
    },
    /// Writing or removing the readiness marker failed.
    #[error("readiness marker I/O failed at `{path}`: {source}")]
    ReadyFile {
        /// Readiness file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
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
}

impl From<HubStartupError> for DaemonError {
    fn from(err: HubStartupError) -> Self {
        Self::Startup(Box::new(err))
    }
}

type DaemonMeshIdentity =
    SeloMeshIdentity<SoftwareKeyPair, LiveKeyDirectory, FileDelegationSource, NodeMeshAuthority>;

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

#[derive(Serialize)]
struct ReadinessMarker<'a> {
    aid: &'a str,
    roles: &'a str,
    listen: &'a [String],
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
/// # Errors
/// Returns [`DaemonError`] on invalid config, startup failure, unexpected store-fault stop
/// (ensuring non-zero exit code per `M5`), or shutdown error.
pub async fn run_daemon(config: DaemonCliConfig) -> Result<(), DaemonError> {
    // M5: Delete any stale readiness marker before opening storage or sockets.
    remove_ready_file(config.ready_file.as_deref());

    // M5: Install both SIGINT and SIGTERM handlers BEFORE opening storage (PID 1 safety).
    let mut signals = ShutdownSignals::install()?;

    let inputs = load_validated_inputs(&config)?;
    match &config.store {
        StoreTarget::Fjall(data_dir) => {
            Box::pin(run_fjall_daemon(&config, data_dir, inputs, &mut signals)).await
        }
    }
}

async fn run_fjall_daemon(
    config: &DaemonCliConfig,
    data_dir: &Path,
    inputs: ValidatedInputs,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let layout = NodeStorageLayout::under(data_dir);
    let loaded_dir = {
        let side_tables = SideTables::open(layout.side_tables_dir()).await?;
        side_tables.mesh_directory().load_all().await?
    };

    let initial_snapshot = MeshDirectorySnapshot::from_loaded(loaded_dir, None);
    let (snapshot_tx, snapshot_rx) = watch::channel(Arc::new(initial_snapshot));

    let live_dir = LiveKeyDirectory::new(inputs.directory_config.clone(), snapshot_rx.clone());
    let hint_sender_slot = live_dir.hint_sender_slot();
    let authority = NodeMeshAuthority::new(inputs.authority_config.clone(), snapshot_rx);
    let identity: DaemonMeshIdentity = SeloMeshIdentity::bootstrap_infra(
        inputs.node_key,
        live_dir,
        inputs.delegations,
        authority,
        inputs.mesh_config,
        &inputs.trusted_roots,
    )
    .map_err(DaemonError::Identity)?;

    let routing = config.profile.routing_mode();
    let witness_peers = resolve_witness_peer_nodes(config, &inputs.self_aid)?;
    let wiring = RoleDirectoryWiring {
        snapshot_tx,
        hint_sender_slot,
        witness_peers,
        min_quorum: None,
        refresh_interval: config.directory_refresh,
    };

    let launch = FjallLaunchContext {
        config,
        data_dir,
        self_aid: &inputs.self_aid,
        routing,
        identity,
        wiring,
    };

    match config.profile {
        NodeRoleProfile::Witness { .. } => {
            let signer = SoftwareWitnessSigner::new(inputs.witness_signer_key)
                .map_err(DaemonError::Identity)?;
            Box::pin(run_fjall_witness(launch, signer, signals)).await
        }
        NodeRoleProfile::ServiceHub { .. } => {
            Box::pin(run_fjall_service_hub(launch, signals)).await
        }
        NodeRoleProfile::AllRoles => {
            let signer = SoftwareWitnessSigner::new(inputs.witness_signer_key)
                .map_err(DaemonError::Identity)?;
            Box::pin(run_fjall_all_roles(launch, signer, signals)).await
        }
    }
}

struct FjallLaunchContext<'a> {
    config: &'a DaemonCliConfig,
    data_dir: &'a Path,
    self_aid: &'a InfraNodeAid,
    routing: RoutingMode,
    identity: DaemonMeshIdentity,
    wiring: RoleDirectoryWiring,
}

async fn run_fjall_witness(
    launch: FjallLaunchContext<'_>,
    signer: SoftwareWitnessSigner,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let mut witness_cfg = WitnessRoleConfig::standard(launch.self_aid.clone());
    witness_cfg.admission = launch.config.admission;
    let node = tokio::select! {
        res = Box::pin(start_meshed_witness(
            launch.data_dir,
            DedicatedWitnessConfig {
                witness: witness_cfg,
                routing: launch.routing,
            },
            launch.identity,
            signer,
            launch.wiring,
        )) => res?,
        () = signals.recv() => return Ok(()),
    };
    let outcome = match announce_ready(launch.config, launch.self_aid) {
        Ok(()) => tokio::select! {
            () = node.wait_stopped() => Err(DaemonError::UnexpectedStop),
            () = signals.recv() => Ok(()),
        },
        Err(err) => Err(err),
    };
    remove_ready_file(launch.config.ready_file.as_deref());
    node.shutdown().await?;
    outcome
}

async fn run_fjall_service_hub(
    launch: FjallLaunchContext<'_>,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let node = tokio::select! {
        res = Box::pin(start_meshed_service_hub(
            launch.data_dir,
            ServiceHubConfig {
                registrar: RegistrarRoleConfig::standard(),
                relay: RelayRoleConfig::standard(),
                routing: launch.routing,
            },
            launch.identity,
            launch.wiring,
        )) => res?,
        () = signals.recv() => return Ok(()),
    };
    let outcome = match announce_ready(launch.config, launch.self_aid) {
        Ok(()) => tokio::select! {
            () = node.wait_stopped() => Err(DaemonError::UnexpectedStop),
            () = signals.recv() => Ok(()),
        },
        Err(err) => Err(err),
    };
    remove_ready_file(launch.config.ready_file.as_deref());
    node.shutdown().await?;
    outcome
}

async fn run_fjall_all_roles(
    launch: FjallLaunchContext<'_>,
    signer: SoftwareWitnessSigner,
    signals: &mut ShutdownSignals,
) -> Result<(), DaemonError> {
    let mut hub_cfg = HubNodeConfig::standard(launch.self_aid.clone());
    hub_cfg.witness.admission = launch.config.admission;
    hub_cfg.routing = launch.routing;
    let node = tokio::select! {
        res = Box::pin(start_meshed_hub_with_directory(
            launch.data_dir,
            hub_cfg,
            launch.identity,
            signer,
            launch.wiring,
        )) => res?,
        () = signals.recv() => return Ok(()),
    };
    let outcome = match announce_ready(launch.config, launch.self_aid) {
        Ok(()) => tokio::select! {
            () = node.wait_stopped() => Err(DaemonError::UnexpectedStop),
            () = signals.recv() => Ok(()),
        },
        Err(err) => Err(err),
    };
    remove_ready_file(launch.config.ready_file.as_deref());
    node.shutdown().await?;
    outcome
}

struct ShutdownSignals {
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

    async fn recv(&mut self) {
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

struct ValidatedInputs {
    node_key: SoftwareKeyPair,
    witness_signer_key: SoftwareKeyPair,
    self_aid: InfraNodeAid,
    trusted_roots: BTreeSet<InfraNodeAid>,
    delegations: FileDelegationSource,
    directory_config: LiveDirectoryConfig,
    authority_config: NodeAuthorityConfig,
    mesh_config: SeloMeshConfig,
}

fn load_validated_inputs(config: &DaemonCliConfig) -> Result<ValidatedInputs, DaemonError> {
    let SignerSource::SeedFile(seed_path) = &config.signer;
    let seed_bytes = load_seed_bytes(seed_path)?;
    let mut seed_for_mesh = Zeroizing::new(*seed_bytes);
    let node_key = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed_for_mesh).map_err(DaemonError::Custody)?,
    )
    .map_err(DaemonError::Custody)?;
    let mut seed_for_witness = Zeroizing::new(*seed_bytes);
    let witness_signer_key = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed_for_witness).map_err(DaemonError::Custody)?,
    )
    .map_err(DaemonError::Custody)?;
    let self_aid = bootstrap_infra_node_aid(&node_key).map_err(DaemonError::Identity)?;
    let self_node = infra_mesh_node(&self_aid).map_err(DaemonError::MeshAid)?;
    let self_principal = PrincipalAid::from(self_node);

    verify_readable_file(&config.tls_cert)?;
    verify_readable_file(&config.tls_key)?;
    verify_readable_file(&config.tls_ca)?;

    let trusted_roots = load_trusted_roots(&config.trusted_roots_file)?;
    verify_deployment_roots(&self_aid, &trusted_roots).map_err(DaemonError::Identity)?;

    let deployment: DeploymentId = parse_mesh_name(&config.deployment)?;
    let tenant: TenantId = parse_mesh_name(&config.tenant)?;
    // Forwarding requires an explicit tenant scope; default to this node's own tenant when
    // forwarding is enabled and --tenant-scope was not explicitly overridden.
    let tenant_scope = match &config.tenant_scope {
        Some(raw) => Some(parse_mesh_name::<TenantId>(raw)?),
        None if config.profile.forwarding_enabled() => Some(tenant.clone()),
        None => None,
    };

    let now = unix_authority_now();
    let authority_expires_at = AuthorityTime(now.0.saturating_add(AUTHORITY_VALIDITY_SECS));

    let delegations = match &config.grants_file {
        Some(path) => FileDelegationSource::from_file(path).map_err(DaemonError::Grants)?,
        None => FileDelegationSource::default(),
    };

    let RoleTopicPolicies {
        topic_grants,
        topic_subscribers,
        delegations,
    } = build_role_topic_policies(
        config.profile,
        &deployment,
        &tenant,
        &self_principal,
        &trusted_roots,
        authority_expires_at,
        delegations,
    )?;

    let grant_issuers: BTreeSet<PrincipalAid> = trusted_roots
        .iter()
        .filter_map(|root| infra_mesh_node(root).ok().map(PrincipalAid::from))
        .collect();

    let network = build_network(config);
    let mesh_config = SeloMeshConfig {
        deployment: deployment.clone(),
        tenant,
        network,
        discovery_epoch: DiscoveryEpoch::Volatile,
        discovery_ttl_millis: DISCOVERY_TTL_MILLIS,
        proof_ttl_ticks: PROOF_TTL_SECS,
        wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    };
    let directory_config = LiveDirectoryConfig {
        verification_epoch: VerificationEpoch(config.verification_epoch),
        trusted_infra_roots: trusted_roots.clone(),
        topic_grants,
        topic_subscribers,
        max_record_age: config.directory_max_age,
    };
    let authority_config = NodeAuthorityConfig {
        deployment,
        profile: config.profile,
        self_principal,
        grant_issuers,
        issuer_revision: 0,
        authority_expires_at,
        tenant_scope,
    };

    Ok(ValidatedInputs {
        node_key,
        witness_signer_key,
        self_aid,
        trusted_roots,
        delegations,
        directory_config,
        authority_config,
        mesh_config,
    })
}

struct RoleTopicPolicies {
    topic_grants: Vec<TopicPublicationGrant>,
    topic_subscribers: BTreeMap<SeloTopic, BTreeSet<InfraNodeAid>>,
    delegations: FileDelegationSource,
}

fn build_role_topic_policies(
    profile: NodeRoleProfile,
    deployment: &DeploymentId,
    tenant: &TenantId,
    self_principal: &PrincipalAid,
    trusted_roots: &BTreeSet<InfraNodeAid>,
    authority_expires_at: AuthorityTime,
    mut delegations: FileDelegationSource,
) -> Result<RoleTopicPolicies, DaemonError> {
    // Only register topic publication/subscription grants for topics this role actually serves
    // or consumes (witnesses serve WitnessReceipted; service hubs serve RelayWakeSignal;
    // AllRoles serves both).
    let active_topics: &[SeloTopic] = match profile {
        NodeRoleProfile::Witness { .. } => &[SeloTopic::WitnessReceipted],
        NodeRoleProfile::ServiceHub { .. } => &[SeloTopic::RelayWakeSignal],
        NodeRoleProfile::AllRoles => &[SeloTopic::WitnessReceipted, SeloTopic::RelayWakeSignal],
    };
    let mut topic_grants = Vec::new();
    let mut topic_subscribers: BTreeMap<SeloTopic, BTreeSet<InfraNodeAid>> = BTreeMap::new();
    for &topic in active_topics {
        let topic_name = TopicName::try_from(topic).map_err(|err| DaemonError::InvalidName {
            value: topic.path().to_owned(),
            detail: format!("{err:?}"),
        })?;
        delegations = delegations.with_topic_issuer(topic_name.clone(), self_principal.clone(), 0);
        topic_subscribers.insert(topic, trusted_roots.clone());
        for root in trusted_roots {
            if let Ok(root_node) = infra_mesh_node(root) {
                let root_principal = PrincipalAid::from(root_node.clone());
                topic_grants.push(TopicPublicationGrant {
                    deployment: deployment.clone(),
                    tenant: tenant.clone(),
                    topic: topic_name.clone(),
                    publisher_node: root_node,
                    principal: root_principal.clone(),
                    controller: root_principal.clone(),
                    grant_issuer: root_principal,
                    authority_revision: 0,
                    expires_at: authority_expires_at,
                });
            }
        }
    }
    Ok(RoleTopicPolicies {
        topic_grants,
        topic_subscribers,
        delegations,
    })
}

fn build_network(config: &DaemonCliConfig) -> Network {
    let make_endpoints = |addresses: &[String]| ConnectionEndpoints {
        addresses: addresses.to_vec(),
        certificate: CredentialSource::File(config.tls_cert.clone()),
        private_key: CredentialSource::File(config.tls_key.clone()),
    };
    let roots = CredentialSource::File(config.tls_ca.clone());
    let mut network = match config.network_mode {
        NetworkMode::Router => {
            let listen = make_endpoints(&config.listen);
            let connect = (!config.connect.is_empty()).then(|| make_endpoints(&config.connect));
            Network::router(listen, connect, roots)
        }
        NetworkMode::Peer => {
            let listen = (!config.listen.is_empty()).then(|| make_endpoints(&config.listen));
            let connect = (!config.connect.is_empty()).then(|| make_endpoints(&config.connect));
            Network::peer(listen, connect, roots)
        }
        NetworkMode::Client => Network::client(make_endpoints(&config.connect), roots),
    }
    .with_wire_profile(WireProfile::HighAssurance);
    network.max_sessions = config.max_sessions;
    network
}

fn resolve_witness_peer_nodes(
    config: &DaemonCliConfig,
    self_aid: &InfraNodeAid,
) -> Result<Vec<NodeAid>, DaemonError> {
    let mut nodes = Vec::new();
    for entry in &config.witnesses {
        nodes.push(infra_mesh_node(&entry.witness_aid).map_err(DaemonError::MeshAid)?);
    }
    if nodes.is_empty()
        && matches!(
            config.profile,
            NodeRoleProfile::Witness { .. } | NodeRoleProfile::AllRoles
        )
    {
        nodes.push(infra_mesh_node(self_aid).map_err(DaemonError::MeshAid)?);
    }
    Ok(nodes)
}

fn check_seed_permissions(path: &Path) -> Result<(), DaemonError> {
    #[cfg(unix)]
    {
        let meta = fs::metadata(path).map_err(|source| DaemonError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(DaemonError::InvalidSeed {
                path: path.to_path_buf(),
                detail: "seed file must not be group- or world-accessible (expected mode 0600)",
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn load_seed_bytes(path: &Path) -> Result<Zeroizing<[u8; 32]>, DaemonError> {
    check_seed_permissions(path)?;
    let raw = Zeroizing::new(fs::read(path).map_err(|source| DaemonError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?);
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_utf8| DaemonError::InvalidSeed {
            path: path.to_path_buf(),
            detail: "expected 32 raw bytes or 64 hex characters",
        })?
        .trim();
    if text.len() != 64 {
        return Err(DaemonError::InvalidSeed {
            path: path.to_path_buf(),
            detail: "expected 32 raw bytes or 64 hex characters",
        });
    }
    let decoded = Zeroizing::new(hex::decode(text).map_err(|_err| DaemonError::InvalidSeed {
        path: path.to_path_buf(),
        detail: "seed file contains non-hex characters",
    })?);
    let mut out = Zeroizing::new([0u8; 32]);
    if decoded.len() != 32 {
        return Err(DaemonError::InvalidSeed {
            path: path.to_path_buf(),
            detail: "expected 32 raw bytes or 64 hex characters",
        });
    }
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn verify_readable_file(path: &Path) -> Result<(), DaemonError> {
    let bytes = fs::read(path).map_err(|source| DaemonError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.is_empty() {
        return Err(DaemonError::ReadFile {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "file is empty"),
        });
    }
    Ok(())
}

fn load_trusted_roots(path: &Path) -> Result<BTreeSet<InfraNodeAid>, DaemonError> {
    let text = fs::read_to_string(path).map_err(|source| DaemonError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut roots = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        for token in trimmed.split(',') {
            let item = token.trim();
            if item.is_empty() {
                continue;
            }
            let aid =
                InfraNodeAid::parse(item).map_err(|_err| DaemonError::InvalidTrustedRoot {
                    value: item.to_owned(),
                })?;
            roots.insert(aid);
        }
    }
    Ok(roots)
}

fn announce_ready(config: &DaemonCliConfig, self_aid: &InfraNodeAid) -> Result<(), DaemonError> {
    let aid_text = self_aid.to_qb64();
    let roles_label = config.profile.label();
    if let Some(ready_path) = &config.ready_file {
        let marker = ReadinessMarker {
            aid: &aid_text,
            roles: roles_label,
            listen: &config.listen,
        };
        let payload = serde_json::to_vec_pretty(&marker).map_err(|err| DaemonError::ReadyFile {
            path: ready_path.clone(),
            source: std::io::Error::other(err),
        })?;
        let parent = ready_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = NamedTempFile::new_in(parent).map_err(|source| DaemonError::ReadyFile {
            path: ready_path.clone(),
            source,
        })?;
        temp.write_all(&payload)
            .and_then(|()| temp.as_file().sync_all())
            .map_err(|source| DaemonError::ReadyFile {
                path: ready_path.clone(),
                source,
            })?;
        temp.persist(ready_path)
            .map_err(|err| DaemonError::ReadyFile {
                path: ready_path.clone(),
                source: err.error,
            })?;
    }
    println!("selo-node ready aid={aid_text} roles={roles_label}");
    Ok(())
}

fn remove_ready_file(ready_file: Option<&Path>) {
    if let Some(path) = ready_file {
        let _ = fs::remove_file(path);
    }
}

fn parse_mesh_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    raw: &str,
) -> Result<N, DaemonError> {
    N::try_from(Box::from(raw)).map_err(|err| DaemonError::InvalidName {
        value: raw.to_owned(),
        detail: format!("{err:?}"),
    })
}
