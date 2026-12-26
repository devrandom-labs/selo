//! Reading and checking every input of a daemon instance (`0600` seed permission check with
//! `Zeroizing` + `hex` decoding, readable TLS files, pinned trusted roots, grant bundles, and
//! per-role topic policies) with zero filesystem writes and zero sockets opened (`M5`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use bombay::ports::identity::{
    AuthorityTime, DeploymentId, DiscoveryEpoch, IdentityNameError, NodeAid, PrincipalAid,
    TenantId, TopicName, VerificationEpoch,
};
use bombay::remote::{ConnectionEndpoints, CredentialSource, Network, WireProfile};
use selo_bombay::{
    HIGH_ASSURANCE_MESH_WIRE_LIMITS, SeloMeshConfig, SeloTopic, TopicPublicationGrant,
    bootstrap_infra_node_aid, infra_mesh_node, verify_deployment_roots,
};
use selo_core::{InfraNodeAid, SoftwareKeyPair};
use zeroize::Zeroizing;

use super::DaemonError;
use super::signer::{WitnessKeyChoice, software_key, witness_key_choice};
use crate::cli::{DaemonCliConfig, NetworkMode, NodeRoleProfile, SignerSource};
use crate::mesh_directory::{
    FileDelegationSource, LiveDirectoryConfig, NodeAuthorityConfig, unix_authority_now,
};

const PROOF_TTL_SECS: NonZeroU64 = match NonZeroU64::new(60) {
    Some(secs) => secs,
    None => unreachable!(),
};
const DISCOVERY_TTL_MILLIS: NonZeroU64 = match NonZeroU64::new(30_000) {
    Some(ms) => ms,
    None => unreachable!(),
};
const AUTHORITY_VALIDITY_SECS: u64 = 365 * 24 * 3_600;

/// Every input of a daemon instance, read and checked before any store or socket opens.
pub(super) struct ValidatedInputs {
    pub(super) node_key: SoftwareKeyPair,
    pub(super) witness_key: WitnessKeyChoice,
    pub(super) self_aid: InfraNodeAid,
    pub(super) trusted_roots: BTreeSet<InfraNodeAid>,
    pub(super) delegations: FileDelegationSource,
    pub(super) directory_config: LiveDirectoryConfig,
    pub(super) authority_config: NodeAuthorityConfig,
    pub(super) mesh_config: SeloMeshConfig,
}

/// Read and check every input of `config` with zero filesystem writes and zero sockets opened.
pub(super) fn load_validated_inputs(
    config: &DaemonCliConfig,
) -> Result<ValidatedInputs, DaemonError> {
    let SignerSource::SeedFile(seed_path) = &config.signer;
    let node_key = software_key(&load_seed_bytes(seed_path)?)?;
    let witness_key = witness_key_choice(&config.witness_signer)?;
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
    let authority_expires_at = now
        .0
        .checked_add(AUTHORITY_VALIDITY_SECS)
        .map(AuthorityTime)
        .ok_or(DaemonError::AuthorityExpiryOverflow)?;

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
        witness_key,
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
    // or consumes (witnesses serve WitnessReceipted; service hubs serve RelayWakeSignal,
    // TelRevoked and RegistrarCut; AllRoles serves all four).
    let active_topics: &[SeloTopic] = match profile {
        NodeRoleProfile::Witness { .. } => &[SeloTopic::WitnessReceipted],
        NodeRoleProfile::ServiceHub { .. } => &[
            SeloTopic::RelayWakeSignal,
            SeloTopic::TelRevoked,
            SeloTopic::RegistrarCut,
        ],
        NodeRoleProfile::AllRoles => &[
            SeloTopic::WitnessReceipted,
            SeloTopic::RelayWakeSignal,
            SeloTopic::TelRevoked,
            SeloTopic::RegistrarCut,
        ],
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
    network.open_timeout = config.open_timeout;
    network
}

pub(super) fn resolve_witness_peer_nodes(
    config: &DaemonCliConfig,
    self_aid: &InfraNodeAid,
) -> Result<Vec<NodeAid>, DaemonError> {
    let mut nodes = config
        .witnesses
        .iter()
        .map(|binding| infra_mesh_node(binding.transport).map_err(DaemonError::MeshAid))
        .collect::<Result<Vec<_>, _>>()?;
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

pub(super) fn load_seed_bytes(path: &Path) -> Result<Zeroizing<[u8; 32]>, DaemonError> {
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

fn parse_mesh_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    raw: &str,
) -> Result<N, DaemonError> {
    N::try_from(Box::from(raw)).map_err(|err| DaemonError::InvalidName {
        value: raw.to_owned(),
        detail: format!("{err:?}"),
    })
}
