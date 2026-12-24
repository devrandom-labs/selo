//! Portable host-signed [`SignedGrantBundle`] and zero-host-key [`FileDelegationSource`]
//! (`H5`, `Answer (ii)`).
//!
//! Hosts (or an offline deployment grant root) sign [`DelegationGrant`] chains ahead of time
//! and write them to a JSON bundle file. Clients and peer nodes load ONLY the signed grants —
//! no host private key ever crosses onto a client filesystem.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use bombay::ports::identity::{
    AuthorityTime, DelegationGrant, DeploymentId, GrantParent, IdentityNameError, NodeAid,
    Operation, OperationPermission, PrincipalAid, ProtocolName, RequestBinding, RequestScope,
    ScopedActorId, TopicName,
};
use selo_bombay::{DelegationSource, SeloIdentityError, SignedDelegationGrant};
use selo_core::Signer;
use serde::{Deserialize, Serialize};

/// One signed delegation chain granting a caller access to a target protocol and its operations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedGrantChainRecord {
    /// Target host node receiving requests under this chain.
    pub target_node: String,
    /// Protocol name (e.g., `"selo.witness"`, `"selo.registrar"`, `"selo.relay"`).
    pub protocol: String,
    /// Issuer principal of the leaf grant (for [`DelegationSource::grant_issuer`]).
    pub leaf_issuer: String,
    /// Authority revision of the leaf grant issuer.
    pub authority_revision: u64,
    /// Ordered CBOR-encoded [`SignedDelegationGrant`] chain `[root_grant, ..., leaf_grant]`,
    /// base64-encoded for clean JSON transport.
    pub chain_cbor_b64: Vec<String>,
}

/// Optional topic publication grant routing metadata (`TOPIC-02`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TopicIssuerRecord {
    /// Canonical topic name string.
    pub topic: String,
    /// Grant issuer principal AID.
    pub grant_issuer: String,
    /// Authority revision of the topic grant issuer.
    pub authority_revision: u64,
}

/// Portable file format holding signed delegation grant chains (and zero private keys).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SignedGrantBundle {
    /// Signed delegation chains matching `(target_node, protocol)`.
    pub chains: Vec<SignedGrantChainRecord>,
    /// Optional topic grant issuers for infrastructure publishers.
    pub topics: Vec<TopicIssuerRecord>,
}

/// Failure loading or writing a [`SignedGrantBundle`].
#[derive(Debug, thiserror::Error)]
pub enum GrantBundleError {
    /// Reading or writing the bundle file failed.
    #[error("grant bundle I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Parsing or serializing bundle JSON failed.
    #[error("grant bundle JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Decoding a base64-encoded grant failed.
    #[error("grant bundle base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
    /// An AID or identifier inside the bundle was malformed.
    #[error("grant bundle contains an invalid identifier: {0}")]
    InvalidIdentifier(String),
    /// Signing or decoding a delegation grant failed.
    #[error("delegation grant error: {0}")]
    Grant(#[from] SeloIdentityError),
}

/// Parameters for issuing one host-signed [`DelegationGrant`] covering `operations` on `protocol`.
#[derive(Debug)]
pub struct IssueGrantSpec {
    /// Deployment identifier.
    pub deployment: DeploymentId,
    /// Grant identifier (valid CESR SAID / identifier string).
    pub grant_id: String,
    /// Parent link (`GrantParent::Root` or attenuated parent grant ID).
    pub parent: GrantParent,
    /// Host or enrolment issuer principal.
    pub issuer: PrincipalAid,
    /// Subject principal receiving the grant.
    pub subject: PrincipalAid,
    /// Target host node serving the protocol.
    pub target_node: NodeAid,
    /// Tenant identifier.
    pub tenant: String,
    /// Protocol name (`"selo.witness"`, `"selo.registrar"`, `"selo.relay"`, or `"topic-sub-..."`).
    pub protocol: String,
    /// Operations granted under `protocol`.
    pub operations: Vec<String>,
    /// Issuer's authority revision.
    pub issuer_revision: u64,
    /// Exclusive expiry timestamp (`AuthorityTime`).
    pub expires_at: AuthorityTime,
}

/// Sign one [`DelegationGrant`] using `issuer_signer` (never sharing `issuer_signer` with the subject).
///
/// # Errors
/// Returns [`GrantBundleError`] if names are invalid or signing fails.
pub fn issue_signed_grant<S>(
    spec: &IssueGrantSpec,
    issuer_signer: &S,
    key_index: Option<u32>,
) -> Result<SignedDelegationGrant, GrantBundleError>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    let target_controller = PrincipalAid::from(spec.target_node.clone());
    let actor = ScopedActorId {
        controller: target_controller,
        name: parse_name(&spec.protocol)?,
    };
    let mut scopes = BTreeSet::new();
    for op in &spec.operations {
        scopes.insert(RequestScope {
            tenant: parse_name(&spec.tenant)?,
            actor: actor.clone(),
            protocol: parse_name(&spec.protocol)?,
            operation: Operation {
                name: parse_name(op)?,
                permission: OperationPermission::Send,
            },
        });
    }
    let id = spec
        .grant_id
        .parse()
        .map_err(|_err| GrantBundleError::InvalidIdentifier(spec.grant_id.clone()))?;
    let parent = match &spec.parent {
        GrantParent::Root => GrantParent::Root,
        GrantParent::Delegated(parent_id) => GrantParent::Delegated(parent_id.clone()),
    };
    let grant = DelegationGrant {
        id,
        deployment: spec.deployment.clone(),
        parent,
        issuer: spec.issuer.clone(),
        subject: spec.subject.clone(),
        issuer_revision: spec.issuer_revision,
        expires_at: spec.expires_at,
        scopes,
    };
    Ok(SignedDelegationGrant::sign(
        grant,
        issuer_signer,
        key_index,
    )?)
}

/// Encode a signed delegation chain into a [`SignedGrantChainRecord`] for bundle storage.
///
/// # Errors
/// Returns [`GrantBundleError`] if `chain` is empty or CBOR encoding fails.
pub fn encode_grant_chain(
    target_node: &NodeAid,
    protocol: &str,
    chain: &[SignedDelegationGrant],
) -> Result<SignedGrantChainRecord, GrantBundleError> {
    let Some(leaf) = chain.last() else {
        return Err(GrantBundleError::InvalidIdentifier(
            "grant chain must not be empty".to_owned(),
        ));
    };
    let mut encoded = Vec::with_capacity(chain.len());
    for grant in chain {
        let bytes = grant.to_bytes()?;
        encoded.push(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            bytes,
        ));
    }
    Ok(SignedGrantChainRecord {
        target_node: target_node.to_string(),
        protocol: protocol.to_owned(),
        leaf_issuer: leaf.issuer.to_string(),
        authority_revision: leaf.issuer_revision,
        chain_cbor_b64: encoded,
    })
}

/// Persist a [`SignedGrantBundle`] to `path` as pretty JSON.
///
/// # Errors
/// Returns [`GrantBundleError`] on serialization or I/O failure.
pub fn save_grant_bundle(
    path: impl AsRef<Path>,
    bundle: &SignedGrantBundle,
) -> Result<(), GrantBundleError> {
    let json = serde_json::to_string_pretty(bundle)?;
    fs::write(path, json)?;
    Ok(())
}

#[derive(Clone, Debug)]
struct DecodedGrantChain {
    leaf_issuer: PrincipalAid,
    authority_revision: u64,
    grants: Vec<SignedDelegationGrant>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct GrantChainKey {
    target: NodeAid,
    protocol: String,
}

#[derive(Clone, Debug)]
struct GrantIssuerRef {
    grant_issuer: PrincipalAid,
    authority_revision: u64,
}

/// Production [`DelegationSource`] backed exclusively by pre-signed delegation chains loaded
/// from disk (`H5`, zero host private keys).
#[derive(Clone, Debug, Default)]
pub struct FileDelegationSource {
    chains: BTreeMap<GrantChainKey, DecodedGrantChain>,
    topics: BTreeMap<TopicName, GrantIssuerRef>,
}

impl FileDelegationSource {
    /// Load a [`FileDelegationSource`] from a JSON [`SignedGrantBundle`] file at `path`.
    ///
    /// # Errors
    /// Returns [`GrantBundleError`] if the file cannot be read, parsed, or decoded.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GrantBundleError> {
        let text = fs::read_to_string(path)?;
        let bundle: SignedGrantBundle = serde_json::from_str(&text)?;
        Self::from_bundle(&bundle)
    }

    /// Decode an in-memory [`SignedGrantBundle`], deriving leaf issuer and authority revision
    /// authoritatively from the decoded signed leaf grant (refusing any metadata mismatch).
    ///
    /// # Errors
    /// Returns [`GrantBundleError`] if any grant or identifier is malformed or inconsistent.
    pub fn from_bundle(bundle: &SignedGrantBundle) -> Result<Self, GrantBundleError> {
        let mut chains = BTreeMap::new();
        for record in &bundle.chains {
            let target: NodeAid = record
                .target_node
                .parse()
                .map_err(|_err| GrantBundleError::InvalidIdentifier(record.target_node.clone()))?;
            let mut grants = Vec::with_capacity(record.chain_cbor_b64.len());
            for b64 in &record.chain_cbor_b64 {
                let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)?;
                let grant = SignedDelegationGrant::from_bytes(&raw)?;
                grants.push(grant);
            }
            let Some(leaf) = grants.last() else {
                return Err(GrantBundleError::InvalidIdentifier(
                    "grant chain must not be empty".to_owned(),
                ));
            };
            // Derive leaf issuer and revision authoritatively from the signed leaf grant
            // and reject contradictory JSON metadata fail-closed.
            let declared_issuer: PrincipalAid = record
                .leaf_issuer
                .parse()
                .map_err(|_err| GrantBundleError::InvalidIdentifier(record.leaf_issuer.clone()))?;
            if declared_issuer != leaf.issuer || record.authority_revision != leaf.issuer_revision {
                return Err(GrantBundleError::InvalidIdentifier(format!(
                    "grant bundle metadata disagrees with signed leaf grant for target {} protocol {}",
                    record.target_node, record.protocol
                )));
            }
            let leaf_issuer = leaf.issuer.clone();
            let authority_revision = leaf.issuer_revision;
            chains.insert(
                GrantChainKey {
                    target,
                    protocol: record.protocol.clone(),
                },
                DecodedGrantChain {
                    leaf_issuer,
                    authority_revision,
                    grants,
                },
            );
        }

        let mut topics = BTreeMap::new();
        for topic_rec in &bundle.topics {
            let topic: TopicName = TopicName::try_from(Box::<str>::from(topic_rec.topic.as_str()))
                .map_err(|_err| GrantBundleError::InvalidIdentifier(topic_rec.topic.clone()))?;
            let grant_issuer: PrincipalAid = topic_rec.grant_issuer.parse().map_err(|_err| {
                GrantBundleError::InvalidIdentifier(topic_rec.grant_issuer.clone())
            })?;
            topics.insert(
                topic,
                GrantIssuerRef {
                    grant_issuer,
                    authority_revision: topic_rec.authority_revision,
                },
            );
        }

        Ok(Self { chains, topics })
    }

    /// Configure a local infrastructure publisher's own topic grant issuer metadata.
    #[must_use]
    pub fn with_topic_issuer(
        mut self,
        topic: TopicName,
        grant_issuer: PrincipalAid,
        authority_revision: u64,
    ) -> Self {
        self.topics.insert(
            topic,
            GrantIssuerRef {
                grant_issuer,
                authority_revision,
            },
        );
        self
    }

    fn find_chain(&self, target: &NodeAid, protocol: &ProtocolName) -> Option<&DecodedGrantChain> {
        let key = GrantChainKey {
            target: target.clone(),
            protocol: protocol.as_str().to_owned(),
        };
        self.chains.get(&key)
    }
}

impl DelegationSource for FileDelegationSource {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let Some(entry) = self.find_chain(&binding.target.node, &binding.scope.protocol) else {
            return Err(SeloIdentityError::DelegationUnavailable {
                reason: format!(
                    "no signed grant chain for target {} protocol {}",
                    binding.target.node,
                    binding.scope.protocol.as_str()
                ),
            });
        };
        Ok(entry.grants.clone())
    }

    fn grant_issuer(&self, target: &NodeAid, protocol: &ProtocolName) -> Option<PrincipalAid> {
        self.find_chain(target, protocol)
            .map(|entry| entry.leaf_issuer.clone())
    }

    fn authority_revision(&self, target: &NodeAid, protocol: &ProtocolName) -> Option<u64> {
        self.find_chain(target, protocol)
            .map(|entry| entry.authority_revision)
    }

    fn topic_grant_issuer(&self, topic: &TopicName) -> Option<PrincipalAid> {
        self.topics
            .get(topic)
            .map(|entry| entry.grant_issuer.clone())
    }

    fn topic_authority_revision(&self, topic: &TopicName) -> Option<u64> {
        self.topics.get(topic).map(|entry| entry.authority_revision)
    }
}

fn parse_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    raw: &str,
) -> Result<N, GrantBundleError> {
    N::try_from(Box::from(raw)).map_err(|_err| GrantBundleError::InvalidIdentifier(raw.to_owned()))
}
