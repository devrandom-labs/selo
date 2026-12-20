//! Cryptographic `MeshIdentity` and `IdentityPort` adapter backed by KERI (`selo-verify`,
//! `selo-core`, `cesr-rs`, `keri-rs`) with non-transferable infrastructure `NodeAid` bootstrap
//! (HLD §2.3, §10).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU64;
use std::sync::{Arc, RwLock};

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, DelegationChain, DelegationGrant,
    DelegationLimits, DeploymentId, DiscoveryEpoch, EvidenceClaims, ForwardingLimits,
    ForwardingRefusal, GrantRefusal, IdentityAssurance, IdentityPort, InvalidEvidence,
    NodeAdvertisement, NodeAid, PrincipalAid, ProofEvidence, ProofPurpose, ProofSubject,
    ProtectionInput, RequestBinding, TenantId, TopicAuthorityRequest, TopicName,
    TopicPublicationBinding, VerificationContext, VerificationEpoch, VerificationFailure,
    VerificationInput,
};
use bombay::remote::{MeshIdentity, Network, OwnedResponderAuthority, json};
use cesr::core::matter::code::VerKeyCode;
use cesr::core::matter::error::ValidationError;
use cesr::crypto::{DigestError, VerificationError, verify};
use keri::{Authority, Rejection};
use keri_events::{BasicPrefix, Identifier, SigningThreshold, SigningThresholdError, VerifyingKey};
use selo_core::{RelayCryptoError, Signer, parse_non_transferable_basic_prefix};
use selo_verify::{VerifiedEvent, VerifiedKel, Verifier, VerifyError};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::proof_wire::{
    MAX_DELEGATION_DEPTH, MAX_PROOF_ENVELOPE_BYTES, MAX_PROTECTED_BYTES, MAX_SCOPES_PER_GRANT,
    ProofEnvelope, ProofEnvelopeBody, ProofSignature, SignedDelegationGrant, decode_proof_envelope,
    delegation_grant_view_transcript, encode_proof_envelope, proof_signing_transcript,
    sign_canonical_transcript,
};

/// Non-transferable basic KERI prefix whitelisted to `Ed25519N` (`B...`) or
/// `ECDSA256r1N` (`1AAI...`) for infrastructure `NodeAid` bootstrap (HLD §2.3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfraNodeAid {
    node_aid: NodeAid,
    prefix: BasicPrefix<'static>,
}

impl Ord for InfraNodeAid {
    fn cmp(&self, other: &Self) -> Ordering {
        self.node_aid.cmp(&other.node_aid)
    }
}

impl PartialOrd for InfraNodeAid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for InfraNodeAid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_qb64().hash(state);
    }
}

impl fmt::Display for InfraNodeAid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_qb64())
    }
}

impl Serialize for InfraNodeAid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_qb64())
    }
}

impl<'de> Deserialize<'de> for InfraNodeAid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

impl InfraNodeAid {
    /// Parse and validate a non-transferable `Ed25519N` (`B...`) or `ECDSA256r1N` (`1AAI...`)
    /// basic KERI prefix qb64 string.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::UnsupportedInfraKey`] or [`SeloIdentityError::InvalidIdentifier`]
    /// for malformed, transferable, self-addressing, or out-of-policy key codes.
    pub fn parse(qb64: &str) -> Result<Self, SeloIdentityError> {
        let prefix = parse_non_transferable_basic_prefix(qb64).map_err(|err| match err {
            RelayCryptoError::TransferableBasicPrefixRequiresKel => {
                SeloIdentityError::UnsupportedInfraKey
            }
            _ => SeloIdentityError::InvalidIdentifier,
        })?;
        validate_infra_verkey_code(*prefix.code())?;
        let node_aid = NodeAid::try_from(Identifier::Basic(prefix.clone()))
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        Ok(Self { node_aid, prefix })
    }

    /// Validate that `node_aid` carries a non-transferable `Ed25519N` or `ECDSA256r1N` prefix.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::UnsupportedInfraKey`] if `node_aid` is not an allowed
    /// non-transferable basic prefix.
    pub fn from_node_aid(node_aid: NodeAid) -> Result<Self, SeloIdentityError> {
        let Identifier::Basic(prefix) = node_aid.as_ref() else {
            return Err(SeloIdentityError::UnsupportedInfraKey);
        };
        validate_infra_verkey_code(*prefix.code())?;
        Ok(Self {
            prefix: prefix.clone(),
            node_aid,
        })
    }

    /// Validate that `verifying_key` carries a non-transferable `Ed25519N` or `ECDSA256r1N` code.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::UnsupportedInfraKey`] if the key code is transferable or
    /// outside the `Ed25519N | ECDSA256r1N` whitelist.
    pub fn from_verifying_key(verifying_key: &VerifyingKey<'_>) -> Result<Self, SeloIdentityError> {
        validate_infra_verkey_code(*verifying_key.code())?;
        let prefix = BasicPrefix::from_matter(verifying_key.as_matter().clone().into_static());
        let node_aid = NodeAid::try_from(Identifier::Basic(prefix.clone()))
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        Ok(Self { node_aid, prefix })
    }

    /// Borrow the underlying Bombay [`NodeAid`].
    #[must_use]
    pub const fn as_node_aid(&self) -> &NodeAid {
        &self.node_aid
    }

    /// Borrow the validated non-transferable [`BasicPrefix`].
    #[must_use]
    pub const fn as_basic_prefix(&self) -> &BasicPrefix<'static> {
        &self.prefix
    }

    /// Extract the embedded public [`VerifyingKey`] with zero KEL lookup.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<'static> {
        VerifyingKey::from_matter(self.prefix.as_matter().clone().into_static())
    }

    /// Return the canonical qualified Base64 string.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        self.prefix.to_qb64()
    }
}

/// Bootstrap an infrastructure [`InfraNodeAid`] from a non-transferable [`Signer`].
///
/// # Errors
/// Returns [`SeloIdentityError::UnsupportedInfraKey`] if the signer key is transferable or
/// outside `Ed25519N | ECDSA256r1N`, or [`SeloIdentityError::SignerFailed`] on backend error.
pub fn bootstrap_infra_node_aid<S>(signer: &S) -> Result<InfraNodeAid, SeloIdentityError>
where
    S: Signer,
    S::Error: Send + Sync + 'static,
{
    let verifying_key =
        signer
            .current_verifying_key()
            .map_err(|source| SeloIdentityError::SignerFailed {
                source: Box::new(source),
            })?;
    InfraNodeAid::from_verifying_key(&verifying_key)
}

/// Fail closed unless `trusted_roots` is non-empty and pins `node_aid` (HLD §2.3).
///
/// # Errors
/// Returns [`SeloIdentityError::UntrustedDeploymentRoot`] when `trusted_roots` is empty or
/// does not contain `node_aid`.
pub fn verify_deployment_roots(
    node_aid: &InfraNodeAid,
    trusted_roots: &BTreeSet<InfraNodeAid>,
) -> Result<(), SeloIdentityError> {
    if trusted_roots.is_empty() || !trusted_roots.contains(node_aid) {
        return Err(SeloIdentityError::UntrustedDeploymentRoot);
    }
    Ok(())
}

/// Authoritative key-resolution failure preserving staleness and unavailability distinctly.
#[derive(Debug, thiserror::Error)]
pub enum KeyLookupError {
    /// Verifier directory is temporarily unavailable (`VerificationFailure::Unavailable`).
    #[error("key directory is unavailable: {reason}")]
    Unavailable {
        /// Human-readable unavailability cause.
        reason: String,
    },
    /// Verifier directory cannot establish current evidence (`VerificationFailure::Stale`).
    #[error("key state is stale: {reason}")]
    Stale {
        /// Human-readable staleness cause.
        reason: String,
    },
    /// Transferable signer AID is unknown to the key directory.
    #[error("signer AID is unknown to the key directory")]
    UnknownAid,
    /// KEL verification failed via `selo-verify`.
    #[error("KEL verification failed: {source}")]
    InvalidKel {
        /// Underlying `selo-verify` error.
        #[source]
        source: VerifyError,
    },
    /// Transferable basic prefix (`D...`, `1AAJ...`) cannot be trusted without a KEL.
    #[error("transferable basic prefix requires a verified KEL")]
    TransferablePrefixRequiresKel,
    /// Non-transferable basic prefix (`B...`, `1AAI...`) must be pinned in `trusted_infra_roots`.
    #[error("non-transferable basic prefix belongs in trusted_infra_roots, not KEL directory")]
    NonTransferablePrefixRequiresInfraRoot,
    /// Identifier extracted from a verified KEL failed CESR canonical validation.
    #[error("invalid KEL identifier material: {source}")]
    InvalidIdentifier {
        /// Underlying CESR validation error.
        #[source]
        source: ValidationError,
    },
    /// Multisig signing threshold is not yet supported for single-signature proofs.
    #[error("multisig signing threshold is not yet supported for single-signature proofs")]
    UnsupportedMultisigThreshold,
    /// Supplied signing threshold is malformed (e.g., `Simple(0)`).
    #[error("malformed signing threshold: {source}")]
    MalformedThreshold {
        /// Underlying threshold validation error.
        #[source]
        source: SigningThresholdError,
    },
    /// Candidate KEL update has a lower sequence number than recorded state.
    #[error("KEL update would roll back sequence number from {current} to {candidate}")]
    KelRollback {
        /// Recorded sequence number.
        current: u128,
        /// Candidate sequence number.
        candidate: u128,
    },
    /// Candidate KEL diverges from recorded event history at `sn`.
    #[error("KEL update conflicts at sequence number {sn}")]
    KelDuplicity {
        /// First diverging sequence number.
        sn: u128,
    },
    /// Directory epoch counter overflowed `u64::MAX`.
    #[error("verification epoch overflow")]
    EpochOverflow,
    /// Synchronized directory lock was poisoned (treated as `Unavailable`).
    #[error("key directory lock was poisoned")]
    LockPoisoned,
}

/// Authoritative error returned by [`SeloIdentityProvider`] and [`SeloMeshIdentity`].
#[derive(Debug, thiserror::Error)]
pub enum SeloIdentityError {
    /// Infrastructure `NodeAid` is transferable or outside `Ed25519N | ECDSA256r1N`.
    #[error("infrastructure NodeAid must use Ed25519N (B...) or ECDSA256r1N (1AAI...)")]
    UnsupportedInfraKey,
    /// Transferable signer key uses an unsupported algorithm or non-transferable code.
    #[error("transferable signer must use Ed25519 (D...) or ECDSA256r1 (1AAJ...)")]
    UnsupportedTransferableKey,
    /// Identifier encoding is malformed or non-canonical.
    #[error("invalid identifier encoding")]
    InvalidIdentifier,
    /// Configured signer key does not match a non-transferable basic-prefix AID.
    #[error("signer verifying key does not match configured non-transferable AID")]
    SignerKeyMismatch,
    /// Infrastructure `NodeAid` is not pinned in `trusted_infra_roots`.
    #[error("infrastructure NodeAid is not trusted by trusted_infra_roots")]
    UntrustedDeploymentRoot,
    /// Custody signer backend returned an error.
    #[error("signer backend failed: {source}")]
    SignerFailed {
        /// Underlying signer error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    /// CESR digest computation failed.
    #[error("cryptographic digest computation failed: {source}")]
    DigestFailed {
        /// Underlying digest error.
        #[source]
        source: DigestError,
    },
    /// Proof wire decoding failed.
    #[error("proof wire decoding failed: {reason}")]
    WireDecode {
        /// Specific decoding failure reason.
        reason: String,
    },
    /// Payload or encoded proof exceeded size limits.
    #[error("proof exceeds maximum allowed size")]
    SizeLimit,
    /// Encoded proof contained trailing bytes after the envelope.
    #[error("proof contains trailing bytes")]
    TrailingBytes,
    /// Proof signer does not match the required role for the subject.
    #[error("proof signer does not match expected role")]
    SignerRoleMismatch,
    /// Signature framing is non-canonical for the signer class or algorithm.
    #[error("signature framing is non-canonical for signer class")]
    NonCanonicalSignature,
    /// ECDSA P-256 signature used high-$S$.
    #[error("ECDSA P-256 signature must use canonical low-S")]
    HighSNotAllowed,
    /// CESR single-signature verification failed.
    #[error("signature verification failed: {source}")]
    SignatureVerification {
        /// Underlying verification error.
        #[source]
        source: VerificationError,
    },
    /// KERI threshold verification failed.
    #[error("threshold verification failed: {source}")]
    ThresholdVerification {
        /// Underlying `keri-rs` rejection.
        #[source]
        source: Rejection,
    },
    /// Malformed signing threshold (`well_formed()` rejected).
    #[error("malformed signing threshold: {source}")]
    MalformedThreshold {
        /// Underlying threshold error.
        #[source]
        source: SigningThresholdError,
    },
    /// Delegation chain structure failed Bombay validation.
    #[error("delegation chain is structurally invalid: {refusal:?}")]
    InvalidDelegation {
        /// Bombay `GrantRefusal`.
        refusal: GrantRefusal,
    },
    /// Delegation source failed to supply grants.
    #[error("delegation source failed: {reason}")]
    DelegationUnavailable {
        /// Human-readable cause.
        reason: String,
    },
    /// Proof epoch mismatch or exclusive expiry reached.
    #[error("proof epoch or expiry is stale")]
    ProofStale,
    /// Authority clock overflowed while computing proof expiry.
    #[error("authority clock overflow when computing proof expiry")]
    ClockOverflow,
    /// `Forward` proof lacked valid non-empty forwarding provenance.
    #[error("forward proof requires valid non-empty forwarding provenance: {refusal:?}")]
    InvalidForwardingProvenance {
        /// Typed Bombay forwarding refusal.
        refusal: ForwardingRefusal,
    },
    /// `TopicPublicationBinding.sequence` was `u64::MAX`.
    #[error("topic publication sequence u64::MAX is forbidden")]
    InvalidTopicSequence,
    /// Key directory resolution failed.
    #[error("key directory lookup failed: {source}")]
    KeyLookup {
        /// Underlying lookup error.
        #[source]
        source: KeyLookupError,
    },
}

/// Validated key set and well-formed single-key `SigningThreshold` for a transferable AID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedKeyAuthority {
    keys: Vec<VerifyingKey<'static>>,
    threshold: SigningThreshold,
}

impl ResolvedKeyAuthority {
    /// Construct a validated [`ResolvedKeyAuthority`], enforcing `Authority::well_formed()`
    /// (blocking `SigningThreshold::Simple(0)` forgeries) and `Simple(1)`.
    ///
    /// # Errors
    /// Returns [`KeyLookupError::MalformedThreshold`] if `well_formed()` fails or
    /// [`KeyLookupError::UnsupportedMultisigThreshold`] if `threshold` is not `Simple(1)`.
    pub fn new(
        keys: Vec<VerifyingKey<'static>>,
        threshold: SigningThreshold,
    ) -> Result<Self, KeyLookupError> {
        Authority::new(&keys, &threshold)
            .well_formed()
            .map_err(|source| KeyLookupError::MalformedThreshold { source })?;
        if threshold != SigningThreshold::Simple(1) {
            return Err(KeyLookupError::UnsupportedMultisigThreshold);
        }
        Ok(Self { keys, threshold })
    }

    /// Borrow the active verifying keys.
    #[must_use]
    pub fn keys(&self) -> &[VerifyingKey<'static>] {
        &self.keys
    }

    /// Borrow the validated signing threshold.
    #[must_use]
    pub const fn threshold(&self) -> &SigningThreshold {
        &self.threshold
    }
}

/// Trust decision for a non-transferable basic prefix (`Ed25519N` / `ECDSA256r1N`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfraTrustStatus {
    /// Pinned inside `trusted_infra_roots` (accepted with zero KEL lookup).
    Trusted,
    /// Not pinned; rejected fail-closed with [`SeloIdentityError::UntrustedDeploymentRoot`].
    Untrusted,
}

/// Authority status checked when verifying `ProofPurpose::TopicPublication`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicAuthorityStatus {
    /// Complete `TOPIC-02` binding is backed by live non-expired authority.
    Active,
    /// Complete `TOPIC-02` binding matches a grant that has reached its exclusive expiry.
    Expired,
    /// Binding is revoked, mismatched, unknown, or exceeds grant expiry.
    Denied,
}

/// Explicit `TOPIC-02` publication grant binding all fields required by Bombay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicPublicationGrant {
    /// Deployment ID.
    pub deployment: DeploymentId,
    /// Tenant ID.
    pub tenant: TenantId,
    /// Topic name.
    pub topic: TopicName,
    /// Signing publisher node AID.
    pub publisher_node: NodeAid,
    /// Authorized publisher principal AID.
    pub principal: PrincipalAid,
    /// Authorized actor controller AID.
    pub controller: PrincipalAid,
    /// Grant issuer AID.
    pub grant_issuer: PrincipalAid,
    /// Required authority revision of `grant_issuer`.
    pub authority_revision: u64,
    /// Exclusive expiry tick of this topic grant.
    pub expires_at: AuthorityTime,
}

impl TopicPublicationGrant {
    fn status_for(
        &self,
        binding: &TopicPublicationBinding,
        now: AuthorityTime,
    ) -> TopicAuthorityStatus {
        let fields_match = self.deployment == binding.deployment
            && self.tenant == binding.tenant
            && self.topic == binding.topic
            && self.publisher_node == binding.publisher.node
            && self.principal == binding.publisher.principal
            && self.controller == binding.publisher.actor.controller
            && self.grant_issuer == binding.grant_issuer
            && self.authority_revision == binding.authority_revision
            && binding.expires_at <= self.expires_at;
        if !fields_match {
            return TopicAuthorityStatus::Denied;
        }
        if now >= self.expires_at {
            TopicAuthorityStatus::Expired
        } else {
            TopicAuthorityStatus::Active
        }
    }
}

/// Port resolving transferable peer key authority, non-transferable infra root trust,
/// verifier epoch/clock, and `TOPIC-02` publication authority.
pub trait KeyDirectory: Send + Sync + 'static {
    /// Current verification epoch of this verifier.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unavailable or stale.
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError>;

    /// Current monotonic authority clock tick.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unavailable or stale.
    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError>;

    /// Check whether a non-transferable [`InfraNodeAid`] is pinned in `trusted_infra_roots`.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if trust roots cannot be checked.
    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError>;

    /// Resolve active validated key authority for a transferable AID (`E...`, `D...`, `1AAJ...`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if unknown, stale, unavailable, or invalid.
    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError>;

    /// Verify authority backing a [`TopicPublicationBinding`] (default denies).
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if authority storage is unavailable or stale.
    fn topic_authority(
        &self,
        _binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        Ok(TopicAuthorityStatus::Denied)
    }
}

impl<D: KeyDirectory> KeyDirectory for Arc<D> {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        (**self).current_epoch()
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        (**self).current_time()
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        (**self).infra_trust(aid)
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        (**self).lookup_key_authority(aid)
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        (**self).topic_authority(binding)
    }
}

/// Source supplying signed delegation grants and outbound issuer metadata.
pub trait DelegationSource: Send + Sync + 'static {
    /// Fetch root-first signed delegation grants for an outbound `RequestBinding`.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if delegation material is unavailable.
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError>;

    /// Grant issuer advertised in outbound `RequestBinding::grant_issuer`.
    fn grant_issuer(&self, _target: &NodeAid) -> Option<PrincipalAid> {
        None
    }

    /// Authority revision advertised in outbound `RequestBinding::authority_revision`.
    fn authority_revision(&self, _target: &NodeAid) -> Option<u64> {
        None
    }

    /// Grant issuer advertised in outbound `TopicPublicationBinding::grant_issuer`.
    fn topic_grant_issuer(&self, _topic: &TopicName) -> Option<PrincipalAid> {
        None
    }

    /// Authority revision advertised in outbound `TopicPublicationBinding::authority_revision`.
    fn topic_authority_revision(&self, _topic: &TopicName) -> Option<u64> {
        None
    }

    /// Optional exclusive expiry cap clamped onto outbound `TopicPublicationBinding::expires_at`.
    fn topic_publication_expires_at(&self, _topic: &TopicName) -> Option<AuthorityTime> {
        None
    }
}

/// In-memory [`DelegationSource`] returning a fixed empty or configured grant chain.
pub struct StaticDelegationSource {
    grants: Vec<SignedDelegationGrant>,
    grant_issuer: Option<PrincipalAid>,
    authority_revision: Option<u64>,
}

impl StaticDelegationSource {
    /// Construct an empty delegation source (suitable for host-only responders).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            grants: Vec::new(),
            grant_issuer: None,
            authority_revision: None,
        }
    }

    /// Construct a source returning `grants`, defaulting issuer/revision from `grants.last()`.
    #[must_use]
    pub fn new(grants: Vec<SignedDelegationGrant>) -> Self {
        let grant_issuer = grants.last().map(|leaf| leaf.issuer.clone());
        let authority_revision = grants.last().map(|leaf| leaf.issuer_revision);
        Self {
            grants,
            grant_issuer,
            authority_revision,
        }
    }

    /// Override the advertised issuer and authority revision.
    #[must_use]
    pub fn with_issuer(mut self, issuer: PrincipalAid, revision: u64) -> Self {
        self.grant_issuer = Some(issuer);
        self.authority_revision = Some(revision);
        self
    }
}

impl DelegationSource for StaticDelegationSource {
    fn delegation_for(
        &self,
        _binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        Ok(self.grants.clone())
    }

    fn grant_issuer(&self, _target: &NodeAid) -> Option<PrincipalAid> {
        self.grant_issuer.clone()
    }

    fn authority_revision(&self, _target: &NodeAid) -> Option<u64> {
        self.authority_revision
    }
}

/// Live hosting, inbound delegation, forwarding, and topic authority backing [`SeloMeshIdentity`].
///
/// Every default hook fails closed (`None`, `AuthorizationDenial::Forbidden`,
/// `ForwardingRefusal::PolicyDenied`, `AuthorizationRefusal::Hosting`).
pub trait MeshAuthority: Send + Sync + 'static {
    /// Caller-side live hosting authority for verifying replies (`None` refuses pre-send).
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority>;

    /// Server-side inbound request authorization evaluated after cryptographic & freshness checks.
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to refuse execution.
    fn authorize_inbound(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial>;

    /// Server-side inbound topic publication authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to drop the publication.
    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }

    /// Gateway forwarding policy check (default fails closed with `PolicyDenied`).
    ///
    /// # Errors
    /// Returns [`ForwardingRefusal`] to drop the relay.
    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Err(ForwardingRefusal::PolicyDenied)
    }

    /// Local topic publish/subscribe authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationRefusal`] to refuse the topic handle.
    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Err(AuthorizationRefusal::Hosting)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct TopicKey {
    deployment: DeploymentId,
    tenant: TenantId,
    topic: TopicName,
    publisher_node: NodeAid,
    principal: PrincipalAid,
    controller: PrincipalAid,
}

struct VerifiedKelDirectoryState {
    epoch: VerificationEpoch,
    now: AuthorityTime,
    trusted_infra_roots: BTreeSet<InfraNodeAid>,
    kels: BTreeMap<PrincipalAid, VerifiedKel>,
    topic_grants: BTreeMap<TopicKey, TopicPublicationGrant>,
}

/// Synchronized in-memory [`KeyDirectory`] backed by `selo_verify::Verifier` and pinned
/// `trusted_infra_roots`.
///
/// Enforces single-key `Simple(1)` thresholds, monotonic sequence numbers (blocking truncated-KEL
/// rollback), full prefix-history equality (blocking duplicity), monotonic epoch/clock updates,
/// and automatic epoch bump when an existing AID rotates.
pub struct VerifiedKelDirectory {
    verifier: Verifier,
    state: RwLock<VerifiedKelDirectoryState>,
}

impl VerifiedKelDirectory {
    /// Construct a new synchronized verified-KEL directory.
    #[must_use]
    pub fn new(
        verifier: Verifier,
        trusted_infra_roots: BTreeSet<InfraNodeAid>,
        initial_epoch: VerificationEpoch,
        initial_time: AuthorityTime,
    ) -> Self {
        Self {
            verifier,
            state: RwLock::new(VerifiedKelDirectoryState {
                epoch: initial_epoch,
                now: initial_time,
                trusted_infra_roots,
                kels: BTreeMap::new(),
                topic_grants: BTreeMap::new(),
            }),
        }
    }

    /// Pin an additional non-transferable infrastructure root AID.
    ///
    /// # Errors
    /// Returns [`KeyLookupError::LockPoisoned`] if the lock is poisoned.
    pub fn pin_infra_root(&self, root: InfraNodeAid) -> Result<(), KeyLookupError> {
        let mut state = self.write_state()?;
        state.trusted_infra_roots.insert(root);
        Ok(())
    }

    /// Verify and register (or monotonically advance) a standalone KEL stream.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if KEL verification, threshold validation, rollback checks,
    /// duplicity checks, or epoch advancement fail.
    pub fn register_kel(&self, stream: &[u8]) -> Result<PrincipalAid, KeyLookupError> {
        let kel = self
            .verifier
            .verify_kel_stream(stream)
            .map_err(|source| KeyLookupError::InvalidKel { source })?;
        self.insert_verified_kel(kel)
    }

    /// Verify and register (or monotonically advance) a delegated KEL stream (`dip`/`drt`)
    /// anchored against an authoritative delegator already registered in this directory.
    ///
    /// # Errors
    /// Returns [`KeyLookupError`] if the delegator is unknown or divergent, or if KEL
    /// verification, threshold validation, rollback checks, duplicity checks, or epoch
    /// advancement fail.
    pub fn register_delegated_kel(
        &self,
        stream: &[u8],
        delegator: &VerifiedKel,
    ) -> Result<PrincipalAid, KeyLookupError> {
        let delegator_aid =
            PrincipalAid::try_from(delegator.state().prefix().clone().into_static())
                .map_err(|source| KeyLookupError::InvalidIdentifier { source })?;
        let authoritative_delegator = {
            let state = self.read_state()?;
            let existing = state
                .kels
                .get(&delegator_aid)
                .ok_or(KeyLookupError::UnknownAid)?;
            let existing_sn = existing.state().sn().value();
            let supplied_sn = delegator.state().sn().value();
            if supplied_sn < existing_sn {
                return Err(KeyLookupError::KelRollback {
                    current: existing_sn,
                    candidate: supplied_sn,
                });
            }
            if supplied_sn > existing_sn {
                return Err(KeyLookupError::Stale {
                    reason: format!(
                        "registered delegator sn {existing_sn} is behind supplied delegator sn {supplied_sn}"
                    ),
                });
            }
            for sn in 0..=existing_sn {
                let prev_coord = existing.event_at(sn).map(VerifiedEvent::coordinate);
                let next_coord = delegator.event_at(sn).map(VerifiedEvent::coordinate);
                if prev_coord != next_coord {
                    return Err(KeyLookupError::KelDuplicity { sn });
                }
            }
            existing.clone()
        };
        let kel = self
            .verifier
            .verify_delegated_kel_stream(stream, &authoritative_delegator)
            .map_err(|source| KeyLookupError::InvalidKel { source })?;
        self.insert_verified_kel(kel)
    }

    fn insert_verified_kel(&self, kel: VerifiedKel) -> Result<PrincipalAid, KeyLookupError> {
        let view = kel.state();
        let keys: Vec<VerifyingKey<'static>> = view
            .keys()
            .iter()
            .map(|vk| VerifyingKey::from_matter(vk.as_matter().clone().into_static()))
            .collect();
        let threshold = view.threshold().clone();
        let aid = PrincipalAid::try_from(view.prefix().clone().into_static())
            .map_err(|source| KeyLookupError::InvalidIdentifier { source })?;
        if is_non_transferable_aid(&aid) {
            return Err(KeyLookupError::NonTransferablePrefixRequiresInfraRoot);
        }
        let candidate_sn = view.sn().value();

        let mut state = self.write_state()?;
        if let Some(existing) = state.kels.get(&aid) {
            let existing_sn = existing.state().sn().value();
            if candidate_sn < existing_sn {
                return Err(KeyLookupError::KelRollback {
                    current: existing_sn,
                    candidate: candidate_sn,
                });
            }
            for sn in 0..=existing_sn {
                let prev_coord = existing.event_at(sn).map(VerifiedEvent::coordinate);
                let next_coord = kel.event_at(sn).map(VerifiedEvent::coordinate);
                if prev_coord != next_coord {
                    return Err(KeyLookupError::KelDuplicity { sn });
                }
            }
            if candidate_sn > existing_sn {
                let bumped = state
                    .epoch
                    .0
                    .checked_add(1)
                    .ok_or(KeyLookupError::EpochOverflow)?;
                state.epoch = VerificationEpoch(bumped);
                // Commit the verified advancement BEFORE threshold validation so rotating
                // into multisig/abandoned immediately invalidates the superseded key.
                state.kels.insert(aid.clone(), kel);
            }
            drop(state);
            let _authority = ResolvedKeyAuthority::new(keys, threshold)?;
            return Ok(aid);
        }
        let _authority = ResolvedKeyAuthority::new(keys, threshold)?;
        state.kels.insert(aid.clone(), kel);
        Ok(aid)
    }

    /// Grant explicit `TOPIC-02` publication authority for all bound fields.
    ///
    /// # Errors
    /// Returns [`KeyLookupError::LockPoisoned`] if the lock is poisoned.
    pub fn grant_topic_authority(
        &self,
        grant: TopicPublicationGrant,
    ) -> Result<(), KeyLookupError> {
        let key = TopicKey {
            deployment: grant.deployment.clone(),
            tenant: grant.tenant.clone(),
            topic: grant.topic.clone(),
            publisher_node: grant.publisher_node.clone(),
            principal: grant.principal.clone(),
            controller: grant.controller.clone(),
        };
        let mut state = self.write_state()?;
        state.topic_grants.insert(key, grant);
        Ok(())
    }

    /// Revoke a `TOPIC-02` publication grant for one exact publisher identity key.
    ///
    /// # Errors
    /// Returns [`KeyLookupError::LockPoisoned`] if the lock is poisoned.
    pub fn revoke_topic_authority(
        &self,
        deployment: &DeploymentId,
        tenant: &TenantId,
        topic: &TopicName,
        publisher_node: &NodeAid,
        principal: &PrincipalAid,
        controller: &PrincipalAid,
    ) -> Result<(), KeyLookupError> {
        let key = TopicKey {
            deployment: deployment.clone(),
            tenant: tenant.clone(),
            topic: topic.clone(),
            publisher_node: publisher_node.clone(),
            principal: principal.clone(),
            controller: controller.clone(),
        };
        let mut state = self.write_state()?;
        state.topic_grants.remove(&key);
        Ok(())
    }

    /// Monotonically advance the verification epoch (`next >= current`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError::Stale`] if `next` moves backward or [`KeyLookupError::LockPoisoned`].
    pub fn advance_epoch(&self, next: VerificationEpoch) -> Result<(), KeyLookupError> {
        let mut state = self.write_state()?;
        if next.0 < state.epoch.0 {
            return Err(KeyLookupError::Stale {
                reason: "verification epoch cannot move backward".to_owned(),
            });
        }
        state.epoch = next;
        Ok(())
    }

    /// Monotonically advance the authority clock (`next >= current`).
    ///
    /// # Errors
    /// Returns [`KeyLookupError::Stale`] if `next` moves backward or [`KeyLookupError::LockPoisoned`].
    pub fn advance_time(&self, next: AuthorityTime) -> Result<(), KeyLookupError> {
        let mut state = self.write_state()?;
        if next < state.now {
            return Err(KeyLookupError::Stale {
                reason: "authority clock cannot move backward".to_owned(),
            });
        }
        state.now = next;
        Ok(())
    }

    fn read_state(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, VerifiedKelDirectoryState>, KeyLookupError> {
        self.state.read().map_err(|poisoned| {
            drop(poisoned);
            KeyLookupError::LockPoisoned
        })
    }

    fn write_state(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, VerifiedKelDirectoryState>, KeyLookupError> {
        self.state.write().map_err(|poisoned| {
            drop(poisoned);
            KeyLookupError::LockPoisoned
        })
    }
}

impl KeyDirectory for VerifiedKelDirectory {
    fn current_epoch(&self) -> Result<VerificationEpoch, KeyLookupError> {
        Ok(self.read_state()?.epoch)
    }

    fn current_time(&self) -> Result<AuthorityTime, KeyLookupError> {
        Ok(self.read_state()?.now)
    }

    fn infra_trust(&self, aid: &InfraNodeAid) -> Result<InfraTrustStatus, KeyLookupError> {
        let state = self.read_state()?;
        if state.trusted_infra_roots.contains(aid) {
            Ok(InfraTrustStatus::Trusted)
        } else {
            Ok(InfraTrustStatus::Untrusted)
        }
    }

    fn lookup_key_authority(
        &self,
        aid: &PrincipalAid,
    ) -> Result<ResolvedKeyAuthority, KeyLookupError> {
        let state = self.read_state()?;
        let kel = state.kels.get(aid).ok_or(KeyLookupError::UnknownAid)?;
        let view = kel.state();
        let keys: Vec<VerifyingKey<'static>> = view
            .keys()
            .iter()
            .map(|vk| VerifyingKey::from_matter(vk.as_matter().clone().into_static()))
            .collect();
        ResolvedKeyAuthority::new(keys, view.threshold().clone())
    }

    fn topic_authority(
        &self,
        binding: &TopicPublicationBinding,
    ) -> Result<TopicAuthorityStatus, KeyLookupError> {
        let state = self.read_state()?;
        let key = TopicKey {
            deployment: binding.deployment.clone(),
            tenant: binding.tenant.clone(),
            topic: binding.topic.clone(),
            publisher_node: binding.publisher.node.clone(),
            principal: binding.publisher.principal.clone(),
            controller: binding.publisher.actor.controller.clone(),
        };
        let Some(grant) = state.topic_grants.get(&key) else {
            return Ok(TopicAuthorityStatus::Denied);
        };
        Ok(grant.status_for(binding, state.now))
    }
}

/// Pure cryptographic Bombay [`IdentityPort`] reporting [`IdentityAssurance::Cryptographic`].
pub struct SeloIdentityProvider<S, D> {
    signer_aid: PrincipalAid,
    signer: S,
    key_index: Option<u32>,
    directory: D,
    delegations: Arc<dyn DelegationSource>,
    proof_ttl_ticks: NonZeroU64,
}

impl<S, D> SeloIdentityProvider<S, D>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
{
    /// Construct a cryptographic provider, checking signer/AID consistency for non-transferable
    /// basic prefixes while allowing rotated transferable basic prefixes (`D...`/`1AAJ...`).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if the signer key or `key_index` does not match `signer_aid`.
    pub fn new(
        signer_aid: PrincipalAid,
        signer: S,
        key_index: Option<u32>,
        directory: D,
        delegations: Arc<dyn DelegationSource>,
        proof_ttl_ticks: NonZeroU64,
    ) -> Result<Self, SeloIdentityError> {
        validate_signer_for_aid(&signer_aid, &signer, key_index)?;
        Ok(Self {
            signer_aid,
            signer,
            key_index,
            directory,
            delegations,
            proof_ttl_ticks,
        })
    }

    /// Borrow this provider's signing AID.
    #[must_use]
    pub const fn signer_aid(&self) -> &PrincipalAid {
        &self.signer_aid
    }

    /// Borrow the underlying [`KeyDirectory`].
    #[must_use]
    pub const fn directory(&self) -> &D {
        &self.directory
    }

    /// Return the configured proof TTL in authority clock ticks.
    #[must_use]
    pub const fn proof_ttl_ticks(&self) -> NonZeroU64 {
        self.proof_ttl_ticks
    }

    fn protect_sync(&self, input: ProtectionInput<'_>) -> Result<Box<[u8]>, SeloIdentityError> {
        if input.protected.len() > MAX_PROTECTED_BYTES {
            return Err(SeloIdentityError::SizeLimit);
        }
        validate_subject_invariants(input.subject)?;
        let expected_signer = required_signer(input.subject)?;
        if expected_signer != self.signer_aid {
            return Err(SeloIdentityError::SignerRoleMismatch);
        }

        let epoch = self
            .directory
            .current_epoch()
            .map_err(|source| SeloIdentityError::KeyLookup { source })?;
        let now = self
            .directory
            .current_time()
            .map_err(|source| SeloIdentityError::KeyLookup { source })?;
        let raw_expires = now
            .0
            .checked_add(self.proof_ttl_ticks.get())
            .ok_or(SeloIdentityError::ClockOverflow)?;
        let body = build_envelope_body(input.subject, self.delegations.as_ref())?;
        let effective_expires = clamp_expires_at(AuthorityTime(raw_expires), &body);
        if now >= effective_expires {
            return Err(SeloIdentityError::ProofStale);
        }

        let transcript = proof_signing_transcript(
            epoch,
            effective_expires,
            &self.signer_aid,
            &body,
            input.protected,
        )?;
        let signature =
            sign_canonical_transcript(&self.signer_aid, &self.signer, self.key_index, &transcript)?;
        let envelope = ProofEnvelope {
            epoch,
            expires_at: effective_expires,
            signer: self.signer_aid.clone(),
            proof: body,
            signature,
        };
        let encoded = encode_proof_envelope(&envelope)?;
        Ok(encoded.into_boxed_slice())
    }

    fn verify_sync(
        &self,
        input: VerificationInput<'_>,
    ) -> Result<Arc<EvidenceClaims>, VerificationFailure<SeloIdentityError>> {
        if input.protected.len() > MAX_PROTECTED_BYTES
            || input.proof.len() > MAX_PROOF_ENVELOPE_BYTES
        {
            return Err(invalid_proof(SeloIdentityError::SizeLimit));
        }
        let current_epoch = self
            .directory
            .current_epoch()
            .map_err(map_key_lookup_failure)?;
        let current_time = self
            .directory
            .current_time()
            .map_err(map_key_lookup_failure)?;

        let envelope = decode_proof_envelope(input.proof).map_err(invalid_proof)?;
        validate_context(input.context, &envelope.proof)?;
        let expected_signer =
            required_signer(envelope.proof.as_subject()).map_err(invalid_proof)?;
        if envelope.signer != expected_signer {
            return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
        }

        let transcript = proof_signing_transcript(
            envelope.epoch,
            envelope.expires_at,
            &envelope.signer,
            &envelope.proof,
            input.protected,
        )
        .map_err(invalid_proof)?;
        self.verify_aid_signature(&envelope.signer, &transcript, &envelope.signature)?;

        let effective_expires = clamp_expires_at(envelope.expires_at, &envelope.proof);
        let proof_evidence = self.verify_and_build_evidence(
            envelope.proof,
            envelope.epoch,
            current_epoch,
            current_time,
            effective_expires,
        )?;
        Ok(Arc::new(EvidenceClaims {
            epoch: envelope.epoch,
            expires_at: effective_expires,
            proof: proof_evidence,
        }))
    }

    fn verify_aid_signature(
        &self,
        aid: &PrincipalAid,
        transcript: &[u8],
        signature: &ProofSignature,
    ) -> Result<(), VerificationFailure<SeloIdentityError>> {
        if is_non_transferable_aid(aid) {
            let infra = InfraNodeAid::from_node_aid(
                NodeAid::try_from(aid.as_ref().clone())
                    .map_err(|_err| invalid_proof(SeloIdentityError::InvalidIdentifier))?,
            )
            .map_err(invalid_proof)?;
            let trust = self
                .directory
                .infra_trust(&infra)
                .map_err(map_key_lookup_failure)?;
            if trust != InfraTrustStatus::Trusted {
                return Err(invalid_proof(SeloIdentityError::UntrustedDeploymentRoot));
            }
            let ProofSignature::Unindexed(cigar) = signature else {
                return Err(invalid_proof(SeloIdentityError::NonCanonicalSignature));
            };
            let vk = infra.verifying_key();
            verify(vk.as_matter(), transcript, cigar).map_err(|source| {
                invalid_proof(SeloIdentityError::SignatureVerification { source })
            })
        } else {
            let ProofSignature::Indexed(siger) = signature else {
                return Err(invalid_proof(SeloIdentityError::NonCanonicalSignature));
            };
            let authority = self
                .directory
                .lookup_key_authority(aid)
                .map_err(map_key_lookup_failure)?;
            let verifier = Authority::new(authority.keys(), authority.threshold());
            verifier.well_formed().map_err(|source| {
                invalid_proof(SeloIdentityError::MalformedThreshold { source })
            })?;
            let sig_slice = [siger.clone()];
            let _verified = verifier.verify(transcript, &sig_slice).map_err(|source| {
                invalid_proof(SeloIdentityError::ThresholdVerification { source })
            })?;
            Ok(())
        }
    }

    fn verify_and_build_evidence(
        &self,
        body: ProofEnvelopeBody,
        proof_epoch: VerificationEpoch,
        current_epoch: VerificationEpoch,
        current_time: AuthorityTime,
        effective_expires: AuthorityTime,
    ) -> Result<ProofEvidence, VerificationFailure<SeloIdentityError>> {
        let evidence = match body {
            ProofEnvelopeBody::Request {
                binding,
                delegation,
            } => {
                let chain = self.verify_delegation_chain(&binding, delegation)?;
                ProofEvidence::Request {
                    binding,
                    delegation: chain,
                }
            }
            ProofEnvelopeBody::Forward(binding) => ProofEvidence::Forward(binding),
            ProofEnvelopeBody::Reply(binding) => ProofEvidence::Reply(binding),
            ProofEnvelopeBody::Denial(binding) => ProofEvidence::Denial(binding),
            ProofEnvelopeBody::NodeAdvertisement(advertisement) => {
                ProofEvidence::NodeAdvertisement(advertisement)
            }
            ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal) => {
                ProofEvidence::AdvertisementWithdrawal(withdrawal)
            }
            ProofEnvelopeBody::TopicPublication(binding) => {
                if proof_epoch != current_epoch || current_time >= effective_expires {
                    return Err(VerificationFailure::Stale(Some(
                        SeloIdentityError::ProofStale,
                    )));
                }
                match self
                    .directory
                    .topic_authority(&binding)
                    .map_err(map_key_lookup_failure)?
                {
                    TopicAuthorityStatus::Active => ProofEvidence::TopicPublication(binding),
                    TopicAuthorityStatus::Expired => {
                        return Err(VerificationFailure::Stale(Some(
                            SeloIdentityError::ProofStale,
                        )));
                    }
                    TopicAuthorityStatus::Denied => {
                        return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
                    }
                }
            }
        };
        if proof_epoch != current_epoch || current_time >= effective_expires {
            return Err(VerificationFailure::Stale(Some(
                SeloIdentityError::ProofStale,
            )));
        }
        Ok(evidence)
    }

    fn verify_delegation_chain(
        &self,
        binding: &RequestBinding,
        signed_grants: Vec<SignedDelegationGrant>,
    ) -> Result<DelegationChain, VerificationFailure<SeloIdentityError>> {
        let Some(first) = signed_grants.first() else {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::Empty,
            }));
        };
        let Some(leaf) = signed_grants.last() else {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::Empty,
            }));
        };
        if signed_grants.len() > MAX_DELEGATION_DEPTH {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::TooDeep,
            }));
        }
        if first.deployment != binding.deployment
            || leaf.subject != binding.caller.principal
            || leaf.issuer != binding.grant_issuer
            || leaf.issuer_revision != binding.authority_revision
        {
            return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
        }
        let mut grants: Vec<DelegationGrant> = Vec::with_capacity(signed_grants.len());
        for signed in signed_grants {
            let transcript = delegation_grant_view_transcript(&signed.as_unsigned_parts())
                .map_err(invalid_proof)?;
            self.verify_aid_signature(&signed.issuer, &transcript, &signed.signature)?;
            grants.push(signed.into_delegation_grant());
        }
        let limits = DelegationLimits {
            depth: std::num::NonZeroUsize::new(MAX_DELEGATION_DEPTH)
                .ok_or_else(|| invalid_proof(SeloIdentityError::SizeLimit))?,
            scopes_per_grant: std::num::NonZeroUsize::new(MAX_SCOPES_PER_GRANT)
                .ok_or_else(|| invalid_proof(SeloIdentityError::SizeLimit))?,
        };
        DelegationChain::new(grants, limits)
            .map_err(|refusal| invalid_proof(SeloIdentityError::InvalidDelegation { refusal }))
    }
}

impl<S, D> IdentityPort for SeloIdentityProvider<S, D>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
{
    type Error = SeloIdentityError;

    fn assurance(&self) -> IdentityAssurance {
        IdentityAssurance::Cryptographic
    }

    fn verify<'a>(
        &'a self,
        input: VerificationInput<'a>,
    ) -> impl std::future::Future<
        Output = Result<Arc<EvidenceClaims>, VerificationFailure<Self::Error>>,
    > + 'a {
        std::future::ready(self.verify_sync(input))
    }

    fn protect<'a>(
        &'a self,
        input: ProtectionInput<'a>,
    ) -> impl std::future::Future<Output = Result<Box<[u8]>, Self::Error>> + 'a {
        std::future::ready(self.protect_sync(input))
    }
}

/// Configuration for [`SeloMeshIdentity`] beyond cryptographic identity and authority ports.
pub struct SeloMeshConfig {
    /// Deployment ID every peer belongs to.
    pub deployment: DeploymentId,
    /// Tenant ID for outgoing calls.
    pub tenant: TenantId,
    /// mTLS Zenoh network configuration (X.509 `deployment_roots` distinct from KERI roots).
    pub network: Network,
    /// Discovery epoch published in advertisements and withdrawals.
    pub discovery_epoch: DiscoveryEpoch,
    /// Hint TTL in milliseconds for advertisements.
    pub discovery_ttl_millis: NonZeroU64,
    /// Non-zero proof TTL in authority clock ticks.
    pub proof_ttl_ticks: NonZeroU64,
    /// Wire size and JSON depth bounds enforced on mesh messages.
    ///
    /// Selo RPC nodes should default to [`crate::SELO_RPC_WIRE_LIMITS`]
    /// (`input_bytes = 45_056`, `proof_bytes = 16_384`, `nesting = 12`), not
    /// `bombay::remote::DEFAULT_MESH_WIRE_LIMITS` (`input_bytes = 8_192`, `nesting = 8`)
    /// or `json::Limits::standard()` (`proof_bytes = 64`).
    pub wire_limits: json::Limits,
}

/// Full `bombay::remote::MeshIdentity` adapter wrapping [`SeloIdentityProvider`] and [`MeshAuthority`].
pub struct SeloMeshIdentity<S, D, A> {
    node_aid: NodeAid,
    provider: SeloIdentityProvider<S, D>,
    authority: A,
    config: SeloMeshConfig,
}

impl<S, D, A> SeloMeshIdentity<S, D, A>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    A: MeshAuthority,
{
    /// Bootstrap an infrastructure mesh identity enforcing `Ed25519N` / `ECDSA256r1N` and
    /// non-empty `trusted_infra_roots` membership (HLD §2.3).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if the signer is transferable, untrusted, or misconfigured.
    pub fn bootstrap_infra(
        signer: S,
        directory: D,
        delegations: Arc<dyn DelegationSource>,
        authority: A,
        config: SeloMeshConfig,
        trusted_infra_roots: &BTreeSet<InfraNodeAid>,
    ) -> Result<Self, SeloIdentityError> {
        validate_wire_limits(config.wire_limits)?;
        let infra = bootstrap_infra_node_aid(&signer)?;
        verify_deployment_roots(&infra, trusted_infra_roots)?;
        let node_aid = infra.as_node_aid().clone();
        let principal = PrincipalAid::from(node_aid.clone());
        let provider = SeloIdentityProvider::new(
            principal,
            signer,
            None,
            directory,
            delegations,
            config.proof_ttl_ticks,
        )?;
        Ok(Self {
            node_aid,
            provider,
            authority,
            config,
        })
    }

    /// Construct a mesh identity for any validated [`NodeAid`] (e.g., transferable controller/agent).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if signer/AID validation fails.
    pub fn new(
        node_aid: NodeAid,
        signer: S,
        key_index: Option<u32>,
        directory: D,
        delegations: Arc<dyn DelegationSource>,
        authority: A,
        config: SeloMeshConfig,
    ) -> Result<Self, SeloIdentityError> {
        validate_wire_limits(config.wire_limits)?;
        let principal = PrincipalAid::from(node_aid.clone());
        let provider = SeloIdentityProvider::new(
            principal,
            signer,
            key_index,
            directory,
            delegations,
            config.proof_ttl_ticks,
        )?;
        Ok(Self {
            node_aid,
            provider,
            authority,
            config,
        })
    }

    /// Borrow the inner [`SeloIdentityProvider`].
    #[must_use]
    pub const fn provider(&self) -> &SeloIdentityProvider<S, D> {
        &self.provider
    }

    fn claims_are_fresh(&self, claims: &EvidenceClaims) -> bool {
        let Ok(epoch) = self.provider.directory.current_epoch() else {
            return false;
        };
        let Ok(now) = self.provider.directory.current_time() else {
            return false;
        };
        claims.epoch == epoch && now < claims.expires_at
    }
}

impl<S, D, A> MeshIdentity for SeloMeshIdentity<S, D, A>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    A: MeshAuthority,
{
    type Error = SeloIdentityError;

    fn node_aid(&self) -> &NodeAid {
        &self.node_aid
    }

    fn grant_issuer(&self, target: &NodeAid) -> PrincipalAid {
        self.provider
            .delegations
            .grant_issuer(target)
            .unwrap_or_else(|| self.principal())
    }

    fn authority_revision(&self, target: &NodeAid) -> u64 {
        self.provider
            .delegations
            .authority_revision(target)
            .unwrap_or(0)
    }

    fn deployment(&self) -> &DeploymentId {
        &self.config.deployment
    }

    fn tenant(&self) -> &TenantId {
        &self.config.tenant
    }

    fn network(&self) -> &Network {
        &self.config.network
    }

    fn assurance(&self) -> IdentityAssurance {
        IdentityAssurance::Cryptographic
    }

    fn wire_limits(&self) -> json::Limits {
        self.config.wire_limits
    }

    fn protect<'a>(
        &'a self,
        input: ProtectionInput<'a>,
    ) -> impl std::future::Future<Output = Result<Box<[u8]>, Self::Error>> + Send + 'a {
        std::future::ready(self.provider.protect_sync(input))
    }

    fn verify<'a>(
        &'a self,
        input: VerificationInput<'a>,
    ) -> impl std::future::Future<
        Output = Result<Arc<EvidenceClaims>, VerificationFailure<Self::Error>>,
    > + Send
    + 'a {
        std::future::ready(self.provider.verify_sync(input))
    }

    fn authorize_inbound(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        if request.deployment != self.config.deployment
            || claims.subject() != ProofSubject::Request(request)
            || !self.claims_are_fresh(claims)
        {
            return Err(AuthorizationDenial::Forbidden);
        }
        self.authority.authorize_inbound(claims, request)
    }

    fn authorize_forwarding(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        if request.deployment != self.config.deployment
            || claims.subject() != ProofSubject::Request(request)
            || !self.claims_are_fresh(claims)
        {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        let Some(provenance) = &request.forwarding else {
            return Err(ForwardingRefusal::Empty);
        };
        provenance.validate_for_request(request, ForwardingLimits::two_hop())?;
        if provenance.first_hop().gateway != self.node_aid {
            return Err(ForwardingRefusal::UnexpectedGateway);
        }
        self.authority.authorize_forwarding(claims, request)
    }

    fn discovery_epoch(&self) -> DiscoveryEpoch {
        self.config.discovery_epoch
    }

    fn discovery_ttl_millis(&self) -> NonZeroU64 {
        self.config.discovery_ttl_millis
    }

    fn authority_time(&self) -> AuthorityTime {
        self.provider
            .directory
            .current_time()
            .unwrap_or(AuthorityTime(u64::MAX))
    }

    fn advertisement_expires_at(&self) -> AuthorityTime {
        let Ok(now) = self.provider.directory.current_time() else {
            return AuthorityTime(0);
        };
        now.0
            .checked_add(self.config.proof_ttl_ticks.get())
            .map_or(AuthorityTime(0), AuthorityTime)
    }

    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        self.authority.responder_authority(request)
    }

    fn authorize_topic(&self, request: &TopicAuthorityRequest) -> Result<(), AuthorizationRefusal> {
        self.authority.authorize_topic(request)
    }

    fn authorize_inbound_publication(
        &self,
        claims: &EvidenceClaims,
        binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        if binding.deployment != self.config.deployment
            || claims.subject() != ProofSubject::TopicPublication(binding)
            || !self.claims_are_fresh(claims)
        {
            return Err(AuthorizationDenial::Forbidden);
        }
        self.authority
            .authorize_inbound_publication(claims, binding)
    }

    fn topic_grant_issuer(&self, topic: &TopicName) -> PrincipalAid {
        self.provider
            .delegations
            .topic_grant_issuer(topic)
            .unwrap_or_else(|| self.principal())
    }

    fn topic_authority_revision(&self, topic: &TopicName) -> u64 {
        self.provider
            .delegations
            .topic_authority_revision(topic)
            .unwrap_or(0)
    }

    fn topic_publication_expires_at(&self, topic: &TopicName) -> AuthorityTime {
        let base = self.advertisement_expires_at();
        match self
            .provider
            .delegations
            .topic_publication_expires_at(topic)
        {
            Some(cap) => base.min(cap),
            None => base,
        }
    }
}

pub(crate) fn is_non_transferable_aid(aid: &PrincipalAid) -> bool {
    match aid.as_ref() {
        Identifier::Basic(prefix) => !prefix.code().is_transferable(),
        Identifier::SelfAddressing(_) => false,
    }
}

pub(crate) fn validate_signer_for_aid<S>(
    aid: &PrincipalAid,
    signer: &S,
    key_index: Option<u32>,
) -> Result<(), SeloIdentityError>
where
    S: Signer,
    S::Error: Send + Sync + 'static,
{
    let vk = signer
        .current_verifying_key()
        .map_err(|source| SeloIdentityError::SignerFailed {
            source: Box::new(source),
        })?;
    if is_non_transferable_aid(aid) {
        let Identifier::Basic(prefix) = aid.as_ref() else {
            return Err(SeloIdentityError::UnsupportedInfraKey);
        };
        validate_infra_verkey_code(*prefix.code())?;
        if key_index.is_some() {
            return Err(SeloIdentityError::NonCanonicalSignature);
        }
        if prefix.as_matter() != vk.as_matter() {
            return Err(SeloIdentityError::SignerKeyMismatch);
        }
    } else if !matches!(vk.code(), VerKeyCode::Ed25519 | VerKeyCode::ECDSA256r1) {
        return Err(SeloIdentityError::UnsupportedTransferableKey);
    }
    Ok(())
}

fn validate_wire_limits(limits: json::Limits) -> Result<(), SeloIdentityError> {
    const MIN_PROOF_BYTES: usize = 512;
    const FORWARD_OVERHEAD_BYTES: usize = 26;
    if limits.proof_bytes.get() < MIN_PROOF_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    let forward_total = FORWARD_OVERHEAD_BYTES
        .checked_add(limits.input_bytes.get())
        .and_then(|sum| sum.checked_add(limits.proof_bytes.get()))
        .ok_or(SeloIdentityError::SizeLimit)?;
    if forward_total > MAX_PROTECTED_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    Ok(())
}

fn validate_infra_verkey_code(code: VerKeyCode) -> Result<(), SeloIdentityError> {
    match code {
        VerKeyCode::Ed25519N | VerKeyCode::ECDSA256r1N => Ok(()),
        VerKeyCode::Ed25519
        | VerKeyCode::ECDSA256r1
        | VerKeyCode::ECDSA256k1
        | VerKeyCode::ECDSA256k1N
        | VerKeyCode::Ed448
        | VerKeyCode::Ed448N => Err(SeloIdentityError::UnsupportedInfraKey),
    }
}

fn required_signer(subject: ProofSubject<'_>) -> Result<PrincipalAid, SeloIdentityError> {
    match subject {
        ProofSubject::Request(binding) => Ok(binding.caller.principal.clone()),
        ProofSubject::Forward(binding) => {
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            Ok(PrincipalAid::from(provenance.last_hop().gateway.clone()))
        }
        ProofSubject::Reply(binding) | ProofSubject::Denial(binding) => {
            Ok(PrincipalAid::from(binding.target.node.clone()))
        }
        ProofSubject::NodeAdvertisement(advertisement) => {
            Ok(PrincipalAid::from(advertisement.node().clone()))
        }
        ProofSubject::AdvertisementWithdrawal(withdrawal) => {
            Ok(PrincipalAid::from(withdrawal.node.clone()))
        }
        ProofSubject::TopicPublication(binding) => {
            Ok(PrincipalAid::from(binding.publisher.node.clone()))
        }
    }
}

fn validate_subject_invariants(subject: ProofSubject<'_>) -> Result<(), SeloIdentityError> {
    if let Some(binding) = subject.request() {
        if let Some(provenance) = &binding.forwarding {
            provenance
                .validate_for_request(binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
        } else if matches!(subject, ProofSubject::Forward(_)) {
            return Err(SeloIdentityError::InvalidForwardingProvenance {
                refusal: ForwardingRefusal::Empty,
            });
        }
    }
    if let ProofSubject::TopicPublication(binding) = subject
        && binding.sequence == u64::MAX
    {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    Ok(())
}

fn build_envelope_body(
    subject: ProofSubject<'_>,
    delegations: &dyn DelegationSource,
) -> Result<ProofEnvelopeBody, SeloIdentityError> {
    match subject {
        ProofSubject::Request(binding) => {
            let grants = delegations.delegation_for(binding)?;
            if grants.is_empty() {
                return Err(SeloIdentityError::InvalidDelegation {
                    refusal: GrantRefusal::Empty,
                });
            }
            if grants.len() > MAX_DELEGATION_DEPTH {
                return Err(SeloIdentityError::InvalidDelegation {
                    refusal: GrantRefusal::TooDeep,
                });
            }
            Ok(ProofEnvelopeBody::Request {
                binding: binding.clone(),
                delegation: grants,
            })
        }
        ProofSubject::Forward(binding) => Ok(ProofEnvelopeBody::Forward(binding.clone())),
        ProofSubject::Reply(binding) => Ok(ProofEnvelopeBody::Reply(binding.clone())),
        ProofSubject::Denial(binding) => Ok(ProofEnvelopeBody::Denial(binding.clone())),
        ProofSubject::NodeAdvertisement(advertisement) => {
            Ok(ProofEnvelopeBody::NodeAdvertisement(advertisement.clone()))
        }
        ProofSubject::AdvertisementWithdrawal(withdrawal) => Ok(
            ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal.clone()),
        ),
        ProofSubject::TopicPublication(binding) => {
            Ok(ProofEnvelopeBody::TopicPublication(binding.clone()))
        }
    }
}

fn clamp_expires_at(envelope_expires: AuthorityTime, body: &ProofEnvelopeBody) -> AuthorityTime {
    match body.inner_expires_at() {
        Some(inner) => envelope_expires.min(inner),
        None => envelope_expires,
    }
}

fn validate_context(
    context: VerificationContext<'_>,
    body: &ProofEnvelopeBody,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    validate_subject_invariants(body.as_subject()).map_err(invalid_proof)?;
    let subject = body.as_subject();
    match context {
        VerificationContext::InboundRequest { deployment } => {
            check_purpose(subject.purpose(), ProofPurpose::Request)?;
            check_deployment(subject.deployment(), deployment)
        }
        VerificationContext::InboundAdvertisement {
            deployment,
            expected_node,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::NodeAdvertisement)?;
            check_deployment(subject.deployment(), deployment)?;
            check_expected_node(
                subject.advertisement().map(NodeAdvertisement::node),
                expected_node,
            )
        }
        VerificationContext::InboundWithdrawal {
            deployment,
            expected_node,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::AdvertisementWithdrawal)?;
            check_deployment(subject.deployment(), deployment)?;
            check_expected_node(subject.withdrawal().map(|w| &w.node), expected_node)
        }
        VerificationContext::InboundTopicPublication {
            deployment,
            tenant,
            topic,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::TopicPublication)?;
            check_deployment(subject.deployment(), deployment)?;
            let Some(binding) = subject.topic_publication() else {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Purpose));
            };
            if &binding.tenant != tenant || &binding.topic != topic {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
            }
            Ok(())
        }
        VerificationContext::Expected(expected) => {
            check_purpose(subject.purpose(), expected.purpose())?;
            if subject != expected {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
            }
            Ok(())
        }
    }
}

fn check_purpose(
    actual: ProofPurpose,
    expected: ProofPurpose,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if actual == expected {
        Ok(())
    } else {
        Err(VerificationFailure::Invalid(InvalidEvidence::Purpose))
    }
}

fn check_deployment(
    actual: &DeploymentId,
    expected: &DeploymentId,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if actual == expected {
        Ok(())
    } else {
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    }
}

fn check_expected_node(
    actual: Option<&NodeAid>,
    expected: Option<&NodeAid>,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if expected.is_some_and(|node| actual != Some(node)) {
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    } else {
        Ok(())
    }
}

fn invalid_proof(source: SeloIdentityError) -> VerificationFailure<SeloIdentityError> {
    VerificationFailure::Invalid(InvalidEvidence::Proof(Some(source)))
}

fn map_key_lookup_failure(source: KeyLookupError) -> VerificationFailure<SeloIdentityError> {
    match source {
        KeyLookupError::Unavailable { .. } | KeyLookupError::LockPoisoned => {
            VerificationFailure::Unavailable(Some(SeloIdentityError::KeyLookup { source }))
        }
        KeyLookupError::Stale { .. } => {
            VerificationFailure::Stale(Some(SeloIdentityError::KeyLookup { source }))
        }
        KeyLookupError::UnknownAid
        | KeyLookupError::InvalidKel { .. }
        | KeyLookupError::InvalidIdentifier { .. }
        | KeyLookupError::TransferablePrefixRequiresKel
        | KeyLookupError::NonTransferablePrefixRequiresInfraRoot
        | KeyLookupError::UnsupportedMultisigThreshold
        | KeyLookupError::MalformedThreshold { .. }
        | KeyLookupError::KelRollback { .. }
        | KeyLookupError::KelDuplicity { .. }
        | KeyLookupError::EpochOverflow => VerificationFailure::Invalid(InvalidEvidence::Proof(
            Some(SeloIdentityError::KeyLookup { source }),
        )),
    }
}
