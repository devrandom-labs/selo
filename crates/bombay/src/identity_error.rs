//! Failures of the Selo mesh identity: configuration, proof framing, signatures, delegation,
//! freshness, and key lookup.

use bombay::ports::identity::{ForwardingRefusal, GrantRefusal};
use cesr::crypto::{DigestError, VerificationError};
use keri::Rejection;
use keri_events::SigningThresholdError;

use crate::key_directory::KeyLookupError;

/// One bound of the mesh wire limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireLimit {
    /// Most protected bytes of one message.
    InputBytes,
    /// Most bytes of one proof.
    ProofBytes,
    /// Most bytes of one decoded JSON key, string, or number.
    TokenBytes,
    /// Most simultaneously open JSON objects and arrays.
    Nesting,
    /// Most native JSON parser states.
    ParserStates,
}

/// Authoritative error returned by [`SeloIdentityProvider`](crate::SeloIdentityProvider) and
/// [`SeloMeshIdentity`](crate::SeloMeshIdentity).
#[derive(Debug, thiserror::Error)]
pub enum SeloIdentityError {
    /// A configured mesh wire limit is below what Selo's own messages need or above the
    /// high-assurance profile.
    #[error("mesh wire limit {limit:?} is {configured}, outside {floor}..={ceiling}")]
    WireLimitOutOfRange {
        /// The limit that is out of range.
        limit: WireLimit,
        /// Value the configuration carries.
        configured: usize,
        /// Smallest admissible value.
        floor: usize,
        /// Largest admissible value.
        ceiling: usize,
    },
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
