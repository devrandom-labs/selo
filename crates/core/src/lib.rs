//! Pure sans-IO KERI controller primitives, canonical wire framing, crash-safe 2-phase
//! rotation state machine, delegated sub-AID lifecycle, and algorithm-agile custody ports.
//!
//! `selo-core` is `#![no_std]` (`alloc`-capable and `wasm32`-ready) with zero
//! `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx`, or `jsonschema` dependencies.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod controller;
mod custody;
mod error;
mod recovery;
mod relay_crypto;
mod rotation;

use alloc::vec::Vec;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::crypto::{DigestError, digest};
use keri_codec::{EventMessage, MessageLimits};
use keri_events::{BasicPrefix, Digest, Identifier, Said, VerifyingKey};
use selo_verify::{DEFAULT_MESSAGE_LIMITS, MAX_WIRE_FRAME_BYTES};
use serde::{Deserialize, Deserializer, Serialize, de};
use subtle::ConstantTimeEq;

pub use argon2::Error as Argon2Error;
pub use controller::{
    AnchoredInteraction, ControllerLedger, DelegatedInception, InceptedIdentity, InceptionConfig,
    NextKeyStrategy, RotationPlan, abandon_orphaned_rotation, abandon_rotation, delegate_incept,
    finalize_rotation, incept, interact, prepare_rotation,
};
pub use custody::{
    AbandonOrder, AbandonReceipt, CustodyPhase, KeyAlgorithm, KeyTransferability, PromotionOrder,
    PromotionReceipt, PromotionTicket, RotationCustody, SecretSeed, SignStagedOrder, Signer,
    SoftwareCustody, SoftwareCustodyCheckpoint, SoftwareKeyPair, StageRotationOrder,
    StagedAbandonTarget, StagedKeyMaterial,
};
pub use error::{
    ControllerError, CustodyError, FrameValidationError, RecoveryError, RelayCryptoError,
    RotationTransitionError,
};
pub use hpke::HpkeError;
pub use hpke::rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng, UnwrapErr};
pub use recovery::{
    Argon2Params, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM,
    MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PARALLELISM,
    MAX_ARGON2_WORK_FACTOR_KIB_ITERS, MAX_CARD_INPUT_BYTES, MAX_RECOVERY_KIT_WIRE_BYTES,
    MAX_RECOVERY_PASSPHRASE_BYTES, MIN_ARGON2_ITERATIONS, MIN_ARGON2_MEMORY_KIB,
    MIN_ARGON2_PARALLELISM, MIN_RECOVERY_PASSPHRASE_BYTES, OpenedRecoveryKit, RECOVERY_CARD_HRP,
    RECOVERY_CARD_VERSION_V1, RECOVERY_CIPHERTEXT_BYTES, RECOVERY_KEY_COMMITMENT_BYTES,
    RECOVERY_KIT_VERSION_V1, RECOVERY_NONCE_BYTES, RECOVERY_SALT_BYTES, RECOVERY_SECRET_KEY_BYTES,
    RECOVERY_SECRET_KEY_HRP, RECOVERY_SECRET_KEY_VERSION_V1, RECOVERY_SEED_BYTES,
    RECOVERY_TAG_BYTES, RecoveryCard, RecoveryKit, RecoveryPassphrase, RecoverySecretKey,
    open_recovery_kit, seal_recovery_kit,
};
pub use relay_crypto::{
    CommandId, DecryptionKeySlot, EnvelopeContext, HPKE_AEAD_TAG_BYTES, MAX_INNER_SIGNATURES,
    MAX_PUSH_TEASER_WIRE_BYTES, MAX_RELAY_ENVELOPE_WIRE_BYTES, MIN_SEALED_WIRE_BYTES,
    OpenedPushTeaser, OpenedRelayEnvelope, RetirePreviousOutcome, SealedPushTeaser,
    SealedRelayEnvelope, SenderAuthority, SenderSigningSlot, XWING_ENCAPPED_KEY_BYTES,
    XWING_KEY_ID_BYTES, XWING_PUBLIC_KEY_BYTES, XWingEncryptionKeyring, XWingKeyId, XWingKeyPair,
    XWingKeyPurpose, XWingKeySlot, XWingPublicKey, envelope_signing_transcript, open_push_teaser,
    open_relay, parse_non_transferable_basic_prefix, seal_push_teaser,
    seal_push_teaser_with_signatures, seal_relay, seal_relay_with_signatures,
};
pub use rotation::{
    FinalizedRotation, KelCommitProof, LastPromotedRotation, LedgerPromotionRecord,
    PendingRotation, PrepareOutcome, RotationCommandId, RotationKind, RotationLedger,
    RotationPhase,
};
pub use secrecy::{ExposeSecret, SecretBox};
pub use zeroize::Zeroizing;

/// Maximum length in bytes of an opaque device-scoped [`PromotionTicket`].
pub const MAX_PROMOTION_TICKET_BYTES: usize = 4_096;

/// Result of constant-time pre-rotation commitment verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitmentMatch {
    /// Verifying key digest equals the committed digest.
    Matched,
    /// Verifying key digest does not match the committed digest.
    Mismatched,
}

/// Opaque validated canonical CESR wire frame (HLD §3.2 Wire Framing Law).
///
/// KERI/CESR payloads travel as exact raw bytes across RPC and transport
/// boundaries so outer JSON envelopes never re-serialize canonical KERI JSON
/// or invalidate SAIDs and signatures. Deserialization re-validates via
/// [`CesrFrame::from_single_event_default`] so malformed or trailing-byte frames
/// fail closed at every trust boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CesrFrame {
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CesrFrameWire {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for CesrFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CesrFrameWire::deserialize(deserializer)?;
        Self::from_single_event_default(wire.bytes).map_err(de::Error::custom)
    }
}

impl CesrFrame {
    /// Validate that `bytes` holds one bounded canonical KERI event message.
    ///
    /// # Errors
    /// Returns [`FrameValidationError`] if `bytes` is empty, oversized, malformed,
    /// or contains trailing bytes.
    pub fn from_single_event(
        bytes: Vec<u8>,
        limits: MessageLimits,
    ) -> Result<Self, FrameValidationError> {
        if bytes.is_empty() || bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err(FrameValidationError::SizeBound);
        }
        let (_, rest) = EventMessage::parse(&bytes, limits)
            .map_err(|source| FrameValidationError::Wire { source })?;
        if !rest.is_empty() {
            return Err(FrameValidationError::TrailingBytes);
        }
        Ok(Self { bytes })
    }

    /// Validate with [`DEFAULT_MESSAGE_LIMITS`].
    ///
    /// # Errors
    /// Returns [`FrameValidationError`] if validation fails.
    pub fn from_single_event_default(bytes: Vec<u8>) -> Result<Self, FrameValidationError> {
        Self::from_single_event(bytes, DEFAULT_MESSAGE_LIMITS)
    }

    /// Borrow the exact canonical CESR wire bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the frame into its raw canonical CESR bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Closed wake classification for mobile Relay notifications (HLD §5.3).
///
/// Never encode wake urgency in a `bool`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WakeClass {
    /// High-priority visible alert (multisig co-sign, delegation approval, HITL checkpoint).
    UserActionRequired,
    /// Best-effort rate-capped background wake (witness receipts, KEL sync).
    BackgroundSync,
}

/// Compute a Day-1 post-quantum-upgradeable `BLAKE3-512` pre-rotation commitment
/// digest over a verifying key (HLD §4.2).
///
/// # Errors
/// Returns a [`DigestError`] if digest computation fails.
pub fn pq_pre_rotation_commitment(
    verifying_key: &VerifyingKey<'_>,
) -> Result<Digest<'static>, DigestError> {
    let matter = digest(DigestCode::Blake3_512, &verifying_key.to_qb64b())?;
    Ok(Digest::from_matter(matter))
}

/// Verify in constant time (`subtle::ConstantTimeEq`) whether `verifying_key` opens
/// `committed` using `committed`'s own CESR digest algorithm.
///
/// # Errors
/// Returns a [`DigestError`] if digest computation fails.
pub fn verify_pre_rotation_commitment(
    verifying_key: &VerifyingKey<'_>,
    committed: &Digest<'_>,
) -> Result<CommitmentMatch, DigestError> {
    let computed = digest(*committed.as_matter().code(), &verifying_key.to_qb64b())?;
    if bool::from(computed.raw().ct_eq(committed.as_matter().raw())) {
        Ok(CommitmentMatch::Matched)
    } else {
        Ok(CommitmentMatch::Mismatched)
    }
}

pub(crate) fn is_cesr_qb64_ascii(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn parse_said_qb64(qb64: &str) -> Option<Said<'static>> {
    if !is_cesr_qb64_ascii(qb64.as_bytes()) {
        return None;
    }
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())
        .ok()?;
    let narrowed = matter.narrow::<DigestCode>().ok()?;
    if narrowed.to_qb64() != qb64 {
        return None;
    }
    Some(Said::from_matter(narrowed.into_static()))
}

pub(crate) fn parse_blake3_512_digest_qb64(qb64: &str) -> Option<Digest<'static>> {
    if !is_cesr_qb64_ascii(qb64.as_bytes()) {
        return None;
    }
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())
        .ok()?;
    let narrowed = matter.narrow::<DigestCode>().ok()?;
    if *narrowed.code() != DigestCode::Blake3_512 || narrowed.to_qb64() != qb64 {
        return None;
    }
    Some(Digest::from_matter(narrowed.into_static()))
}

pub(crate) fn parse_identifier_qb64(qb64: &str) -> Option<Identifier<'static>> {
    if !is_cesr_qb64_ascii(qb64.as_bytes()) {
        return None;
    }
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())
        .ok()?;
    if let Ok(digest_matter) = matter.clone().narrow::<DigestCode>() {
        if digest_matter.to_qb64() != qb64 {
            return None;
        }
        return Some(Identifier::SelfAddressing(Said::from_matter(
            digest_matter.into_static(),
        )));
    }
    let verkey_matter = matter.narrow::<VerKeyCode>().ok()?;
    if verkey_matter.to_qb64() != qb64 {
        return None;
    }
    Some(Identifier::Basic(BasicPrefix::from_matter(
        verkey_matter.into_static(),
    )))
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use cesr::core::indexer::code::IndexMode;
    use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
    use cesr::crypto::{Ed25519, KeyPair, digest};
    use keri_codec::InceptionBuilder;
    use keri_events::{Digest, SigningThreshold, VerifyingKey};

    use super::*;

    fn build_valid_inception_frame() -> Result<Vec<u8>, Box<dyn core::error::Error>> {
        let current = KeyPair::<Ed25519>::generate()?;
        let next = KeyPair::<Ed25519>::generate()?;
        let vk = VerifyingKey::from_matter(current.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_vk = VerifyingKey::from_matter(next.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_digest = pq_pre_rotation_commitment(&next_vk)?;
        let icp = InceptionBuilder::new()
            .keys(vec![vk])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let sig = current.sign_indexed(icp.as_bytes(), 0, IndexMode::Both)?;
        let mut framed = icp.as_bytes().to_vec();
        framed.extend_from_slice(b"-AAB");
        framed.extend_from_slice(sig.to_qb64().as_bytes());
        Ok(framed)
    }

    #[test]
    fn empty_cesr_frame_is_rejected() {
        let result = CesrFrame::from_single_event_default(Vec::new());
        assert!(matches!(result, Err(FrameValidationError::SizeBound)));
    }

    #[test]
    fn cesr_frame_accepts_valid_event_and_preserves_exact_bytes()
    -> Result<(), Box<dyn core::error::Error>> {
        let raw = build_valid_inception_frame()?;
        let frame = CesrFrame::from_single_event_default(raw.clone())?;
        assert_eq!(frame.as_bytes(), raw.as_slice());
        assert_eq!(frame.into_bytes(), raw);
        Ok(())
    }

    #[test]
    fn cesr_frame_rejects_trailing_bytes() -> Result<(), Box<dyn core::error::Error>> {
        let single = build_valid_inception_frame()?;
        let mut with_trailing = single.clone();
        with_trailing.extend_from_slice(&single);
        assert!(matches!(
            CesrFrame::from_single_event_default(with_trailing),
            Err(FrameValidationError::TrailingBytes)
        ));
        Ok(())
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn cesr_frame_enforces_exact_max_wire_frame_boundary() {
        let at_exact_limit = vec![b'x'; MAX_WIRE_FRAME_BYTES];
        assert!(matches!(
            CesrFrame::from_single_event_default(at_exact_limit),
            Err(FrameValidationError::Wire { .. })
        ));

        let over_limit = vec![b'x'; MAX_WIRE_FRAME_BYTES + 1];
        assert!(matches!(
            CesrFrame::from_single_event_default(over_limit),
            Err(FrameValidationError::SizeBound)
        ));
    }

    #[test]
    fn pq_pre_rotation_commitment_uses_blake3_512() -> Result<(), Box<dyn core::error::Error>> {
        let pair = KeyPair::<Ed25519>::generate()?;
        let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let committed = pq_pre_rotation_commitment(&vk)?;
        let expected = Digest::from_matter(digest(DigestCode::Blake3_512, &vk.to_qb64b())?);
        assert_eq!(committed, expected);
        assert_eq!(committed.as_matter().code().as_str(), "0D");
        assert_eq!(
            verify_pre_rotation_commitment(&vk, &committed)?,
            CommitmentMatch::Matched
        );
        Ok(())
    }

    #[test]
    fn rotation_ledger_and_errors_have_no_drop_glue() {
        assert!(!core::mem::needs_drop::<RotationLedger>());
        assert!(!core::mem::needs_drop::<RotationTransitionError>());
        assert!(!core::mem::needs_drop::<PromotionReceipt>());
        assert!(!core::mem::needs_drop::<RotationCommandId>());
    }

    #[test]
    fn qb64_ascii_and_identifier_parsers_validate_strictly()
    -> Result<(), Box<dyn core::error::Error>> {
        assert!(!is_cesr_qb64_ascii(b""));
        assert!(!is_cesr_qb64_ascii(b"RA----0="));
        assert!(is_cesr_qb64_ascii(b"EAbc-_09"));

        let pair = KeyPair::<Ed25519>::generate()?;
        let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let vk_qb64 = vk.as_matter().to_qb64();
        let parsed_basic = parse_identifier_qb64(&vk_qb64);
        assert!(matches!(parsed_basic, Some(Identifier::Basic(_))));

        let mut with_trailing = vk_qb64;
        with_trailing.push_str("AAAA");
        assert!(parse_identifier_qb64(&with_trailing).is_none());
        assert!(parse_said_qb64("RA----0=").is_none());
        Ok(())
    }
}
