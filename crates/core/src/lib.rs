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
mod delegation_chain;
mod did_webs;
mod dossier;
mod envelope_context;
mod error;
mod event_framing;
mod frame;
mod identifiers;
mod ipex;
mod key_algorithm;
mod kms_wire;
mod multisig;
mod pre_verified;
mod recovery;
mod relay_crypto;
mod rotation;
mod sealed_inner;
mod sealed_wire;
mod secret_seed;
mod software_custody;
mod software_key_pair;
mod sole_signer;
mod tel;
mod xwing_keyring;
mod xwing_keys;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::crypto::{DigestError, digest};
use keri_events::{BasicPrefix, Digest, Identifier, Said, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub use argon2::Error as Argon2Error;
pub use base64::DecodeError as Base64DecodeError;
pub use cesr::crypto::{Salt, SaltError, Tier};
pub use controller::{
    AnchoredInteraction, ControllerLedger, DelegatedInception, InceptedIdentity, InceptionConfig,
    NextKeyStrategy, PendingInteraction, ReservePolicy, RotationPlan, abandon_orphaned_rotation,
    abandon_rotation, delegate_incept, finalize_rotation, incept, interact, prepare_rotation,
};
pub use custody::{
    AbandonJustification, AbandonOrder, AbandonReceipt, CustodyPhase, PromotionOrder,
    PromotionReceipt, PromotionTicket, RotationCustody, SignStagedOrder, Signer,
    StageRotationOrder, StagedAbandonTarget, StagedKeyMaterial,
};
pub use delegation_chain::{DelegationChainRoleError, VerifiedDelegationChain};
pub use did_webs::{
    DerivedDidWebsArtifacts, DidDocumentMetadata, DidServiceEndpoint, DidWebsDeriveError,
    derive_did_webs_artifacts,
};
pub use dossier::{DossierBuildError, DossierBuilder, StagedDossierAnchor};
pub use envelope_context::{EnvelopeContext, PushTeaserContext};
pub use error::{
    ControllerError, CustodyError, FrameValidationError, RecoveryError, RelayCryptoError,
    RotationTransitionError,
};
pub use frame::{CesrFrame, HIGH_ASSURANCE_MAX_FRAME_BYTES};
pub use hpke::HpkeError;
pub use hpke::rand_core::{CryptoRng, Rng, TryCryptoRng, TryRng, UnwrapErr};
pub use identifiers::{
    CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid, EnvelopeSaid, EventSaid,
    InfraNodeAid, RoleIdentifierError, SenderAid, SequenceNo, SequenceOverflowError,
};
pub use ipex::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder,
    BoundStateUpdateBuilder, EdgeOperator, EdgeRule, IpexExchangeMachine, IpexMachineError,
    IpexRoute, IssueBuilder, OutboundApplyDraft, OutboundGrantDraft, OutboundOfferDraft,
    RegistryInceptionBuilder, RevokeBuilder, SectionDisclosure, SerializedAcdc,
    SerializedBlindableEvent, StartedIpexExchange, ThresholdCodec, validate_ipex_route_transition,
};
pub use keri::{PathConvention, SaltyStretcher, StretchedKey};
pub use key_algorithm::{KeyAlgorithm, KeyTransferability};
pub use kms_wire::{
    KMS_UDS_WIRE_VERSION, KmsSignatureAlgorithm, KmsWireEnvelope, KmsWireReply, KmsWireRequest,
    MAX_KMS_UDS_FRAME_BYTES,
};
pub use multisig::{
    MultisigCoSignNotice, MultisigCoordinator, MultisigError, MultisigInceptionSpec,
    MultisigParticipant, MultisigProgress, MultisigRotationSpec,
};
pub use pre_verified::{PreVerifiedEvent, PreVerifiedEventError};
pub use recovery::{
    Argon2Params, BrowserRecoveryRoute, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PARALLELISM, MAX_ARGON2_WORK_FACTOR_KIB_ITERS, MAX_CARD_INPUT_BYTES,
    MAX_RECOVERY_KIT_WIRE_BYTES, MAX_RECOVERY_PASSPHRASE_BYTES, MIN_ARGON2_ITERATIONS,
    MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_PARALLELISM, MIN_RECOVERY_PASSPHRASE_BYTES,
    NonPrfFallbackPreference, OpenedRecoveryKit, PRF_RECOVERY_KIT_VERSION_V1, PrfAvailability,
    PrfOutput, PrfRecoveryKit, RECOVERY_CARD_HRP, RECOVERY_CARD_VERSION_V1,
    RECOVERY_CIPHERTEXT_BYTES, RECOVERY_KEY_COMMITMENT_BYTES, RECOVERY_KIT_VERSION_V1,
    RECOVERY_NONCE_BYTES, RECOVERY_SALT_BYTES, RECOVERY_SECRET_KEY_BYTES, RECOVERY_SECRET_KEY_HRP,
    RECOVERY_SECRET_KEY_VERSION_V1, RECOVERY_SEED_BYTES, RECOVERY_TAG_BYTES, RecoveryCard,
    RecoveryKit, RecoveryPassphrase, RecoverySecretKey, open_prf_recovery_kit, open_recovery_kit,
    passkey_prf_input, seal_prf_recovery_kit, seal_recovery_kit, select_browser_recovery_route,
};
pub use relay_crypto::{
    OpenedPushTeaser, OpenedRelayEnvelope, SenderAuthority, SenderSigningSlot,
    envelope_signing_transcript, open_push_teaser, open_relay, push_teaser_signing_transcript,
    seal_push_teaser, seal_push_teaser_with_signatures, seal_relay, seal_relay_with_signatures,
};
pub use rotation::{
    FinalizedRotation, KelCommitProof, LastPromotedRotation, LedgerPromotionRecord,
    PendingRotation, PrepareOutcome, RotationCommandId, RotationKind, RotationLedger,
    RotationPhase,
};
pub use sealed_inner::MAX_INNER_SIGNATURES;
pub use sealed_wire::{
    MAX_PUSH_TEASER_WIRE_BYTES, MIN_SEALED_WIRE_BYTES, SealedPushTeaser, SealedRelayEnvelope,
};
pub use secrecy::{ExposeSecret, SecretBox};
pub use secret_seed::SecretSeed;
pub use software_custody::{SoftwareCustody, SoftwareCustodyCheckpoint};
pub use software_key_pair::SoftwareKeyPair;
pub use tel::{
    BlindableTelBatchItem, StagedBlindableTelBatch, StagedV1TelEvent, stage_blindable_tel_batch,
    stage_v1_tel_event,
};
pub use xwing_keyring::{
    DecryptionKeySlot, RetirePreviousOutcome, XWingEncryptionKeyring, XWingKeySlot,
};
pub use xwing_keys::{
    HPKE_AEAD_TAG_BYTES, XWING_ENCAPPED_KEY_BYTES, XWING_KEY_ID_BYTES, XWING_PUBLIC_KEY_BYTES,
    XWingKeyId, XWingKeyPair, XWingKeyPurpose, XWingPublicKey,
};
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
    use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
    use cesr::crypto::{Ed25519, KeyPair, digest};
    use keri_events::{Digest, VerifyingKey};

    use super::*;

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
