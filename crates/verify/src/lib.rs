//! Pure, stateless KERI KEL, delegation, superseding recovery, receipt, and signed
//! exchange envelope verifier.
//!
//! `selo-verify` is `#![no_std]` (`alloc`-capable and `wasm32`-ready) with
//! zero runtime, networking, async executor, or database dependencies.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod delegation;
pub mod envelope;
pub mod error;
pub mod kel;
pub mod receipt;

use cesr_stream::FrameLimits;
use keri_codec::{JsonLimits, MessageLimits};

pub use envelope::VerifiedEnvelope;
pub use error::VerifyError;
pub use kel::{EventCoordinate, RecoveryVerdict, VerifiedEvent, VerifiedKel};
pub use receipt::{VerifiedReceipt, WitnessReceiptSet};

/// Maximum bounded signed KERI frame size (`1 MiB`) enforced at untrusted wire boundaries.
pub const MAX_WIRE_FRAME_BYTES: usize = 1_048_576;

/// Default maximum distinct logical events accepted in one KEL stream.
pub const DEFAULT_MAX_STREAM_EVENTS: usize = 4_096;

/// Default maximum raw CESR frames (events, coalesced shares, and receipts) accepted in one stream.
pub const DEFAULT_MAX_STREAM_FRAMES: usize = 8_192;

/// Default maximum delegation chain depth accepted by [`Verifier::verify_signed_message`]
/// and [`Verifier::verify_same_sn_contest`].
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 8;

/// Default cumulative cryptographic signature verification budget per verifier call.
pub const DEFAULT_MAX_SIGNATURE_VERIFICATIONS: usize = 16_384;

/// Default bounded CESR framing and canonical JSON work limits.
pub const DEFAULT_MESSAGE_LIMITS: MessageLimits = MessageLimits::new(
    FrameLimits {
        max_body_bytes: MAX_WIRE_FRAME_BYTES,
        max_attachment_bytes: MAX_WIRE_FRAME_BYTES,
        max_attachment_groups: 64,
        max_group_elements: 256,
        max_signatures: 128,
        max_nested_groups: 64,
        max_nesting_depth: 8,
    },
    JsonLimits::new(1024, 32),
);

/// Policy applied when verifying KERI streams, detached receipts, and signed envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationPolicy {
    limits: MessageLimits,
    min_witnesses: u32,
    max_stream_events: usize,
    max_stream_frames: usize,
    max_delegation_depth: usize,
    max_signature_verifications: usize,
}

impl VerificationPolicy {
    /// Standard verification policy with bounded 1 MiB frames and zero extra witness floor.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            limits: DEFAULT_MESSAGE_LIMITS,
            min_witnesses: 0,
            max_stream_events: DEFAULT_MAX_STREAM_EVENTS,
            max_stream_frames: DEFAULT_MAX_STREAM_FRAMES,
            max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            max_signature_verifications: DEFAULT_MAX_SIGNATURE_VERIFICATIONS,
        }
    }

    /// Configured CESR framing and canonical JSON work limits.
    #[must_use]
    pub const fn limits(self) -> MessageLimits {
        self.limits
    }

    /// Override CESR framing and canonical JSON work limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: MessageLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Require at least `count` distinct witnesses (`toad` floor) on every verified event.
    #[must_use]
    pub const fn min_witnesses(mut self, count: u32) -> Self {
        self.min_witnesses = count;
        self
    }

    /// Minimum required distinct witnesses (`toad` floor).
    #[must_use]
    pub const fn min_witness_count(self) -> u32 {
        self.min_witnesses
    }

    /// Set the maximum distinct logical events accepted per stream (clamped to `>= 1`).
    #[must_use]
    pub const fn max_stream_events(mut self, limit: usize) -> Self {
        self.max_stream_events = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured maximum distinct logical events per stream.
    #[must_use]
    pub const fn max_stream_event_count(self) -> usize {
        self.max_stream_events
    }

    /// Set the maximum raw CESR frames accepted per stream (clamped to `>= 1`).
    #[must_use]
    pub const fn max_stream_frames(mut self, limit: usize) -> Self {
        self.max_stream_frames = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured maximum raw CESR frames per stream.
    #[must_use]
    pub const fn max_stream_frame_count(self) -> usize {
        self.max_stream_frames
    }

    /// Set the maximum delegation chain depth (clamped to `>= 1`).
    #[must_use]
    pub const fn max_delegation_depth(mut self, depth: usize) -> Self {
        self.max_delegation_depth = if depth == 0 { 1 } else { depth };
        self
    }

    /// Configured maximum delegation chain depth.
    #[must_use]
    pub const fn max_delegation_depth_limit(self) -> usize {
        self.max_delegation_depth
    }

    /// Set the cumulative cryptographic signature verification budget per call (clamped to `>= 1`).
    #[must_use]
    pub const fn max_signature_verifications(mut self, limit: usize) -> Self {
        self.max_signature_verifications = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured cumulative cryptographic signature verification budget per call.
    #[must_use]
    pub const fn max_signature_verification_count(self) -> usize {
        self.max_signature_verifications
    }
}

/// Stateless KERI verifier configured with a [`VerificationPolicy`].
#[derive(Clone, Copy, Debug)]
pub struct Verifier {
    policy: VerificationPolicy,
}

impl Verifier {
    /// Construct a verifier enforcing `policy`.
    #[must_use]
    pub const fn new(policy: VerificationPolicy) -> Self {
        Self { policy }
    }

    /// Return the active [`VerificationPolicy`].
    #[must_use]
    pub const fn policy(&self) -> VerificationPolicy {
        self.policy
    }

    /// Parse and cryptographically verify one standalone (non-delegated) CESR KEL stream.
    ///
    /// Supports split multisig/witness event frames, interleaved detached `rct` receipts,
    /// and Rule A superseding recovery rotations.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if parsing, framing, signature verification, pre-rotation
    /// commitment opening, witness quorum, policy checks, or duplicity checks fail.
    pub fn verify_kel_stream(&self, stream: &[u8]) -> Result<VerifiedKel, VerifyError> {
        kel::verify_single_kel_stream(self.policy, stream, None)
    }

    /// Parse and cryptographically verify one delegated CESR KEL stream (`dip`/`drt`)
    /// anchored in an already-verified `delegator` KEL.
    ///
    /// Enforces `delegator` witness policy, K4 rule order (`DoNotDelegate` checked before
    /// seal lookup), and Rules A, B1, and B2 superseding recovery against active delegator
    /// anchors. Use [`Self::verify_same_sn_contest`] for Rule B3 and multi-level Rule C
    /// contests across delegator recoveries.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if delegation policy, seal anchoring, cryptographic
    /// authentication, witness quorum, or recovery checks fail.
    pub fn verify_delegated_kel_stream(
        &self,
        stream: &[u8],
        delegator: &VerifiedKel,
    ) -> Result<VerifiedKel, VerifyError> {
        kel::verify_single_kel_stream(self.policy, stream, Some(delegator))
    }

    /// Cryptographically verify a single detached `rct` receipt frame against `event`.
    ///
    /// Verifies `-B` witness indexed signatures (`Witnessing::receipt`) and `-C`
    /// non-transferable receipt couples (`cesr::crypto::verify`, promoting governing
    /// witnesses via `Witnessing::witness_index`). Rejects `-F` transferable receipts
    /// with `ReceiptError::EvidenceRequired`; use [`Self::verify_detached_receipt_with_endorsers`]
    /// when supplying endorser KELs.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, coordinate binding, signature
    /// verification, or endorser evidence fails.
    pub fn verify_detached_receipt(
        &self,
        event: &VerifiedEvent,
        receipt_frame: &[u8],
    ) -> Result<VerifiedReceipt, VerifyError> {
        receipt::verify_standalone_receipt(self.policy, event, receipt_frame, &[])
    }

    /// Cryptographically verify a single detached `rct` receipt frame against `event`,
    /// resolving `-F` transferable endorsements against verified `endorsers` KELs.
    ///
    /// Enforces `self.policy` witness floor and each endorser's historical establishment
    /// signing threshold (`Authority::verify`).
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, coordinate binding, signature
    /// verification, witness policy, or endorser threshold checks fail.
    pub fn verify_detached_receipt_with_endorsers(
        &self,
        event: &VerifiedEvent,
        receipt_frame: &[u8],
        endorsers: &[&VerifiedKel],
    ) -> Result<VerifiedReceipt, VerifyError> {
        receipt::verify_standalone_receipt(self.policy, event, receipt_frame, endorsers)
    }

    /// Judge an authenticated single-frame same-sn candidate event against `kel` and
    /// verified ancestor delegator KELs (`delegator_chain`, ordered nearest delegator -> root).
    ///
    /// Supports Rules A, B1, B2, B3, and multi-level Rule C purely over verified KEL material.
    /// Returns `Supersedes` only after full `ingest`/`ingest_delegated` succeeds on the
    /// rewound snapshot, and returns `Duplicitous` only after historical controller-signature
    /// authentication succeeds.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, policy bounds, contest evidence,
    /// or cryptographic authentication fails.
    pub fn verify_same_sn_contest(
        &self,
        kel: &VerifiedKel,
        candidate_frame: &[u8],
        delegator_chain: &[&VerifiedKel],
    ) -> Result<RecoveryVerdict, VerifyError> {
        kel::verify_same_sn_contest_frame(self.policy, kel, candidate_frame, delegator_chain)
    }

    /// Verify `kel_stream` (either a single-AID KEL or a delegator-first multi-AID delegation
    /// chain bounded by `max_delegation_depth`) and authenticate one canonical signed `exn`
    /// message envelope against the signer's verified terminal key state (HLD §8.1).
    ///
    /// # Trust Scope
    ///
    /// Because verification is stateless, KEL completeness and freshness belong to the caller:
    /// compare [`VerifiedEnvelope::signer_snapshot`] against durable or witness-attested state
    /// to reject envelopes signed under keys from a truncated historical KEL.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if KEL verification, delegation chain validation, envelope
    /// parsing, trailing-byte checks, pathed-attachment refusal, sender matching, or
    /// signature verification fails.
    pub fn verify_signed_message(
        &self,
        kel_stream: &[u8],
        signed_envelope: &[u8],
    ) -> Result<VerifiedEnvelope, VerifyError> {
        envelope::verify_signed_message_with_stream(self.policy, kel_stream, signed_envelope)
    }

    /// Authenticate one canonical signed `exn` message envelope against an already-verified
    /// `kel` (non-delegated or delegated), re-checking `self.policy.min_witness_count()`.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if witness policy, framing, trailing bytes, pathed-attachment
    /// refusal, sender matching, or signature verification fails.
    pub fn verify_signed_message_against(
        &self,
        kel: &VerifiedKel,
        signed_envelope: &[u8],
    ) -> Result<VerifiedEnvelope, VerifyError> {
        envelope::verify_signed_message_against_kel(self.policy, kel, signed_envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::{CoordinateSlice, SealMatchVerdict, seal_matches_coordinate};
    use crate::kel::{FrameLimitExceeded, SignatureBudgetExceeded, check_sequential_sn};
    use crate::receipt::{WitnessThresholdVerdict, check_witness_thresholds};
    use core::mem::needs_drop;
    use keri::{Rejection, StructuralError};

    #[test]
    fn policy_clamps_zero_bounds_to_one() {
        let policy = VerificationPolicy::standard()
            .max_stream_events(0)
            .max_stream_frames(0)
            .max_delegation_depth(0)
            .max_signature_verifications(0);
        assert_eq!(policy.max_stream_event_count(), 1);
        assert_eq!(policy.max_stream_frame_count(), 1);
        assert_eq!(policy.max_delegation_depth_limit(), 1);
        assert_eq!(policy.max_signature_verification_count(), 1);
    }

    #[test]
    fn sequential_sn_check_enforces_strict_monotonicity_and_overflow() {
        assert_eq!(check_sequential_sn(0, 1).ok(), Some(1));
        assert_eq!(check_sequential_sn(41, 42).ok(), Some(42));
        assert!(matches!(
            check_sequential_sn(0, 2),
            Err(Rejection::OutOfOrder {
                expected: 1,
                actual: 2
            })
        ));
        assert!(matches!(
            check_sequential_sn(5, 5),
            Err(Rejection::OutOfOrder {
                expected: 6,
                actual: 5
            })
        ));
        assert!(matches!(
            check_sequential_sn(u128::MAX, u128::MAX),
            Err(Rejection::Structural(
                StructuralError::SequenceNumberOverflow
            ))
        ));
    }

    #[test]
    fn witness_threshold_math_enforces_both_toad_and_policy_floor() {
        assert_eq!(
            check_witness_thresholds(2, 2, 2),
            WitnessThresholdVerdict::Satisfied
        );
        assert_eq!(
            check_witness_thresholds(1, 2, 1),
            WitnessThresholdVerdict::BelowGoverningToad {
                valid: 1,
                required: 2
            }
        );
        assert_eq!(
            check_witness_thresholds(2, 1, 2),
            WitnessThresholdVerdict::BelowPolicyMinimum
        );
        assert_eq!(
            check_witness_thresholds(0, 0, 0),
            WitnessThresholdVerdict::Satisfied
        );
        // Raising governing_toad from 2 to 3 satisfies policy_min=3 when 5 witnesses verified.
        assert_eq!(
            check_witness_thresholds(5, 2, 3),
            WitnessThresholdVerdict::BelowPolicyMinimum
        );
        assert_eq!(
            check_witness_thresholds(5, 3, 3),
            WitnessThresholdVerdict::Satisfied
        );
    }

    #[test]
    fn seal_coordinate_matcher_requires_exact_triple_match() {
        let target = CoordinateSlice {
            aid_code: "E",
            aid_raw: b"aid-bytes",
            sn: 3,
            said_code: "E",
            said_raw: b"said-bytes",
        };
        assert_eq!(
            seal_matches_coordinate(target, target),
            SealMatchVerdict::Matched
        );
        let wrong_sn = CoordinateSlice { sn: 4, ..target };
        assert_eq!(
            seal_matches_coordinate(wrong_sn, target),
            SealMatchVerdict::NotMatched
        );
        let wrong_said = CoordinateSlice {
            said_raw: b"other-said",
            ..target
        };
        assert_eq!(
            seal_matches_coordinate(wrong_said, target),
            SealMatchVerdict::NotMatched
        );
        let wrong_code = CoordinateSlice {
            aid_code: "D",
            ..target
        };
        assert_eq!(
            seal_matches_coordinate(wrong_code, target),
            SealMatchVerdict::NotMatched
        );
    }

    #[test]
    fn empty_inputs_fail_with_frame_size() {
        let verifier = Verifier::new(VerificationPolicy::standard());
        assert!(matches!(
            verifier.verify_kel_stream(&[]),
            Err(VerifyError::FrameSize)
        ));
        assert!(matches!(
            verifier.verify_signed_message(&[], &[]),
            Err(VerifyError::FrameSize)
        ));
    }

    #[test]
    fn kani_proof_return_types_have_no_drop_glue_and_preserve_limits() {
        assert!(!needs_drop::<Rejection>());
        assert!(!needs_drop::<FrameLimitExceeded>());
        assert!(!needs_drop::<SignatureBudgetExceeded>());
        assert!(!needs_drop::<WitnessThresholdVerdict>());
        assert!(!needs_drop::<SealMatchVerdict>());
        assert!(!needs_drop::<VerificationPolicy>());

        assert!(matches!(
            VerifyError::from(FrameLimitExceeded { limit: 7 }),
            VerifyError::FrameLimitExceeded { limit: 7 }
        ));
        assert!(matches!(
            VerifyError::from(SignatureBudgetExceeded { limit: 9 }),
            VerifyError::SignatureVerificationLimitExceeded { limit: 9 }
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::VerificationPolicy;

    #[kani::proof]
    fn proof_verification_policy_bounds_nonzero() {
        let min_wit: u32 = kani::any();
        let events: usize = kani::any();
        let frames: usize = kani::any();
        let depth: usize = kani::any();
        let sigs: usize = kani::any();

        let policy = VerificationPolicy::standard()
            .min_witnesses(min_wit)
            .max_stream_events(events)
            .max_stream_frames(frames)
            .max_delegation_depth(depth)
            .max_signature_verifications(sigs);

        assert_eq!(policy.min_witness_count(), min_wit);
        assert!(policy.max_stream_event_count() >= 1);
        assert!(policy.max_stream_frame_count() >= 1);
        assert!(policy.max_delegation_depth_limit() >= 1);
        assert!(policy.max_signature_verification_count() >= 1);
        assert_eq!(
            policy.max_stream_event_count(),
            if events == 0 { 1 } else { events }
        );
        assert_eq!(
            policy.max_stream_frame_count(),
            if frames == 0 { 1 } else { frames }
        );
        assert_eq!(
            policy.max_delegation_depth_limit(),
            if depth == 0 { 1 } else { depth }
        );
        assert_eq!(
            policy.max_signature_verification_count(),
            if sigs == 0 { 1 } else { sigs }
        );
    }
}
