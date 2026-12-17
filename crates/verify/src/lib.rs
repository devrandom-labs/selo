//! Pure, stateless KERI KEL, witness-threshold, and pre-rotation verifier.
//!
//! `selo-verify` is `#![no_std]` (`alloc`-capable and `wasm32`-ready) with
//! zero runtime, networking, async executor, or database dependencies.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::vec::Vec;
use cesr_stream::FrameLimits;
use keri::{KeyState, KeyStateSnapshot, Rejection, Signed};
use keri_codec::{EventMessage, EventMessageError, JsonLimits, MessageLimits};
use keri_events::KeriEvent;

/// Maximum bounded signed KERI frame size (`1 MiB`) enforced at untrusted wire boundaries.
pub const MAX_WIRE_FRAME_BYTES: usize = 1_048_576;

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

/// Policy applied when verifying a KERI Key Event Log stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationPolicy {
    /// Framing and canonical JSON work limits enforced during parsing.
    pub limits: MessageLimits,
    /// Minimum required distinct verified witness receipts (`toad` floor).
    pub min_witnesses: u32,
}

impl VerificationPolicy {
    /// Standard verification policy with bounded 1 MiB frames and zero extra witness floor.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            limits: DEFAULT_MESSAGE_LIMITS,
            min_witnesses: 0,
        }
    }

    /// Require at least `count` witnesses on verified establishment events.
    #[must_use]
    pub const fn min_witnesses(mut self, count: u32) -> Self {
        self.min_witnesses = count;
        self
    }
}

/// Verified terminal state of a parsed and cryptographically authenticated KEL stream.
#[derive(Clone, Debug)]
pub struct VerifiedKel {
    snapshot: KeyStateSnapshot,
    event_count: usize,
}

impl VerifiedKel {
    /// Borrow the verified latest [`KeyState`].
    #[must_use]
    pub fn state(&self) -> KeyState<'_> {
        self.snapshot.view()
    }

    /// Owned `'static` snapshot suitable for caching or storage.
    #[must_use]
    pub fn snapshot(&self) -> &KeyStateSnapshot {
        &self.snapshot
    }

    /// Number of sequential KERI events verified in this stream.
    #[must_use]
    pub const fn event_count(&self) -> usize {
        self.event_count
    }
}

/// Failure returned when verifying untrusted KERI CESR bytes.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// Input stream was empty or exceeded the configured size bound.
    #[error("KEL frame is empty or exceeds size limit")]
    FrameSize,
    /// Canonical JSON or CESR attachment decoding failed.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// Cryptographic or state-machine verification rejected the event.
    #[error(transparent)]
    Rejected(#[from] Rejection),
    /// Stream did not begin with a valid inception event.
    #[error("KEL stream must start with an inception event")]
    MissingInception,
    /// Verified witness threshold fell below the caller's policy floor.
    #[error("verified witness threshold is below policy minimum")]
    InsufficientWitnessPolicy,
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

    /// Parse and cryptographically verify a complete sequential CESR KEL byte stream.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if parsing, signature verification, pre-rotation
    /// commitment opening, witness quorum, or policy checks fail.
    pub fn verify_kel_stream(&self, stream: &[u8]) -> Result<VerifiedKel, VerifyError> {
        let max_stream_bytes = self.policy.limits.frame.max_body_bytes.saturating_mul(64);
        if stream.is_empty() || stream.len() > max_stream_bytes {
            return Err(VerifyError::FrameSize);
        }

        let mut remaining = stream;
        let mut frames = Vec::new();
        while !remaining.is_empty() {
            let (message, rest) = EventMessage::parse(remaining, self.policy.limits)?;
            frames.push(message);
            remaining = rest;
        }

        let mut iter = frames.iter();
        let Some(first) = iter.next() else {
            return Err(VerifyError::MissingInception);
        };
        let KeriEvent::Inception(icp) = first.event() else {
            return Err(VerifyError::MissingInception);
        };

        let first_signed = Signed::from(first);
        let mut state = KeyState::incept(&first_signed)?;
        if state.witness_threshold().value() < self.policy.min_witnesses {
            return Err(VerifyError::InsufficientWitnessPolicy);
        }
        let mut snapshot = KeyStateSnapshot::genesis(icp);

        for message in iter {
            let signed = Signed::from(message);
            state = state.ingest(&signed)?;
            if state.witness_threshold().value() < self.policy.min_witnesses {
                return Err(VerifyError::InsufficientWitnessPolicy);
            }
            snapshot = snapshot.advance(message.event());
        }

        Ok(VerifiedKel {
            snapshot,
            event_count: frames.len(),
        })
    }
}
