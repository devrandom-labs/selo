//! Pure sans-IO KERI controller primitives, canonical wire framing, and custody ports.
//!
//! `selo-core` is `#![no_std]` (`alloc`-capable and `wasm32`-ready) with zero
//! `tokio`, `bombay`, `zenoh`, `fjall`, or `postgres` dependencies.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::vec::Vec;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Siger;
use cesr::crypto::{DigestError, digest};
use keri_codec::{EventMessage, EventMessageError, MessageLimits};
use keri_events::{Digest, VerifyingKey};
use selo_verify::{DEFAULT_MESSAGE_LIMITS, MAX_WIRE_FRAME_BYTES};
use serde::{Deserialize, Serialize};

/// Opaque validated canonical CESR wire frame (HLD §3.2 Wire Framing Law).
///
/// KERI/CESR payloads travel as exact raw bytes across RPC and transport
/// boundaries so outer JSON envelopes never re-serialize canonical KERI JSON
/// or invalidate SAIDs and signatures.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CesrFrame {
    bytes: Vec<u8>,
}

/// Failure constructing or validating a [`CesrFrame`].
#[derive(Debug, thiserror::Error)]
pub enum FrameValidationError {
    /// Frame was empty or exceeded the 1 MiB bound.
    #[error("CESR frame is empty or exceeds {MAX_WIRE_FRAME_BYTES} bytes")]
    SizeBound,
    /// Trailing bytes remained after parsing one KERI event message.
    #[error("CESR frame must contain exactly one event message with no trailing bytes")]
    TrailingBytes,
    /// Canonical JSON or CESR attachment decoding failed.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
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
        let (_, rest) = EventMessage::parse(&bytes, limits)?;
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

/// Crash-safe 2-phase rotation ticket persisted before device key promotion (HLD §3.1).
///
/// A controller prepares and commits the signed rotation to the KEL before
/// promoting the hardware/enclave key generation, so crashes never strand a
/// device at a key generation that disagrees with its accepted KEL.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingRotation {
    /// Exact canonical signed `rot` frame submitted to the KEL.
    pub rotation_frame: CesrFrame,
    /// Opaque device-scoped promotion ticket (never raw key material).
    pub promotion_ticket: Vec<u8>,
}

/// Algorithm-agile hardware, enclave, KMS, or software signing boundary (HLD §4.2).
///
/// Implementations never export raw private key material across this trait.
pub trait Signer {
    /// Backend-specific custody or hardware error.
    type Error: core::error::Error;

    /// Current public verifying key for this controller key slot.
    ///
    /// # Errors
    /// Returns `Self::Error` if the custody backend cannot read the public key.
    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error>;

    /// Sign `payload` with the active key at indexed signature position `index`
    /// (and optional prior-next commitment `ondex` during rotation).
    ///
    /// # Errors
    /// Returns `Self::Error` if signing is denied or the hardware backend fails.
    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error>;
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
            Err(FrameValidationError::Wire(_))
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
        Ok(())
    }
}
