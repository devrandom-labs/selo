//! Algorithm-agile signing and 2-phase rotation custody ports, and the orders, receipts
//! and tickets that cross them (HLD §4.2).

use alloc::vec::Vec;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Cigar, Siger};
use core::fmt;
use keri_events::{Digest, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, de};
use subtle::ConstantTimeEq;

use crate::MAX_PROMOTION_TICKET_BYTES;
use crate::error::CustodyError;
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo};
use crate::key_algorithm::KeyAlgorithm;
use crate::rotation::RotationCommandId;

/// Current staging phase reported by [`SoftwareCustody`](crate::SoftwareCustody).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyPhase {
    /// No rotation is currently staged in custody.
    Idle,
    /// A rotation is staged and awaits promotion or abandonment.
    Staged {
        /// Stable rotation command identifier.
        command_id: RotationCommandId,
        /// Target rotation sequence number.
        next_sn: SequenceNo,
    },
}

/// Opaque, bounded (`1..=4096` bytes), non-secret device-scoped promotion handle.
///
/// Compares in constant time via [`ConstantTimeEq`] and redacts its contents in `Debug`.
#[derive(Clone, Eq, Serialize)]
pub struct PromotionTicket {
    bytes: Vec<u8>,
}

impl PartialEq for PromotionTicket {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }
}

impl fmt::Debug for PromotionTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PromotionTicket([REDACTED; {} bytes])", self.bytes.len())
    }
}

impl PromotionTicket {
    /// Construct a validated promotion ticket bounded to `1..=MAX_PROMOTION_TICKET_BYTES`.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidTicketLength`] if empty or exceeding 4096 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CustodyError> {
        if bytes.is_empty() || bytes.len() > MAX_PROMOTION_TICKET_BYTES {
            return Err(CustodyError::InvalidTicketLength);
        }
        Ok(Self { bytes })
    }

    /// Borrow the raw ticket bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PromotionTicketWire {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for PromotionTicket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PromotionTicketWire::deserialize(deserializer)?;
        Self::new(wire.bytes).map_err(de::Error::custom)
    }
}

/// Authoritative acknowledgement returned by Phase 2 rotation promotion.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PromotionReceipt {
    /// Device promoted the staged key generation on this call.
    Promoted,
    /// Device had already durably promoted this exact command ID and returned its idempotent ack.
    AlreadyPromoted,
}

/// Authoritative acknowledgement returned by rotation abandonment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AbandonReceipt {
    /// Device discarded and zeroized the uncommitted staged rotation on this call.
    Abandoned,
    /// Device had already durably abandoned this exact command ID and returned its idempotent ack.
    AlreadyAbandoned,
}

/// Algorithm-agile hardware, enclave, KMS, or software signing boundary (HLD §4.2).
///
/// Non-transferable infrastructure nodes (`B...` / `1AAI...`) implement only [`Signer`];
/// transferable controllers additionally implement [`RotationCustody`].
/// Implementations never export raw private key material across this trait.
pub trait Signer {
    /// Backend-specific custody or hardware error.
    type Error: core::error::Error;

    /// Current public verifying key for this signing key slot.
    ///
    /// # Errors
    /// Returns `Self::Error` if the custody backend cannot read or does not hold an active key.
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

    /// Sign `payload` with the active key producing an unindexed CESR [`Cigar`]
    /// (used for non-transferable `-C` witness receipt couples and detached proofs).
    ///
    /// # Errors
    /// Returns `Self::Error` if signing is denied or the hardware backend fails.
    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error>;
}

/// Order sent to a [`RotationCustody`] backend to stage Phase 1 of a 2-phase rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageRotationOrder<'a> {
    /// Stable 16-byte idempotency key for this rotation operation.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extends.
    pub aid: &'a ControllerAid,
    /// Latest committed KEL event SAID (`p`).
    pub prior_said: &'a EventSaid,
    /// Required next KERI sequence number (`s`).
    pub next_sn: SequenceNo,
    /// Algorithm to use when generating/deriving the freshly pre-rotated `g + 2` key.
    pub next_key_algorithm: KeyAlgorithm,
}

/// Public key material and opaque promotion ticket returned by [`RotationCustody::stage_rotation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedKeyMaterial {
    exposed_verifying_key: VerifyingKey<'static>,
    next_key_commitment: Digest<'static>,
    promotion_ticket: PromotionTicket,
}

impl StagedKeyMaterial {
    /// Construct validated staged rotation key material.
    ///
    /// Enforces that `exposed_verifying_key` is transferable and `next_key_commitment`
    /// uses `BLAKE3-512` (`0D`).
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] or [`CustodyError::WeakPreRotationDigest`].
    pub fn new(
        exposed_verifying_key: VerifyingKey<'static>,
        next_key_commitment: Digest<'static>,
        promotion_ticket: PromotionTicket,
    ) -> Result<Self, CustodyError> {
        if !exposed_verifying_key.as_matter().code().is_transferable() {
            return Err(CustodyError::NonTransferableKey);
        }
        if *next_key_commitment.as_matter().code() != DigestCode::Blake3_512 {
            return Err(CustodyError::WeakPreRotationDigest);
        }
        Ok(Self {
            exposed_verifying_key,
            next_key_commitment,
            promotion_ticket,
        })
    }

    /// Pre-rotated public key (`g + 1`) exposed in the rotation event's `k` field.
    #[must_use]
    pub const fn exposed_verifying_key(&self) -> &VerifyingKey<'static> {
        &self.exposed_verifying_key
    }

    /// `BLAKE3-512` commitment digest to the newly staged `g + 2` key for the rotation's `n` field.
    #[must_use]
    pub const fn next_key_commitment(&self) -> &Digest<'static> {
        &self.next_key_commitment
    }

    /// Opaque bounded promotion ticket binding Phase 1 staging to Phase 2 promotion.
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }
}

/// Order asking a [`RotationCustody`] backend to sign a canonical `rot`/`drt` event body
/// using the staged pre-rotated key (`g + 1`) without promoting it to active custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignStagedOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extends.
    pub aid: &'a ControllerAid,
    /// Canonical SAID (`d`) of the rotation event body.
    pub rotation_said: &'a EventSaid,
    /// Unattached canonical JSON bytes of the `rot`/`drt` event body.
    pub payload: &'a [u8],
    /// Position of the exposed key in the rotation's `k` list.
    pub index: u32,
    /// Position of the opened commitment in the prior establishment event's `n` list.
    pub ondex: u32,
    /// Promotion ticket returned by [`RotationCustody::stage_rotation`].
    pub promotion_ticket: &'a PromotionTicket,
}

/// Phase 2 order instructing a [`RotationCustody`] backend to promote a committed rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromotionOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extended.
    pub aid: &'a ControllerAid,
    /// Committed rotation event SAID (`d`).
    pub rotation_said: &'a EventSaid,
    /// Promotion ticket bound during Phase 1 staging.
    pub promotion_ticket: &'a PromotionTicket,
}

/// Why a staged rotation may be abandoned without risking KERI self-equivocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AbandonJustification {
    /// The staged slot was never signed (e.g., crash or user denial between stage and sign).
    UnsignedStagedSlot,
    /// A verified KEL already committed a different establishment event at `>= next_sn`,
    /// making any signed frame for this staged slot permanently dead.
    ///
    /// Carries the committed event SAID observed at `next_sn` (or the superseding
    /// establishment event SAID) so custody independently rejects abandonment whenever
    /// that SAID matches the slot's signed rotation latch (`F2`).
    SupersededInKel {
        /// Canonical SAID of the committed KEL event proving this slot was superseded.
        committed_event_said: EventSaid,
    },
}

/// Order instructing a [`RotationCustody`] backend to discard an uncommitted staged rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbandonOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose staged rotation is discarded.
    pub aid: &'a ControllerAid,
    /// Promotion ticket bound during Phase 1 staging.
    pub promotion_ticket: &'a PromotionTicket,
    /// Proof basis authorizing abandonment without risking self-equivocation.
    pub justification: AbandonJustification,
}

/// Metadata and promotion ticket for an active staged custody slot, enabling safe
/// orphaned-stage abandonment via [`crate::abandon_orphaned_rotation`] after a pre-persist
/// crash or signing denial once a fresh witness-quorum KEL confirms non-commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedAbandonTarget {
    pub(crate) command_id: RotationCommandId,
    pub(crate) aid: ControllerAid,
    pub(crate) prior_said: EventSaid,
    pub(crate) next_sn: SequenceNo,
    pub(crate) promotion_ticket: PromotionTicket,
    pub(crate) signed_rotation_said: Option<EventSaid>,
}

impl StagedAbandonTarget {
    /// Stable rotation command identifier of the staged slot.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }

    /// Identifier (`i`) bound to the staged slot.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Predecessor event SAID (`p`) bound when staging occurred.
    #[must_use]
    pub const fn prior_said(&self) -> &EventSaid {
        &self.prior_said
    }

    /// Target rotation sequence number (`s`) bound when staging occurred.
    #[must_use]
    pub const fn next_sn(&self) -> SequenceNo {
        self.next_sn
    }

    /// Opaque bounded promotion ticket binding the staged slot to abandonment.
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }

    /// Canonical rotation event SAID (`d`) if custody already signed a rotation for this slot.
    #[must_use]
    pub const fn signed_rotation_said(&self) -> Option<&EventSaid> {
        self.signed_rotation_said.as_ref()
    }
}

/// Crash-safe 2-phase key rotation custody port extending [`Signer`] (HLD §3.1, §4.2).
pub trait RotationCustody: Signer {
    /// `BLAKE3-512` pre-rotation commitment digest for the currently held next key (`g + 1`).
    ///
    /// # Errors
    /// Returns `Self::Error` if the backend cannot compute or read its next-key commitment.
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error>;

    /// Phase 1a: stage a fresh next-next key (`g + 2`) and return `(exposed_vk, next_commitment, ticket)`
    /// while retaining the active key (`g`) untouched.
    ///
    /// Replaying the exact same order while already staged is idempotent; conflicting orders
    /// fail closed.
    ///
    /// # Errors
    /// Returns `Self::Error` on conflict, finalized/abandoned command reuse, or backend failure.
    fn stage_rotation(
        &mut self,
        order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error>;

    /// Phase 1b: validate and sign the canonical `rot`/`drt` body using the pre-rotated key (`g + 1`),
    /// latching the rotation SAID to prevent equivocation on crash retry.
    ///
    /// # Errors
    /// Returns `Self::Error` if the payload is not a matching `rot`/`drt`, conflicts with an
    /// already-signed rotation SAID, or mismatches the staged slot.
    fn sign_staged_rotation(
        &mut self,
        order: &SignStagedOrder<'_>,
    ) -> Result<Siger<'static>, Self::Error>;

    /// Phase 2: promote the staged rotation (`g + 1 -> active`, `g + 2 -> next`, zeroizing `g`).
    ///
    /// Must be idempotent when retried after a crash between promotion and controller acknowledgement.
    ///
    /// # Errors
    /// Returns `Self::Error` on mismatched command/AID/SAID/ticket or unsigned staged slot.
    fn promote_rotation(
        &mut self,
        order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error>;

    /// Discard an uncommitted staged rotation (`g + 2`), keeping active `g` and next `g + 1` intact.
    ///
    /// Must be idempotent when retried after a crash between custody abandonment and controller persist.
    ///
    /// # Errors
    /// Returns `Self::Error` on mismatched command/AID/ticket or when no matching staged/abandoned slot exists.
    fn abandon_rotation(&mut self, order: &AbandonOrder<'_>)
    -> Result<AbandonReceipt, Self::Error>;
}
