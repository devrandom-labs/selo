//! Crash-safe 2-phase rotation state machine kernel (`RotationLedger`),
//! validated [`PendingRotation`] wire records, and Kani bounded proofs.

use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use keri::Authority;
use keri_events::{KeriEvent, RotationEvent, Seal};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq;

use crate::CesrFrame;
use crate::custody::{PromotionReceipt, PromotionTicket};
use crate::error::{FrameValidationError, RotationTransitionError};
use crate::event_framing::parse_single_event_message;
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo, SequenceOverflowError};

/// Maximum active key generation that can still stage a fresh `g + 2` pre-rotated key.
pub(crate) const MAX_PREPARABLE_GENERATION: u64 = u64::MAX - 2;

/// Non-zero 16-byte idempotency identifier scoped to a 2-phase key rotation.
///
/// Distinct from Relay's SAID-backed command identifier (HLD §5.2).
#[derive(Clone, Copy, Debug, Eq, Serialize)]
pub struct RotationCommandId([u8; 16]);

impl PartialEq for RotationCommandId {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl RotationCommandId {
    /// Construct a validated non-zero [`RotationCommandId`].
    ///
    /// # Errors
    /// Returns [`RotationTransitionError::ZeroCommandId`] if all 16 bytes are zero.
    pub fn new(bytes: [u8; 16]) -> Result<Self, RotationTransitionError> {
        if bool::from(bytes.ct_eq(&[0u8; 16])) {
            return Err(RotationTransitionError::ZeroCommandId);
        }
        Ok(Self(bytes))
    }

    /// Borrow the 16 raw identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for RotationCommandId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 16]>::deserialize(deserializer)?;
        Self::new(bytes).map_err(de::Error::custom)
    }
}

/// Closed rotation kind distinguishing direct (`rot`) vs. delegated (`drt`) events.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RotationKind {
    /// Non-delegated rotation event (`rot`).
    Direct,
    /// Delegated rotation event (`drt`), requiring a delegator anchor seal.
    Delegated,
}

/// Closed evidence flag indicating whether the verified KEL committed the exact pending rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelCommitProof {
    /// The verified KEL's active chain commits the exact `(aid, next_sn, rotation_said)`.
    Committed,
    /// The verified KEL does not commit that exact rotation.
    NotCommitted,
}

/// Compact, heap-free, `Copy` phase of the 2-phase rotation state machine.
///
/// Uses `#[repr(u8)]` to keep the discriminant 1 byte despite 128-bit sequence fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RotationPhase {
    /// No rotation is currently in flight.
    Idle {
        /// Active device key generation (`0` at inception).
        active_generation: u64,
        /// Latest committed KEL sequence number (`0` at inception).
        committed_sn: SequenceNo,
    },
    /// A rotation for `command_id` targeting `next_sn = committed_sn + 1` is prepared
    /// and awaits KEL commit proof before device key promotion.
    Prepared {
        /// Active device key generation (unchanged until `finalize`).
        active_generation: u64,
        /// Committed KEL sequence number prior to this rotation.
        committed_sn: SequenceNo,
        /// Stable idempotency key for the prepared rotation.
        command_id: RotationCommandId,
        /// Exact next KEL sequence number (`committed_sn + 1`).
        next_sn: SequenceNo,
    },
}

/// Compact, heap-free, `Copy` promotion record held inside [`RotationLedger`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LedgerPromotionRecord {
    command_id: RotationCommandId,
    promoted_generation: u64,
    committed_sn: SequenceNo,
}

impl LedgerPromotionRecord {
    /// Construct a compact ledger promotion record.
    #[must_use]
    pub const fn new(
        command_id: RotationCommandId,
        promoted_generation: u64,
        committed_sn: SequenceNo,
    ) -> Self {
        Self {
            command_id,
            promoted_generation,
            committed_sn,
        }
    }

    /// Stable command identifier of the promoted rotation.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }

    /// Active key generation reached by this promotion.
    #[must_use]
    pub const fn promoted_generation(&self) -> u64 {
        self.promoted_generation
    }

    /// Sequence number at which the promoted rotation committed in the KEL.
    #[must_use]
    pub const fn committed_sn(&self) -> SequenceNo {
        self.committed_sn
    }
}

/// Durable SAID-bound idempotency record of the most recently finalized rotation promotion.
///
/// Binds `(command_id, promoted_generation, committed_sn, rotation_said)` so restart
/// rehydration refuses to adopt a competing/superseded rotation at the same sequence number.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastPromotedRotation {
    record: LedgerPromotionRecord,
    rotation_said: EventSaid,
}

/// Stored form of a [`LastPromotedRotation`]: the sequence number is an integer here, as
/// every record written so far carries it, and not the hexadecimal text a
/// [`SequenceNo`] takes elsewhere.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LastPromotedRotationWire {
    command_id: RotationCommandId,
    promoted_generation: u64,
    committed_sn: u128,
    rotation_said: EventSaid,
}

impl LastPromotedRotation {
    /// Construct a durable SAID-bound record of a finalized rotation promotion.
    #[must_use]
    pub const fn new(
        command_id: RotationCommandId,
        promoted_generation: u64,
        committed_sn: SequenceNo,
        rotation_said: EventSaid,
    ) -> Self {
        Self {
            record: LedgerPromotionRecord::new(command_id, promoted_generation, committed_sn),
            rotation_said,
        }
    }

    /// Stable command identifier of the promoted rotation.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.record.command_id
    }

    /// Active key generation reached by this promotion.
    #[must_use]
    pub const fn promoted_generation(&self) -> u64 {
        self.record.promoted_generation
    }

    /// Sequence number at which the promoted rotation committed in the KEL.
    #[must_use]
    pub const fn committed_sn(&self) -> SequenceNo {
        self.record.committed_sn
    }

    /// Canonical committed rotation event SAID (`d`).
    #[must_use]
    pub const fn rotation_said(&self) -> &EventSaid {
        &self.rotation_said
    }

    /// Compact `Copy` ledger view for [`RotationLedger::from_parts`].
    #[must_use]
    pub const fn ledger_record(&self) -> LedgerPromotionRecord {
        self.record
    }
}

impl Serialize for LastPromotedRotation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = LastPromotedRotationWire {
            command_id: self.record.command_id,
            promoted_generation: self.record.promoted_generation,
            committed_sn: self.record.committed_sn.value(),
            rotation_said: self.rotation_said.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LastPromotedRotation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LastPromotedRotationWire::deserialize(deserializer)?;
        Ok(Self::new(
            wire.command_id,
            wire.promoted_generation,
            SequenceNo::new(wire.committed_sn),
            wire.rotation_said,
        ))
    }
}

/// Outcome of calling [`RotationLedger::prepare`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareOutcome {
    /// Entered `Prepared` from `Idle` for a fresh rotation command.
    Fresh,
    /// Replayed the exact same `(command_id, next_sn)` already in `Prepared`.
    IdempotentReplay,
}

/// Internal 1-byte-discriminant optional promotion record inside [`RotationLedger`].
///
/// Avoids `Option<LedgerPromotionRecord>`'s 16-byte discriminant (due to 128-bit alignment)
/// so outer `Result<RotationLedger, _>` enums niche into a 1-byte tag instead of 16 bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum RecordedPromotion {
    Absent,
    Present(LedgerPromotionRecord),
}

/// Pure, heap-free, `Copy` 2-phase rotation state machine shared by runtime guards
/// and Kani bounded proofs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RotationLedger {
    phase: RotationPhase,
    last_promoted: RecordedPromotion,
    last_abandoned: Option<RotationCommandId>,
}

const _: () = assert!(!core::mem::needs_drop::<RotationLedger>());
const _: () = assert!(!core::mem::needs_drop::<RotationTransitionError>());
const _: () = assert!(!core::mem::needs_drop::<LedgerPromotionRecord>());
const _: () = assert!(!core::mem::needs_drop::<RotationCommandId>());
const _: () = assert!(!core::mem::needs_drop::<PromotionReceipt>());
const _: () = assert!(
    core::mem::size_of::<Result<(), RotationTransitionError>>()
        == core::mem::size_of::<RotationTransitionError>()
);
const _: () = assert!(
    core::mem::size_of::<Result<RotationLedger, RotationTransitionError>>()
        == core::mem::size_of::<RotationLedger>()
);

impl RotationLedger {
    /// Initial idle ledger immediately after inception (`active_generation = 0`, `committed_sn = 0`).
    #[must_use]
    pub const fn at_inception() -> Self {
        Self {
            phase: RotationPhase::Idle {
                active_generation: 0,
                committed_sn: SequenceNo::ZERO,
            },
            last_promoted: RecordedPromotion::Absent,
            last_abandoned: None,
        }
    }

    /// Validated constructor reconstructing a [`RotationLedger`] from durable state.
    ///
    /// Enforces all inductive invariants:
    /// - `Prepared` requires `next_sn == committed_sn + 1` and `active_generation <= u64::MAX - 2`.
    /// - `last_promoted` (when present) must have `promoted_generation >= 1`,
    ///   `promoted_generation <= active_generation`, `committed_sn >= 1`,
    ///   `last_promoted.committed_sn <= phase.committed_sn`, and must not equal a `Prepared` `command_id`.
    /// - `last_abandoned` (when present) must be distinct from any `Prepared` or `last_promoted` `command_id`.
    ///
    /// # Errors
    /// Returns [`RotationTransitionError::InvalidLedgerInvariant`] if any invariant fails.
    pub fn from_parts(
        phase: RotationPhase,
        last_promoted: Option<LedgerPromotionRecord>,
        last_abandoned: Option<RotationCommandId>,
    ) -> Result<Self, RotationTransitionError> {
        let (active_generation, committed_sn) = match phase {
            RotationPhase::Idle {
                active_generation,
                committed_sn,
            } => (active_generation, committed_sn),
            RotationPhase::Prepared {
                active_generation,
                committed_sn,
                command_id,
                next_sn,
            } => {
                if active_generation > MAX_PREPARABLE_GENERATION
                    || committed_sn.next() != Ok(next_sn)
                {
                    return Err(RotationTransitionError::InvalidLedgerInvariant);
                }
                if last_promoted.is_some_and(|p| p.command_id == command_id)
                    || last_abandoned.is_some_and(|a| a == command_id)
                {
                    return Err(RotationTransitionError::InvalidLedgerInvariant);
                }
                (active_generation, committed_sn)
            }
        };

        if let Some(promoted) = last_promoted {
            if promoted.promoted_generation == 0
                || promoted.promoted_generation > active_generation
                || promoted.committed_sn == SequenceNo::ZERO
                || promoted.committed_sn > committed_sn
            {
                return Err(RotationTransitionError::InvalidLedgerInvariant);
            }
            if last_abandoned.is_some_and(|a| a == promoted.command_id) {
                return Err(RotationTransitionError::InvalidLedgerInvariant);
            }
        }

        let recorded_promoted = match last_promoted {
            Some(promoted) => RecordedPromotion::Present(promoted),
            None => RecordedPromotion::Absent,
        };

        Ok(Self {
            phase,
            last_promoted: recorded_promoted,
            last_abandoned,
        })
    }

    /// Current rotation phase.
    #[must_use]
    pub const fn phase(&self) -> RotationPhase {
        self.phase
    }

    /// Current active device key generation.
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        match self.phase {
            RotationPhase::Idle {
                active_generation, ..
            }
            | RotationPhase::Prepared {
                active_generation, ..
            } => active_generation,
        }
    }

    /// Latest committed KEL sequence number tracked by this ledger.
    #[must_use]
    pub const fn committed_sn(&self) -> SequenceNo {
        match self.phase {
            RotationPhase::Idle { committed_sn, .. }
            | RotationPhase::Prepared { committed_sn, .. } => committed_sn,
        }
    }

    /// Compact durable idempotency record of the last finalized rotation, if any.
    #[must_use]
    pub const fn last_promoted(&self) -> Option<LedgerPromotionRecord> {
        match self.last_promoted {
            RecordedPromotion::Present(record) => Some(record),
            RecordedPromotion::Absent => None,
        }
    }

    /// Command identifier of the most recently abandoned rotation, if any.
    #[must_use]
    pub const fn last_abandoned(&self) -> Option<RotationCommandId> {
        self.last_abandoned
    }

    /// Prepare a new rotation at `requested_next_sn` without advancing `active_generation`.
    ///
    /// Replaying the exact same `(command_id, requested_next_sn)` while already `Prepared`
    /// returns [`PrepareOutcome::IdempotentReplay`]. Any conflicting command or sequence
    /// number fails closed without overwriting the uncommitted rotation.
    ///
    /// # Errors
    /// Returns [`RotationTransitionError`] on sequence mismatch, overflow, pending conflict,
    /// or reuse of a previously finalized/abandoned command identifier.
    pub fn prepare(
        &mut self,
        command_id: RotationCommandId,
        requested_next_sn: SequenceNo,
    ) -> Result<PrepareOutcome, RotationTransitionError> {
        match self.phase {
            RotationPhase::Idle {
                active_generation,
                committed_sn,
            } => {
                if let RecordedPromotion::Present(promoted) = self.last_promoted
                    && promoted.command_id == command_id
                {
                    return Err(RotationTransitionError::CommandAlreadyFinalized);
                }
                if let Some(abandoned) = self.last_abandoned
                    && abandoned == command_id
                {
                    return Err(RotationTransitionError::CommandAlreadyAbandoned);
                }
                let expected = next_sequence(committed_sn)?;
                if requested_next_sn != expected {
                    return Err(RotationTransitionError::SequenceMismatch {
                        expected,
                        actual: requested_next_sn,
                    });
                }
                if active_generation > MAX_PREPARABLE_GENERATION {
                    return Err(RotationTransitionError::GenerationOverflow);
                }
                self.phase = RotationPhase::Prepared {
                    active_generation,
                    committed_sn,
                    command_id,
                    next_sn: expected,
                };
                Ok(PrepareOutcome::Fresh)
            }
            RotationPhase::Prepared {
                command_id: pending_id,
                next_sn,
                ..
            } => {
                if command_id == pending_id && requested_next_sn == next_sn {
                    Ok(PrepareOutcome::IdempotentReplay)
                } else {
                    Err(RotationTransitionError::PendingRotationConflict)
                }
            }
        }
    }

    /// Finalize a prepared rotation ONLY after verified KEL commit proof (`KelCommitProof::Committed`)
    /// at `kel_committed_sn == next_sn`, promoting `active_generation` by exactly `1`.
    ///
    /// Replaying `finalize` after promotion with the same `command_id` and committed proof
    /// returns [`PromotionReceipt::AlreadyPromoted`] without double-incrementing `active_generation`.
    ///
    /// # Errors
    /// Returns [`RotationTransitionError`] if no rotation is pending (and not matching
    /// `last_promoted`), if `command_id` mismatches, or if KEL commit proof is absent.
    pub fn finalize(
        &mut self,
        command_id: RotationCommandId,
        kel_committed_sn: SequenceNo,
        proof: KelCommitProof,
    ) -> Result<PromotionReceipt, RotationTransitionError> {
        match self.phase {
            RotationPhase::Prepared {
                active_generation,
                command_id: pending_id,
                next_sn,
                ..
            } => {
                if command_id != pending_id {
                    return Err(RotationTransitionError::CommandMismatch);
                }
                if proof != KelCommitProof::Committed || kel_committed_sn != next_sn {
                    return Err(RotationTransitionError::KelNotCommitted);
                }
                let next_generation = active_generation
                    .checked_add(1)
                    .ok_or(RotationTransitionError::GenerationOverflow)?;
                self.phase = RotationPhase::Idle {
                    active_generation: next_generation,
                    committed_sn: next_sn,
                };
                self.last_promoted = RecordedPromotion::Present(LedgerPromotionRecord {
                    command_id,
                    promoted_generation: next_generation,
                    committed_sn: next_sn,
                });
                Ok(PromotionReceipt::Promoted)
            }
            RotationPhase::Idle { .. } => {
                if let RecordedPromotion::Present(promoted) = self.last_promoted
                    && promoted.command_id == command_id
                {
                    if proof != KelCommitProof::Committed
                        || kel_committed_sn < promoted.committed_sn
                    {
                        return Err(RotationTransitionError::KelNotCommitted);
                    }
                    return Ok(PromotionReceipt::AlreadyPromoted);
                }
                Err(RotationTransitionError::NoPendingRotation)
            }
        }
    }

    /// Abandon an uncommitted prepared rotation, restoring `Idle` at the exact prior
    /// `(active_generation, committed_sn)`.
    ///
    /// Refuses to abandon if `proof == KelCommitProof::Committed`.
    ///
    /// # Errors
    /// Returns [`RotationTransitionError`] if no rotation is prepared, `command_id` mismatches,
    /// or the rotation already committed in the KEL.
    pub fn abandon(
        &mut self,
        command_id: RotationCommandId,
        proof: KelCommitProof,
    ) -> Result<(), RotationTransitionError> {
        match self.phase {
            RotationPhase::Prepared {
                active_generation,
                committed_sn,
                command_id: pending_id,
                ..
            } => {
                if command_id != pending_id {
                    return Err(RotationTransitionError::CommandMismatch);
                }
                if proof == KelCommitProof::Committed {
                    return Err(RotationTransitionError::AlreadyCommittedInKel);
                }
                self.phase = RotationPhase::Idle {
                    active_generation,
                    committed_sn,
                };
                self.last_abandoned = Some(command_id);
                Ok(())
            }
            RotationPhase::Idle { .. } => Err(RotationTransitionError::NoPendingRotation),
        }
    }

    /// Record a verified non-establishment interaction (`ixn`) at `next_sn = committed_sn + 1`.
    ///
    /// Forbidden while a rotation is `Prepared`.
    ///
    /// # Errors
    /// Returns [`RotationTransitionError::PendingRotationConflict`] while `Prepared`,
    /// or [`RotationTransitionError::SequenceMismatch`] / [`RotationTransitionError::SequenceOverflow`].
    pub fn record_verified_interaction(
        &mut self,
        next_sn: SequenceNo,
    ) -> Result<(), RotationTransitionError> {
        match self.phase {
            RotationPhase::Idle {
                active_generation,
                committed_sn,
            } => {
                let expected = next_sequence(committed_sn)?;
                if next_sn != expected {
                    return Err(RotationTransitionError::SequenceMismatch {
                        expected,
                        actual: next_sn,
                    });
                }
                self.phase = RotationPhase::Idle {
                    active_generation,
                    committed_sn: expected,
                };
                Ok(())
            }
            RotationPhase::Prepared { .. } => Err(RotationTransitionError::PendingRotationConflict),
        }
    }
}

fn next_sequence(committed_sn: SequenceNo) -> Result<SequenceNo, RotationTransitionError> {
    committed_sn
        .next()
        .map_err(|SequenceOverflowError| RotationTransitionError::SequenceOverflow)
}

/// Validated crash-safe 2-phase rotation ticket persisted before device key promotion (HLD §3.1).
///
/// Serializes strictly as `{ command_id, rotation_frame, promotion_ticket }` and re-validates
/// canonical CESR framing, `BLAKE3-512` pre-rotation commitments, and controller signatures
/// on deserialization so corrupted or tampered storage cannot diverge metadata from bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRotation {
    command_id: RotationCommandId,
    aid: ControllerAid,
    rotation_said: EventSaid,
    prior_said: EventSaid,
    next_sn: SequenceNo,
    kind: RotationKind,
    rotation_frame: CesrFrame,
    promotion_ticket: PromotionTicket,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRotationWire {
    command_id: RotationCommandId,
    rotation_frame: CesrFrame,
    promotion_ticket: PromotionTicket,
}

impl PendingRotation {
    /// Validate a canonical signed `rot` or `drt` frame and bind it to `command_id` and
    /// `promotion_ticket`.
    ///
    /// Verifies canonical framing, `BLAKE3-512` pre-rotation commitments, and controller
    /// signatures against the rotation's declared `k` and `kt`.
    ///
    /// # Errors
    /// Returns [`FrameValidationError`] if the frame is not a valid authenticated `rot`/`drt`
    /// with non-empty `BLAKE3-512` pre-rotation commitments.
    pub fn new(
        command_id: RotationCommandId,
        rotation_frame: CesrFrame,
        promotion_ticket: PromotionTicket,
    ) -> Result<Self, FrameValidationError> {
        let message = parse_single_event_message(rotation_frame.as_bytes())?;
        let parsed = extract_rotation(message.event())?;
        let next_sn = SequenceNo::from(parsed.event.sn());
        if next_sn == SequenceNo::ZERO {
            return Err(FrameValidationError::ZeroRotationSequence);
        }
        let Ok(aid) = ControllerAid::new(parsed.event.prefix().clone().into_static()) else {
            return Err(FrameValidationError::NonTransferableRotation);
        };
        if parsed
            .event
            .keys()
            .iter()
            .any(|vk| !vk.as_matter().code().is_transferable())
        {
            return Err(FrameValidationError::NonTransferableRotation);
        }
        validate_rotation_next_keys(parsed.event)?;
        Authority::new(parsed.event.keys(), parsed.event.threshold())
            .verify(message.body(), message.sigs())
            .map_err(|source| FrameValidationError::UnauthenticatedRotation { source })?;

        Ok(Self {
            command_id,
            aid,
            rotation_said: EventSaid::new(parsed.event.said().clone().into_static()),
            prior_said: EventSaid::new(parsed.event.prior_event_said().clone().into_static()),
            next_sn,
            kind: parsed.kind,
            rotation_frame,
            promotion_ticket,
        })
    }

    /// Stable rotation idempotency key.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }

    /// Identifier (`i`) whose key event log this rotation extends.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Canonical rotation event SAID (`d`).
    ///
    /// ```compile_fail,E0308
    /// use selo_core::{CommandSaid, PendingRotation};
    /// fn requires_command(_: &CommandSaid) {}
    /// fn misuse(pending: &PendingRotation) {
    ///     requires_command(pending.rotation_said());
    /// }
    /// ```
    #[must_use]
    pub const fn rotation_said(&self) -> &EventSaid {
        &self.rotation_said
    }

    /// Predecessor event SAID (`p`).
    #[must_use]
    pub const fn prior_said(&self) -> &EventSaid {
        &self.prior_said
    }

    /// Sequence number (`s`) of this rotation.
    #[must_use]
    pub const fn next_sn(&self) -> SequenceNo {
        self.next_sn
    }

    /// Whether this pending rotation is direct (`rot`) or delegated (`drt`).
    #[must_use]
    pub const fn kind(&self) -> RotationKind {
        self.kind
    }

    /// Exact canonical signed `rot` or `drt` CESR wire frame.
    #[must_use]
    pub const fn rotation_frame(&self) -> &CesrFrame {
        &self.rotation_frame
    }

    /// Opaque bounded device-scoped promotion ticket (never raw key material).
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }

    /// Event seal (`Seal::Event { i, s, d }`) that a delegator anchors to authorize a `drt`.
    #[must_use]
    pub fn anchor_seal(&self) -> Seal<'static> {
        Seal::Event {
            i: self.aid.as_identifier().clone(),
            s: Number::from(self.next_sn),
            d: self.rotation_said.as_said().clone(),
        }
    }
}

impl Serialize for PendingRotation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PendingRotationWire {
            command_id: self.command_id,
            rotation_frame: self.rotation_frame.clone(),
            promotion_ticket: self.promotion_ticket.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PendingRotation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PendingRotationWire::deserialize(deserializer)?;
        Self::new(wire.command_id, wire.rotation_frame, wire.promotion_ticket)
            .map_err(de::Error::custom)
    }
}

struct ParsedRotation<'a> {
    kind: RotationKind,
    event: &'a RotationEvent<'a>,
}

fn extract_rotation<'a>(
    event: &'a KeriEvent<'a>,
) -> Result<ParsedRotation<'a>, FrameValidationError> {
    match event {
        KeriEvent::Rotation(rot) => Ok(ParsedRotation {
            kind: RotationKind::Direct,
            event: rot,
        }),
        KeriEvent::DelegatedRotation(drt) => Ok(ParsedRotation {
            kind: RotationKind::Delegated,
            event: drt.rotation(),
        }),
        _ => Err(FrameValidationError::WrongEventKind),
    }
}

fn validate_rotation_next_keys(rotation: &RotationEvent<'_>) -> Result<(), FrameValidationError> {
    if rotation.next_keys().is_empty() {
        return Err(FrameValidationError::MissingPreRotationCommitments);
    }
    if rotation
        .next_keys()
        .iter()
        .any(|digest| *digest.as_matter().code() != DigestCode::Blake3_512)
    {
        return Err(FrameValidationError::WeakPreRotationDigest);
    }
    Ok(())
}

/// Authoritative confirmation returned when a prepared rotation finishes Phase 2 promotion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedRotation {
    /// Stable rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key generation was promoted.
    pub aid: ControllerAid,
    /// Committed rotation event SAID (`d`).
    pub rotation_said: EventSaid,
    /// Sequence number at which the rotation committed in the KEL.
    pub committed_sn: SequenceNo,
    /// Active key generation after promotion.
    pub active_generation: u64,
    /// Whether this call performed fresh promotion or replayed an already-promoted ack.
    pub receipt: PromotionReceipt,
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        KelCommitProof, LedgerPromotionRecord, MAX_PREPARABLE_GENERATION, PrepareOutcome,
        RotationCommandId, RotationLedger, RotationPhase, RotationTransitionError,
    };
    use crate::custody::PromotionReceipt;
    use crate::identifiers::SequenceNo;

    struct PreparedFixture {
        ledger: RotationLedger,
        pending_cmd: RotationCommandId,
        active_gen: u64,
        committed_sn: SequenceNo,
        next_sn: SequenceNo,
    }

    fn any_sequence_no() -> SequenceNo {
        SequenceNo::new(kani::any())
    }

    fn any_command_id() -> RotationCommandId {
        let raw: [u8; 16] = kani::any();
        kani::assume(raw != [0u8; 16]);
        match RotationCommandId::new(raw) {
            Ok(id) => id,
            Err(_) => unreachable!(),
        }
    }

    fn any_proof() -> KelCommitProof {
        if kani::any() {
            KelCommitProof::Committed
        } else {
            KelCommitProof::NotCommitted
        }
    }

    fn any_valid_idle_ledger() -> RotationLedger {
        let active_generation: u64 = kani::any();
        let committed_sn = any_sequence_no();
        let has_promoted: bool = kani::any();
        let last_promoted = if has_promoted {
            let cmd = any_command_id();
            let promoted_gen: u64 = kani::any();
            let sn = any_sequence_no();
            kani::assume(promoted_gen >= 1 && promoted_gen <= active_generation);
            kani::assume(sn >= SequenceNo::new(1) && sn <= committed_sn);
            Some(LedgerPromotionRecord::new(cmd, promoted_gen, sn))
        } else {
            None
        };
        let has_abandoned: bool = kani::any();
        let last_abandoned = if has_abandoned {
            let cmd = any_command_id();
            if let Some(promoted) = last_promoted {
                kani::assume(cmd != promoted.command_id());
            }
            Some(cmd)
        } else {
            None
        };
        match RotationLedger::from_parts(
            RotationPhase::Idle {
                active_generation,
                committed_sn,
            },
            last_promoted,
            last_abandoned,
        ) {
            Ok(ledger) => ledger,
            Err(_) => unreachable!(),
        }
    }

    fn any_valid_prepared_ledger() -> PreparedFixture {
        let active_generation: u64 = kani::any();
        let committed_sn = any_sequence_no();
        kani::assume(active_generation <= MAX_PREPARABLE_GENERATION);
        kani::assume(committed_sn.value() < u128::MAX);
        let next_sn = SequenceNo::new(committed_sn.value() + 1);
        let pending_cmd = any_command_id();
        let has_promoted: bool = kani::any();
        let last_promoted = if has_promoted {
            let cmd = any_command_id();
            let promoted_gen: u64 = kani::any();
            let sn = any_sequence_no();
            kani::assume(cmd != pending_cmd);
            kani::assume(promoted_gen >= 1 && promoted_gen <= active_generation);
            kani::assume(sn >= SequenceNo::new(1) && sn <= committed_sn);
            Some(LedgerPromotionRecord::new(cmd, promoted_gen, sn))
        } else {
            None
        };
        let has_abandoned: bool = kani::any();
        let last_abandoned = if has_abandoned {
            let cmd = any_command_id();
            kani::assume(cmd != pending_cmd);
            if let Some(promoted) = last_promoted {
                kani::assume(cmd != promoted.command_id());
            }
            Some(cmd)
        } else {
            None
        };
        match RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation,
                committed_sn,
                command_id: pending_cmd,
                next_sn,
            },
            last_promoted,
            last_abandoned,
        ) {
            Ok(ledger) => PreparedFixture {
                ledger,
                pending_cmd,
                active_gen: active_generation,
                committed_sn,
                next_sn,
            },
            Err(_) => unreachable!(),
        }
    }

    /// Proof 1: No conflicting transition can overwrite or skip an uncommitted `Prepared` rotation.
    #[kani::proof]
    fn prepared_rotation_cannot_be_overwritten_or_skipped() {
        let PreparedFixture {
            mut ledger,
            pending_cmd,
            active_gen,
            committed_sn,
            next_sn,
        } = any_valid_prepared_ledger();
        let snapshot = ledger;

        let other_cmd = any_command_id();
        let other_sn = any_sequence_no();
        let prep_result = ledger.prepare(other_cmd, other_sn);
        if other_cmd != pending_cmd || other_sn != next_sn {
            assert_eq!(
                prep_result,
                Err(RotationTransitionError::PendingRotationConflict)
            );
            assert_eq!(ledger, snapshot);
        } else {
            assert_eq!(prep_result, Ok(PrepareOutcome::IdempotentReplay));
            assert_eq!(ledger, snapshot);
        }

        let ixn_sn = any_sequence_no();
        let ixn_result = ledger.record_verified_interaction(ixn_sn);
        assert_eq!(
            ixn_result,
            Err(RotationTransitionError::PendingRotationConflict)
        );
        assert_eq!(ledger, snapshot);
        assert_eq!(ledger.active_generation(), active_gen);
        assert_eq!(ledger.committed_sn(), committed_sn);
    }

    /// Proof 2: Active generation never increments without `KelCommitProof::Committed`,
    /// exact matching `command_id`, and `kel_committed_sn == next_sn`, and never increments
    /// from `Idle`.
    #[kani::proof]
    fn generation_never_advances_without_committed_kel_proof() {
        let PreparedFixture {
            mut ledger,
            pending_cmd,
            active_gen,
            next_sn,
            ..
        } = any_valid_prepared_ledger();
        let before = ledger;
        let cmd = any_command_id();
        let kel_sn = any_sequence_no();
        let proof = any_proof();

        let result = ledger.finalize(cmd, kel_sn, proof);
        if cmd == pending_cmd && proof == KelCommitProof::Committed && kel_sn == next_sn {
            assert_eq!(result, Ok(PromotionReceipt::Promoted));
            assert_eq!(ledger.active_generation(), active_gen + 1);
            assert_eq!(ledger.committed_sn(), next_sn);
        } else {
            assert!(result.is_err());
            assert_eq!(ledger, before);
            assert_eq!(ledger.active_generation(), active_gen);
        }

        let mut idle_ledger = any_valid_idle_ledger();
        let idle_before = idle_ledger;
        let idle_cmd = any_command_id();
        let idle_sn = any_sequence_no();
        let idle_proof = any_proof();
        let idle_res = idle_ledger.finalize(idle_cmd, idle_sn, idle_proof);
        assert_eq!(idle_ledger, idle_before);
        if let Some(promoted) = idle_before.last_promoted()
            && promoted.command_id() == idle_cmd
            && idle_proof == KelCommitProof::Committed
            && idle_sn >= promoted.committed_sn()
        {
            assert_eq!(idle_res, Ok(PromotionReceipt::AlreadyPromoted));
        } else {
            assert!(idle_res.is_err());
        }
    }

    /// Proof 3: Finalize replay is idempotent (no double-increment) across symbolic proof flags
    /// and finalized command IDs cannot be reused to start a new rotation.
    #[kani::proof]
    fn finalize_replay_is_idempotent_and_command_id_is_single_use() {
        let PreparedFixture {
            mut ledger,
            pending_cmd,
            active_gen,
            next_sn,
            ..
        } = any_valid_prepared_ledger();
        let first = ledger.finalize(pending_cmd, next_sn, KelCommitProof::Committed);
        assert_eq!(first, Ok(PromotionReceipt::Promoted));
        assert_eq!(ledger.active_generation(), active_gen + 1);

        let replay_sn = any_sequence_no();
        let replay_proof = any_proof();
        let replay = ledger.finalize(pending_cmd, replay_sn, replay_proof);
        if replay_proof == KelCommitProof::Committed && replay_sn >= next_sn {
            assert_eq!(replay, Ok(PromotionReceipt::AlreadyPromoted));
            assert_eq!(ledger.active_generation(), active_gen + 1);
        } else {
            assert_eq!(replay, Err(RotationTransitionError::KelNotCommitted));
            assert_eq!(ledger.active_generation(), active_gen + 1);
        }

        let reuse_sn = any_sequence_no();
        let reuse = ledger.prepare(pending_cmd, reuse_sn);
        assert_eq!(reuse, Err(RotationTransitionError::CommandAlreadyFinalized));
    }

    /// Proof 4: Abandonment restores exact prior `(active_generation, committed_sn)` when
    /// `NotCommitted`, is impossible once `Committed`, and prevents reusing the abandoned ID.
    #[kani::proof]
    fn abandon_restores_prior_state_and_refuses_committed_kel() {
        let PreparedFixture {
            mut ledger,
            pending_cmd,
            active_gen,
            committed_sn,
            ..
        } = any_valid_prepared_ledger();
        let before = ledger;
        let cmd = any_command_id();
        let proof = any_proof();

        let result = ledger.abandon(cmd, proof);
        if cmd != pending_cmd {
            assert_eq!(result, Err(RotationTransitionError::CommandMismatch));
            assert_eq!(ledger, before);
        } else if proof == KelCommitProof::Committed {
            assert_eq!(result, Err(RotationTransitionError::AlreadyCommittedInKel));
            assert_eq!(ledger, before);
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(
                ledger.phase(),
                RotationPhase::Idle {
                    active_generation: active_gen,
                    committed_sn,
                }
            );
            let reuse_sn = any_sequence_no();
            let reuse = ledger.prepare(pending_cmd, reuse_sn);
            assert_eq!(reuse, Err(RotationTransitionError::CommandAlreadyAbandoned));
        }
    }

    /// Proof 5: Checked arithmetic prevents overflow across `prepare`,
    /// `record_verified_interaction`, and `finalize` over the full `(u64, u128)` boundary space.
    #[kani::proof]
    fn checked_arithmetic_prevents_overflow() {
        let mut ledger = any_valid_idle_ledger();
        let before = ledger;
        let cmd = any_command_id();
        let req_sn = any_sequence_no();

        let prep = ledger.prepare(cmd, req_sn);
        if before.committed_sn().value() == u128::MAX {
            assert!(matches!(
                prep,
                Err(RotationTransitionError::SequenceOverflow
                    | RotationTransitionError::CommandAlreadyFinalized
                    | RotationTransitionError::CommandAlreadyAbandoned)
            ));
            assert_eq!(ledger, before);
        } else if before.active_generation() > MAX_PREPARABLE_GENERATION {
            assert!(matches!(
                prep,
                Err(RotationTransitionError::GenerationOverflow
                    | RotationTransitionError::SequenceMismatch { .. }
                    | RotationTransitionError::CommandAlreadyFinalized
                    | RotationTransitionError::CommandAlreadyAbandoned)
            ));
            assert_eq!(ledger, before);
        } else if prep.is_ok() {
            assert_eq!(ledger.active_generation(), before.active_generation());
            assert_eq!(ledger.committed_sn(), before.committed_sn());
            let fin = ledger.finalize(cmd, req_sn, KelCommitProof::Committed);
            assert_eq!(fin, Ok(PromotionReceipt::Promoted));
            assert_eq!(ledger.active_generation(), before.active_generation() + 1);
        }

        let mut ixn_ledger = before;
        let ixn_sn = any_sequence_no();
        let ixn_res = ixn_ledger.record_verified_interaction(ixn_sn);
        if before.committed_sn().value() == u128::MAX {
            assert_eq!(ixn_res, Err(RotationTransitionError::SequenceOverflow));
            assert_eq!(ixn_ledger, before);
        } else if ixn_res.is_ok() {
            assert_eq!(
                ixn_ledger.committed_sn().value(),
                before.committed_sn().value() + 1
            );
            assert_eq!(ixn_ledger.active_generation(), before.active_generation());
        }
    }
}
