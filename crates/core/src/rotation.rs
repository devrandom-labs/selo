//! Crash-safe 2-phase rotation state machine kernel (`RotationLedger`), with the validated
//! [`PendingRotation`] record and the Kani bounded proofs as child modules.

#[cfg(kani)]
mod kani_proofs;
mod pending;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq;

use crate::custody::PromotionReceipt;
use crate::error::RotationTransitionError;
use crate::identifiers::{EventSaid, SequenceNo, SequenceOverflowError};

pub use pending::{FinalizedRotation, PendingRotation};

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
