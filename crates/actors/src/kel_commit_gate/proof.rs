//! Proof that a hosted key event log holds one event at its position.

use std::sync::Arc;

use selo_core::{CesrFrame, InfraNodeAid};

use super::read_handle::KelProofRefusal;
use crate::kel_entity::{KelAggregateState, KelLogHealth};
use crate::receipt_store::ReceiptCoordinate;

/// Proof that this witness's hosted key event log holds one event at its position.
///
/// A witness signs its receipt from a proof, so a receipt exists only for an event the hosted
/// log answered that it holds. The commit gate and the read handle of this crate make every
/// proof, from the log state a hosted log answered with. A proof's parts are read:
///
/// ```
/// use selo_actors::{CommittedKelProof, ReceiptCoordinate};
///
/// fn covered(proof: &CommittedKelProof) -> ReceiptCoordinate {
///     proof.coordinate().clone()
/// }
/// ```
///
/// A proof is not copied:
///
/// ```compile_fail
/// use selo_actors::{CommittedKelProof, ReceiptCoordinate};
///
/// fn covered(proof: &CommittedKelProof) -> CommittedKelProof {
///     proof.clone()
/// }
/// ```
///
/// And a proof is not assembled from its parts:
///
/// ```compile_fail
/// use selo_actors::{CommittedKelProof, ReceiptCoordinate};
///
/// fn covered(proof: &CommittedKelProof) -> CommittedKelProof {
///     CommittedKelProof {
///         coordinate: proof.coordinate().clone(),
///         frame: proof.frame().clone(),
///         witness: std::sync::Arc::new(proof.witness().clone()),
///         witness_index: proof.witness_index(),
///     }
/// }
/// ```
#[derive(Debug)]
pub struct CommittedKelProof {
    coordinate: ReceiptCoordinate,
    frame: CesrFrame,
    witness: Arc<InfraNodeAid>,
    witness_index: Option<u32>,
    branch_generation: u64,
    log_branch_generation: u64,
}

impl CommittedKelProof {
    /// Prove that `log`, the hosted log of the identifier `asked` names, holds the event
    /// `asked` names, for the receipt of `witness`.
    pub(super) fn of(
        log: &KelAggregateState,
        asked: &ReceiptCoordinate,
        witness: &Arc<InfraNodeAid>,
    ) -> Result<Self, KelProofRefusal> {
        if log.health() == KelLogHealth::Corrupted {
            return Err(KelProofRefusal::LogCorrupted);
        }
        let Some(key_state) = log.key_state() else {
            return Err(KelProofRefusal::NotCommitted { recorded: None });
        };
        if key_state.view().prefix() != asked.subject.as_identifier() {
            return Err(KelProofRefusal::LogOfAnotherIdentifier);
        }
        match log.record_at(asked.sn) {
            Some(record) if record.event_said == asked.event_said => Ok(Self {
                coordinate: asked.clone(),
                frame: record.frame.clone(),
                witness: Arc::clone(witness),
                witness_index: log.witness_index_at(asked.sn, witness),
                branch_generation: log
                    .record_branch_generation_at(asked.sn)
                    .unwrap_or_else(|| log.branch_generation()),
                log_branch_generation: log.branch_generation(),
            }),
            held => Err(KelProofRefusal::NotCommitted {
                recorded: held.map(|record| record.event_said.clone()),
            }),
        }
    }

    /// The committed event: its identifier, its sequence number and its SAID.
    #[must_use]
    pub const fn coordinate(&self) -> &ReceiptCoordinate {
        &self.coordinate
    }

    /// The event as the log committed it, with the signatures and receipts it arrived with.
    #[must_use]
    pub const fn frame(&self) -> &CesrFrame {
        &self.frame
    }

    /// The witness whose hosted log holds the event, and whose receipt the proof is for.
    #[must_use]
    pub fn witness(&self) -> &InfraNodeAid {
        &self.witness
    }

    /// Place of the witness in the witness set governing the event, when that set names it.
    #[must_use]
    pub const fn witness_index(&self) -> Option<u32> {
        self.witness_index
    }

    /// Supersession branch generation at which this event was committed.
    #[must_use]
    pub const fn branch_generation(&self) -> u64 {
        self.branch_generation
    }

    /// Current supersession branch generation of the hosted log when this proof was issued.
    #[must_use]
    pub const fn log_branch_generation(&self) -> u64 {
        self.log_branch_generation
    }
}
