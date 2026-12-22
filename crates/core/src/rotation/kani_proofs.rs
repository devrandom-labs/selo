//! Kani bounded proofs of the [`RotationLedger`] transition kernel.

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
