//! Checks a stored checkpoint against the derivation seed and rebuilds the key slots it
//! describes, failing closed on any disagreement.

use super::derivation::{TicketInputs, compute_promotion_ticket, derive_generation_keypair};
use super::{
    AbandonedRecord, ActiveKeySlot, PromotedRecord, SoftwareCustodyCheckpoint, StagedCheckpoint,
    StagedRotationSlot,
};
use crate::error::CustodyError;
use crate::parse_said_qb64;
use crate::rotation::MAX_PREPARABLE_GENERATION;
use crate::secret_seed::SecretSeed;

pub(super) fn validate_checkpoint_invariants(
    derivation_seed: &SecretSeed,
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<(), CustodyError> {
    if checkpoint.active_algorithm.is_none()
        && checkpoint.active_verifying_key_qb64.is_none()
        && checkpoint.active_generation > MAX_PREPARABLE_GENERATION
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let Some(promoted) = &checkpoint.last_promoted {
        validate_promoted_record(derivation_seed, checkpoint.active_generation, promoted)?;
    }
    if let Some(abandoned) = &checkpoint.last_abandoned {
        validate_abandoned_record(derivation_seed, checkpoint.active_generation, abandoned)?;
    }
    validate_disjoint_checkpoint_commands(checkpoint)
}

pub(super) fn validate_promoted_record(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    promoted: &PromotedRecord,
) -> Result<(), CustodyError> {
    if promoted.prior_active_generation >= active_generation
        || parse_said_qb64(&promoted.rotation_said_qb64).is_none()
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: promoted.command_id,
            aid_qb64: &promoted.aid_qb64,
            prior_said_qb64: &promoted.prior_said_qb64,
            next_sn: promoted.next_sn,
            active_generation: promoted.prior_active_generation,
            next_key_algorithm: promoted.next_key_algorithm,
        },
    )?;
    if expected != promoted.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

pub(super) fn validate_abandoned_record(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    abandoned: &AbandonedRecord,
) -> Result<(), CustodyError> {
    if abandoned.active_generation > active_generation {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: abandoned.command_id,
            aid_qb64: &abandoned.aid_qb64,
            prior_said_qb64: &abandoned.prior_said_qb64,
            next_sn: abandoned.next_sn,
            active_generation: abandoned.active_generation,
            next_key_algorithm: abandoned.next_key_algorithm,
        },
    )?;
    if expected != abandoned.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

pub(super) fn validate_disjoint_checkpoint_commands(
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<(), CustodyError> {
    let staged_id = checkpoint.staged.as_ref().map(|s| s.command_id);
    let promoted_id = checkpoint.last_promoted.as_ref().map(|p| p.command_id);
    let abandoned_id = checkpoint.last_abandoned.as_ref().map(|a| a.command_id);
    if let (Some(s), Some(p)) = (staged_id, promoted_id)
        && s == p
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let (Some(s), Some(a)) = (staged_id, abandoned_id)
        && s == a
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let (Some(p), Some(a)) = (promoted_id, abandoned_id)
        && p == a
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

pub(super) fn resume_active_slot(
    derivation_seed: &SecretSeed,
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<ActiveKeySlot, CustodyError> {
    match (
        &checkpoint.active_algorithm,
        &checkpoint.active_verifying_key_qb64,
    ) {
        (Some(algo), Some(expected_vk)) => {
            let pair =
                derive_generation_keypair(derivation_seed, checkpoint.active_generation, *algo)?;
            if &pair.verifying_key_ref().to_qb64() != expected_vk {
                return Err(CustodyError::InvalidCheckpoint);
            }
            Ok(ActiveKeySlot::Available(pair))
        }
        (None, None) => Ok(ActiveKeySlot::RecoveryPending),
        _ => Err(CustodyError::InvalidCheckpoint),
    }
}

pub(super) fn resume_staged_slot(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    staged_cp: &StagedCheckpoint,
) -> Result<StagedRotationSlot, CustodyError> {
    if active_generation > MAX_PREPARABLE_GENERATION {
        return Err(CustodyError::GenerationOverflow);
    }
    if let Some(latch) = &staged_cp.signed_latch
        && parse_said_qb64(&latch.rotation_said_qb64).is_none()
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let staged_next_next = derive_generation_keypair(
        derivation_seed,
        active_generation + 2,
        staged_cp.next_key_algorithm,
    )?;
    if staged_next_next.verifying_key_ref().to_qb64() != staged_cp.staged_verifying_key_qb64 {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected_ticket = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: staged_cp.command_id,
            aid_qb64: &staged_cp.aid_qb64,
            prior_said_qb64: &staged_cp.prior_said_qb64,
            next_sn: staged_cp.next_sn,
            active_generation,
            next_key_algorithm: staged_cp.next_key_algorithm,
        },
    )?;
    if expected_ticket != staged_cp.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let next_key_commitment = staged_next_next.pre_rotation_commitment()?;
    Ok(StagedRotationSlot {
        command_id: staged_cp.command_id,
        aid_qb64: staged_cp.aid_qb64.clone(),
        prior_said_qb64: staged_cp.prior_said_qb64.clone(),
        next_sn: staged_cp.next_sn,
        next_key_algorithm: staged_cp.next_key_algorithm,
        staged_next_next,
        next_key_commitment,
        ticket: staged_cp.ticket.clone(),
        signed_latch: staged_cp.signed_latch.clone(),
    })
}
