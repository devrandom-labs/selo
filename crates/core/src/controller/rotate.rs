//! The crash-safe 2-phase rotation of a controller: prepare, finalize, and abandon.

use alloc::vec;
use alloc::vec::Vec;
use cesr::core::matter::code::DigestCode;
use keri_codec::{DelegatedRotationBuilder, RotationBuilder, SerializedEvent};
use keri_events::{BasicPrefix, Digest, SigningThreshold, ThresholdVerdict, VerifyingKey};
use selo_verify::VerifiedKel;
use subtle::ConstantTimeEq;

use crate::custody::{
    AbandonJustification, AbandonOrder, AbandonReceipt, PromotionOrder, RotationCustody,
    SignStagedOrder, StageRotationOrder, StagedAbandonTarget, StagedKeyMaterial,
};
use crate::error::{ControllerError, RotationTransitionError};
use crate::event_framing::frame_with_single_sig;
use crate::identifiers::{EventSaid, SequenceNo};
use crate::rotation::{
    FinalizedRotation, KelCommitProof, LastPromotedRotation, PendingRotation, PrepareOutcome,
    RotationCommandId,
};
use crate::{CommitmentMatch, verify_pre_rotation_commitment};

use super::{
    ControllerLedger, NextKeyStrategy, ReservePolicy, RotationPlan, lift_infallible_error,
    next_sequence, sole_signer_reach, validate_blake3_512_digests,
    validate_blake3_512_digests_optional, validate_kel_identity, validate_kel_matches_controller,
};

/// Phase 1 of crash-safe 2-phase rotation (`rot` for Root AIDs, `drt` for Delegated AIDs).
///
/// Stages the freshly pre-rotated `g + 2` key on `custody`, verifies that `custody`'s exposed
/// `g + 1` key opens `verified_kel.state().next_keys()` and satisfies `nt`, builds and signs
/// the canonical rotation frame using `g + 1` WITHOUT promoting `custody`'s active key `g`,
/// and persists [`PendingRotation`] inside `controller`.
///
/// Retrying with the exact same `command_id` and identical `plan` is idempotent; conflicting
/// commands or plans fail closed without overwriting the uncommitted rotation.
///
/// # Errors
/// Returns [`ControllerError`] on pending conflict, stale KEL, commitment mismatch,
/// weak digest, or custody denial.
pub fn prepare_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    plan: &RotationPlan,
) -> Result<PendingRotation, ControllerError<C::Error>> {
    validate_kel_matches_controller(controller, verified_kel)?;
    if controller.pending_interaction.is_some() {
        return Err(ControllerError::ConflictingPendingInteraction);
    }
    let state = verified_kel.state();
    let next_sn = next_sequence(controller.committed_sn())?;

    let mut preview_ledger = controller.rotation_ledger;
    let outcome = preview_ledger
        .prepare(plan.command_id, next_sn)
        .map_err(|source| ControllerError::Transition { source })?;

    let NextKeyStrategy::CustodyDerived {
        algorithm: next_key_algorithm,
        reserve_policy,
        next_threshold,
    } = &plan.next_key_strategy;
    if let ReservePolicy::Replace(digests) = reserve_policy {
        validate_blake3_512_digests_optional(digests)?;
    }

    let pre_next_commitment = custody
        .next_key_commitment()
        .map_err(|source| ControllerError::Custody { source })?;
    let dry_reserves = resolve_preview_reserves(&state, &pre_next_commitment, reserve_policy)?;
    pre_validate_commitment_and_plan(
        controller,
        &state,
        next_sn,
        &pre_next_commitment,
        &dry_reserves,
        next_threshold.as_ref(),
        plan,
    )?;

    let stage_order = StageRotationOrder {
        command_id: plan.command_id,
        aid: &controller.aid,
        prior_said: &controller.latest_said,
        next_sn,
        next_key_algorithm: *next_key_algorithm,
    };
    let staged = custody
        .stage_rotation(&stage_order)
        .map_err(|source| ControllerError::Custody { source })?;
    let ondex = resolve_pre_rotation_ondex(&state, &staged)?;
    let reserve_digests = resolve_reserves_for_ondex(&state, ondex, reserve_policy)?;
    validate_blake3_512_digests_optional(&reserve_digests)?;

    let mut next_keys = Vec::with_capacity(1 + reserve_digests.len());
    next_keys.push(staged.next_key_commitment().clone());
    next_keys.extend(reserve_digests);
    validate_blake3_512_digests(&next_keys)?;

    let serialized = build_rotation_event(
        controller,
        state.witnesses(),
        next_sn,
        staged.exposed_verifying_key(),
        next_keys,
        next_threshold.as_ref(),
        plan,
    )?;

    if outcome == PrepareOutcome::IdempotentReplay {
        if let Some(existing) = &controller.pending_rotation {
            if serialized.said() != existing.rotation_said().as_said() {
                return Err(ControllerError::ConflictingRotationPlan);
            }
            return Ok(existing.clone());
        }
        return Err(ControllerError::InvalidRehydrationState);
    }

    let rotation_said = EventSaid::new(serialized.said().clone());
    let sign_order = SignStagedOrder {
        command_id: plan.command_id,
        aid: &controller.aid,
        rotation_said: &rotation_said,
        payload: serialized.as_bytes(),
        index: 0,
        ondex,
        promotion_ticket: staged.promotion_ticket(),
    };
    let sig = custody
        .sign_staged_rotation(&sign_order)
        .map_err(|source| ControllerError::Custody { source })?;
    let frame = frame_with_single_sig(&serialized, &sig)?;
    let pending = PendingRotation::new(plan.command_id, frame, staged.promotion_ticket().clone())
        .map_err(|source| ControllerError::Frame { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = Some(pending.clone());
    Ok(pending)
}

/// Phase 2 of crash-safe 2-phase rotation: verify that `verified_kel` committed the exact
/// pending rotation as its active establishment event before promoting `custody` from `g -> g + 1`.
///
/// Idempotent across crashes between `custody.promote_rotation` and persisting controller `Idle`.
///
/// # Errors
/// Returns [`ControllerError`] if `verified_kel` has not committed the exact rotation,
/// `command_id` mismatches, no rotation is pending/promoted for `command_id`, or `custody` denies.
pub fn finalize_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    command_id: RotationCommandId,
) -> Result<FinalizedRotation, ControllerError<C::Error>> {
    validate_kel_identity(controller, verified_kel)?;
    let state = verified_kel.state();

    if let Some(pending) = controller.pending_rotation.clone() {
        return finalize_prepared_rotation(controller, custody, verified_kel, &pending, command_id);
    }
    if let Some(promoted) = controller.last_promoted.clone()
        && promoted.command_id() == command_id
    {
        let committed_ev = verified_kel.event_at(promoted.committed_sn().value());
        let proof = match committed_ev {
            Some(ev) if ev.coordinate().said() == promoted.rotation_said().as_said() => {
                KelCommitProof::Committed
            }
            _ => KelCommitProof::NotCommitted,
        };
        let receipt = controller
            .rotation_ledger
            .finalize(command_id, SequenceNo::new(state.sn().value()), proof)
            .map_err(|source| ControllerError::Transition { source })?;
        return Ok(FinalizedRotation {
            command_id,
            aid: controller.aid.clone(),
            rotation_said: promoted.rotation_said().clone(),
            committed_sn: promoted.committed_sn(),
            active_generation: promoted.promoted_generation(),
            receipt,
        });
    }
    Err(ControllerError::Transition {
        source: RotationTransitionError::NoPendingRotation,
    })
}

/// Abandon an uncommitted prepared rotation after confirming `verified_kel` has NOT committed it.
///
/// Refuses to abandon if `verified_kel` is stale, belongs to a different AID, disagrees on
/// `prior_said`, or already committed `pending.rotation_said()` at `pending.next_sn()`.
///
/// # Trust Scope
///
/// Because `selo-core` is sans-IO, callers MUST supply a fresh, witness-quorum `VerifiedKel`
/// confirming that the prepared rotation frame was rejected, superseded, or never transmitted
/// before calling `abandon_rotation`. Abandoning against a stale cached KEL while the prepared
/// rotation frame is still in flight on the network risks KERI self-duplicity.
///
/// # Errors
/// Returns [`ControllerError`] if no matching rotation is prepared, `verified_kel` is stale
/// or already committed the rotation, or `custody` denies abandonment.
pub fn abandon_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    command_id: RotationCommandId,
) -> Result<AbandonReceipt, ControllerError<C::Error>> {
    let Some(pending) = controller.pending_rotation.clone() else {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::NoPendingRotation,
        });
    };
    if pending.command_id() != command_id {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::CommandMismatch,
        });
    }
    validate_kel_identity(controller, verified_kel)?;
    let state = verified_kel.state();
    let expected_prior_sn = controller.committed_sn();
    let head_sn = SequenceNo::new(state.sn().value());
    if head_sn < expected_prior_sn {
        return Err(ControllerError::StaleKelHead {
            expected_sn: expected_prior_sn,
            actual_sn: head_sn,
        });
    }
    let Some(prior_ev) = verified_kel.event_at(expected_prior_sn.value()) else {
        return Err(ControllerError::KelHeadMismatch);
    };
    if prior_ev.coordinate().said() != pending.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }

    let already_committed = matches!(
        verified_kel.event_at(pending.next_sn().value()),
        Some(ev) if ev.coordinate().aid() == pending.aid().as_identifier()
            && ev.coordinate().said() == pending.rotation_said().as_said()
    );
    if already_committed {
        return Err(ControllerError::RotationAlreadyCommitted);
    }

    // H12 (anti-self-equivocation): a signed PendingRotation may still be in flight on
    // the network whenever the KEL has not committed a different establishment event at
    // `>= pending.next_sn()`. Refuse abandonment until a superseding establishment proves
    // the signed frame is permanently dead; otherwise callers must re-send the stored frame.
    let superseded_by_other_establishment =
        state.last_establishment().sn.value() >= pending.next_sn().value();
    if !superseded_by_other_establishment {
        return Err(ControllerError::SignedRotationCannotBeAbandoned);
    }

    let mut preview_ledger = controller.rotation_ledger;
    preview_ledger
        .abandon(command_id, KelCommitProof::NotCommitted)
        .map_err(|source| ControllerError::Transition { source })?;

    let superseding_said = verified_kel
        .event_at(pending.next_sn().value())
        .map_or_else(
            || EventSaid::new(state.last_establishment().said.clone().into_static()),
            |ev| EventSaid::new(ev.coordinate().said().clone().into_static()),
        );
    let order = AbandonOrder {
        command_id,
        aid: &controller.aid,
        promotion_ticket: pending.promotion_ticket(),
        justification: AbandonJustification::SupersededInKel {
            committed_event_said: superseding_said,
        },
    };
    let receipt = custody
        .abandon_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = None;
    Ok(receipt)
}

/// Abandon an orphaned staged custody slot (where `controller` is `Idle` because a crash or
/// signing denial occurred before [`PendingRotation`] was persisted).
///
/// - If `verified_kel` has NOT committed any event at `target.next_sn()`, abandonment is
///   authorized ONLY for an **unsigned** staged slot (`AbandonJustification::UnsignedStagedSlot`):
///   if custody already signed a rotation frame for that slot, custody fails closed with
///   [`CustodyError::SignedRotationCannotBeAbandoned`](crate::CustodyError::SignedRotationCannotBeAbandoned)
///   to prevent KERI self-equivocation.
/// - If `verified_kel` has ALREADY committed a different establishment event at
///   `>= target.next_sn()`, the staged slot is permanently dead (`AbandonJustification::SupersededInKel`)
///   and may be safely abandoned.
///
/// # Errors
/// Returns [`ControllerError`] if `controller` already holds a `PendingRotation` (use
/// [`abandon_rotation`] instead), `verified_kel` disagrees with `controller`/`target`,
/// an event committed at `target.next_sn()` without a superseding establishment, or `custody`
/// rejects abandonment (including refusing to abandon a signed slot without superseding proof).
pub fn abandon_orphaned_rotation<C: RotationCustody>(
    controller: &ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    target: &StagedAbandonTarget,
) -> Result<AbandonReceipt, ControllerError<C::Error>> {
    if controller.pending_rotation.is_some() {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict,
        });
    }
    if target.aid() != &controller.aid {
        return Err(ControllerError::AidMismatch);
    }
    validate_kel_identity(controller, verified_kel)?;
    let expected_next_sn = next_sequence(controller.committed_sn())?;
    if target.next_sn() != expected_next_sn {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::SequenceMismatch {
                expected: expected_next_sn,
                actual: target.next_sn(),
            },
        });
    }
    let state = verified_kel.state();
    let head_sn = SequenceNo::new(state.sn().value());
    if head_sn < controller.committed_sn() {
        return Err(ControllerError::StaleKelHead {
            expected_sn: controller.committed_sn(),
            actual_sn: head_sn,
        });
    }
    let Some(prior_ev) = verified_kel.event_at(controller.committed_sn().value()) else {
        return Err(ControllerError::KelHeadMismatch);
    };
    if prior_ev.coordinate().said() != target.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }
    let justification = if let Some(ev) = verified_kel.event_at(target.next_sn().value()) {
        // F2: If the KEL committed the exact rotation already signed by custody, NEVER
        // abandon/wipe the active `g + 1` key — caller must rehydrate/finalize instead.
        if target
            .signed_rotation_said()
            .is_some_and(|signed| ev.coordinate().said() == signed.as_said())
        {
            return Err(ControllerError::RotationAlreadyCommitted);
        }
        if state.last_establishment().sn.value() >= target.next_sn().value() {
            AbandonJustification::SupersededInKel {
                committed_event_said: EventSaid::new(ev.coordinate().said().clone().into_static()),
            }
        } else {
            return Err(ControllerError::RotationAlreadyCommitted);
        }
    } else {
        AbandonJustification::UnsignedStagedSlot
    };

    let order = AbandonOrder {
        command_id: target.command_id(),
        aid: &controller.aid,
        promotion_ticket: target.promotion_ticket(),
        justification,
    };
    custody
        .abandon_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })
}

fn finalize_prepared_rotation<C: RotationCustody>(
    controller: &mut ControllerLedger,
    custody: &mut C,
    verified_kel: &VerifiedKel,
    pending: &PendingRotation,
    command_id: RotationCommandId,
) -> Result<FinalizedRotation, ControllerError<C::Error>> {
    if pending.command_id() != command_id {
        return Err(ControllerError::Transition {
            source: RotationTransitionError::CommandMismatch,
        });
    }
    let established_sn = SequenceNo::new(verified_kel.state().last_establishment().sn.value());
    let committed_active = verified_kel
        .event_at(pending.next_sn().value())
        .is_some_and(|ev| ev.coordinate().said() == pending.rotation_said().as_said());
    if !committed_active || established_sn != pending.next_sn() {
        return Err(ControllerError::RotationNotCommitted);
    }

    let mut preview_ledger = controller.rotation_ledger;
    preview_ledger
        .finalize(command_id, established_sn, KelCommitProof::Committed)
        .map_err(|source| ControllerError::Transition { source })?;

    let order = PromotionOrder {
        command_id,
        aid: pending.aid(),
        rotation_said: pending.rotation_said(),
        promotion_ticket: pending.promotion_ticket(),
    };
    let receipt = custody
        .promote_rotation(&order)
        .map_err(|source| ControllerError::Custody { source })?;

    controller.rotation_ledger = preview_ledger;
    controller.pending_rotation = None;
    controller.pending_interaction = None;
    controller.last_est_said = pending.rotation_said().clone();
    controller.latest_said = pending.rotation_said().clone();
    let committed_sn = pending.next_sn();
    let active_generation = controller.active_generation();
    controller.last_promoted = Some(LastPromotedRotation::new(
        command_id,
        active_generation,
        committed_sn,
        pending.rotation_said().clone(),
    ));
    controller
        .observe_kel(verified_kel)
        .map_err(lift_infallible_error)?;

    Ok(FinalizedRotation {
        command_id,
        aid: controller.aid.clone(),
        rotation_said: pending.rotation_said().clone(),
        committed_sn,
        active_generation,
        receipt,
    })
}

fn resolve_preview_reserves<E: core::error::Error>(
    state: &keri::KeyState<'_>,
    pre_next_commitment: &Digest<'static>,
    policy: &ReservePolicy,
) -> Result<Vec<Digest<'static>>, ControllerError<E>> {
    match policy {
        ReservePolicy::Drop => Ok(Vec::new()),
        ReservePolicy::Replace(digests) => Ok(digests.clone()),
        ReservePolicy::CarryUnexposed => {
            let opened_idx = state.next_keys().iter().position(|d| {
                *d.as_matter().code() == DigestCode::Blake3_512
                    && bool::from(
                        d.as_matter()
                            .raw()
                            .ct_eq(pre_next_commitment.as_matter().raw()),
                    )
            });
            let carried: Vec<Digest<'static>> = state
                .next_keys()
                .iter()
                .enumerate()
                .filter(|(idx, _)| Some(*idx) != opened_idx)
                .map(|(_, d)| d.clone().into_static())
                .collect();
            validate_blake3_512_digests_optional(&carried)?;
            Ok(carried)
        }
    }
}

fn resolve_reserves_for_ondex<E: core::error::Error>(
    state: &keri::KeyState<'_>,
    ondex: u32,
    policy: &ReservePolicy,
) -> Result<Vec<Digest<'static>>, ControllerError<E>> {
    match policy {
        ReservePolicy::Drop => Ok(Vec::new()),
        ReservePolicy::Replace(digests) => Ok(digests.clone()),
        ReservePolicy::CarryUnexposed => {
            let opened_idx = usize::try_from(ondex).ok();
            let carried: Vec<Digest<'static>> = state
                .next_keys()
                .iter()
                .enumerate()
                .filter(|(idx, _)| Some(*idx) != opened_idx)
                .map(|(_, d)| d.clone().into_static())
                .collect();
            validate_blake3_512_digests_optional(&carried)?;
            Ok(carried)
        }
    }
}

fn resolve_pre_rotation_ondex<E: core::error::Error>(
    state: &keri::KeyState<'_>,
    staged: &StagedKeyMaterial,
) -> Result<u32, ControllerError<E>> {
    for (idx, digest) in state.next_keys().iter().enumerate() {
        let matched = verify_pre_rotation_commitment(staged.exposed_verifying_key(), digest)
            .map_err(|source| ControllerError::Digest { source })?;
        if matched == CommitmentMatch::Matched {
            let Ok(ondex) = u32::try_from(idx) else {
                return Err(ControllerError::PreRotationCommitmentMismatch);
            };
            if sole_signer_reach(state.next_threshold(), ondex)? == ThresholdVerdict::Unsatisfied {
                return Err(ControllerError::PreRotationThresholdUnsatisfied);
            }
            return Ok(ondex);
        }
    }
    Err(ControllerError::PreRotationCommitmentMismatch)
}

fn pre_validate_commitment_and_plan<E: core::error::Error>(
    controller: &ControllerLedger,
    state: &keri::KeyState<'_>,
    next_sn: SequenceNo,
    pre_next_commitment: &Digest<'static>,
    reserve_digests: &[Digest<'static>],
    next_threshold: Option<&SigningThreshold>,
    plan: &RotationPlan,
) -> Result<(), ControllerError<E>> {
    if state
        .next_keys()
        .iter()
        .all(|d| *d.as_matter().code() == DigestCode::Blake3_512)
    {
        let matched_idx = state
            .next_keys()
            .iter()
            .enumerate()
            .find(|(_, d)| {
                bool::from(
                    d.as_matter()
                        .raw()
                        .ct_eq(pre_next_commitment.as_matter().raw()),
                )
            })
            .map(|(idx, _)| idx);
        let Some(idx) = matched_idx else {
            return Err(ControllerError::PreRotationCommitmentMismatch);
        };
        let Ok(ondex) = u32::try_from(idx) else {
            return Err(ControllerError::PreRotationCommitmentMismatch);
        };
        if sole_signer_reach(state.next_threshold(), ondex)? == ThresholdVerdict::Unsatisfied {
            return Err(ControllerError::PreRotationThresholdUnsatisfied);
        }
    }
    if let Some(sample_vk) = state.keys().first() {
        let mut dry_next_keys = Vec::with_capacity(1 + reserve_digests.len());
        dry_next_keys.push(pre_next_commitment.clone());
        dry_next_keys.extend(reserve_digests.iter().cloned());
        let _ = build_rotation_event(
            controller,
            state.witnesses(),
            next_sn,
            &sample_vk.clone().into_static(),
            dry_next_keys,
            next_threshold,
            plan,
        )?;
    }
    Ok(())
}

fn build_rotation_event<E: core::error::Error>(
    controller: &ControllerLedger,
    prior_witnesses: &[BasicPrefix<'_>],
    next_sn: SequenceNo,
    exposed_verifying_key: &VerifyingKey<'static>,
    next_keys: Vec<Digest<'static>>,
    next_threshold: Option<&SigningThreshold>,
    plan: &RotationPlan,
) -> Result<SerializedEvent, ControllerError<E>> {
    let owned_prior_wits: Vec<BasicPrefix<'static>> = prior_witnesses
        .iter()
        .cloned()
        .map(BasicPrefix::into_static)
        .collect();
    let effective_nt = next_threshold
        .cloned()
        .unwrap_or(SigningThreshold::Simple(1));
    if controller.delegator.is_some() {
        let mut builder = DelegatedRotationBuilder::new()
            .prefix(controller.aid.as_identifier().clone())
            .prior_event_said(controller.latest_said.as_said().clone())
            .keys(vec![exposed_verifying_key.clone()])
            .prior_witnesses(owned_prior_wits)
            .sn(next_sn.value())
            .threshold(SigningThreshold::Simple(1))
            .next_keys(next_keys)
            .next_threshold(effective_nt)
            .witness_removals(plan.witness_removals.clone())
            .witness_additions(plan.witness_additions.clone())
            .anchors(plan.anchors.clone());
        if let Some(bt) = plan.witness_threshold {
            builder = builder.witness_threshold(bt);
        }
        return builder
            .build()
            .map_err(|source| ControllerError::Codec { source });
    }
    let mut builder = RotationBuilder::new()
        .prefix(controller.aid.as_identifier().clone())
        .prior_event_said(controller.latest_said.as_said().clone())
        .keys(vec![exposed_verifying_key.clone()])
        .prior_witnesses(owned_prior_wits)
        .sn(next_sn.value())
        .threshold(SigningThreshold::Simple(1))
        .next_keys(next_keys)
        .next_threshold(effective_nt)
        .witness_removals(plan.witness_removals.clone())
        .witness_additions(plan.witness_additions.clone())
        .anchors(plan.anchors.clone());
    if let Some(bt) = plan.witness_threshold {
        builder = builder.witness_threshold(bt);
    }
    builder
        .build()
        .map_err(|source| ControllerError::Codec { source })
}
