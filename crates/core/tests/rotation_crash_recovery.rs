//! Exhaustive crash, restart, retry, denial, equivocation, and abandonment state-machine tests
//! for the 2-phase `PendingRotation` custody contract.

use cesr::core::primitives::{Cigar, Siger};
use core::fmt;
use keri_events::{Digest, VerifyingKey};
use selo_core::{
    AbandonJustification, AbandonOrder, AbandonReceipt, ControllerError, ControllerLedger,
    CustodyError, CustodyPhase, InceptionConfig, KeyAlgorithm, KeyTransferability, PendingRotation,
    PromotionOrder, PromotionReceipt, PromotionTicket, ReservePolicy, RotationCommandId,
    RotationCustody, RotationPhase, RotationPlan, RotationTransitionError, SecretSeed, SequenceNo,
    SignStagedOrder, Signer, SoftwareCustody, SoftwareKeyPair, StageRotationOrder,
    StagedKeyMaterial, abandon_rotation, finalize_rotation, incept, interact, prepare_rotation,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

fn seed_from_byte(tag: u8) -> Result<SecretSeed, CustodyError> {
    let mut raw = [tag; 32];
    raw[0] = tag.wrapping_add(11);
    raw[31] = tag.wrapping_mul(5).wrapping_add(3);
    SecretSeed::from_bytes(&mut raw)
}

fn cmd_from_byte(tag: u8) -> Result<RotationCommandId, RotationTransitionError> {
    let mut raw = [0u8; 16];
    raw[0] = tag;
    raw[7] = tag.wrapping_add(0x33);
    RotationCommandId::new(raw)
}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DenialPoint {
    None,
    Stage,
    SignStaged,
    Promote,
    Abandon,
}

#[derive(Debug)]
struct FaultError(String);

impl fmt::Display for FaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for FaultError {}

struct FaultingCustody {
    inner: SoftwareCustody,
    deny: DenialPoint,
}

impl Signer for FaultingCustody {
    type Error = FaultError;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        self.inner
            .current_verifying_key()
            .map_err(|e| FaultError(e.to_string()))
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        self.inner
            .sign_indexed(payload, index, ondex)
            .map_err(|e| FaultError(e.to_string()))
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        self.inner
            .sign_unindexed(payload)
            .map_err(|e| FaultError(e.to_string()))
    }
}

impl RotationCustody for FaultingCustody {
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error> {
        self.inner
            .next_key_commitment()
            .map_err(|e| FaultError(e.to_string()))
    }

    fn stage_rotation(
        &mut self,
        order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error> {
        if self.deny == DenialPoint::Stage {
            return Err(FaultError("user denied stage".to_owned()));
        }
        self.inner
            .stage_rotation(order)
            .map_err(|e| FaultError(e.to_string()))
    }

    fn sign_staged_rotation(
        &mut self,
        order: &SignStagedOrder<'_>,
    ) -> Result<Siger<'static>, Self::Error> {
        if self.deny == DenialPoint::SignStaged {
            return Err(FaultError("user denied sign_staged".to_owned()));
        }
        self.inner
            .sign_staged_rotation(order)
            .map_err(|e| FaultError(e.to_string()))
    }

    fn promote_rotation(
        &mut self,
        order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error> {
        if self.deny == DenialPoint::Promote {
            return Err(FaultError("user denied promote".to_owned()));
        }
        self.inner
            .promote_rotation(order)
            .map_err(|e| FaultError(e.to_string()))
    }

    fn abandon_rotation(
        &mut self,
        order: &AbandonOrder<'_>,
    ) -> Result<AbandonReceipt, Self::Error> {
        if self.deny == DenialPoint::Abandon {
            return Err(FaultError("user denied abandon".to_owned()));
        }
        self.inner
            .abandon_rotation(order)
            .map_err(|e| FaultError(e.to_string()))
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn crash_after_custody_sign_before_controller_persist_recovers_and_blocks_equivocation()
-> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(1)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let stream = incepted.inception_frame.as_bytes().to_vec();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Simulate process 1 preparing, signing on custody, then crashing BEFORE persisting PendingRotation.
    let mut ctrl_pre_crash = incepted.controller.clone();
    let cmd = cmd_from_byte(10)?;
    let plan = RotationPlan::new(cmd, KeyAlgorithm::Secp256r1);
    let pending_original = prepare_rotation(&mut ctrl_pre_crash, &mut custody, &kel0, &plan)?;
    let checkpoint = custody.checkpoint();

    // Process 2 restarts: controller rehydrates Idle (PendingRotation never persisted), custody resumes Staged.
    let mut resumed_custody = SoftwareCustody::resume(seed_from_byte(1)?, &checkpoint)?;
    let mut resumed_ctrl = ControllerLedger::rehydrate(&kel0, None, None)?;

    // Attempting a conflicting plan under the SAME command_id MUST fail closed (no equivocation).
    let witness_extra = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(2)?,
    )?
    .basic_prefix();
    let conflicting_plan = RotationPlan::new(cmd, KeyAlgorithm::Secp256r1).with_witness_changes(
        Vec::new(),
        vec![witness_extra],
        Some(1),
    );
    let eq_res = prepare_rotation(
        &mut resumed_ctrl,
        &mut resumed_custody,
        &kel0,
        &conflicting_plan,
    );
    assert!(matches!(
        eq_res,
        Err(ControllerError::Custody {
            source: CustodyError::ConflictingRotationPayload
        })
    ));
    assert_eq!(resumed_ctrl.pending_rotation(), None);

    // Attempting a DIFFERENT command_id while custody is staged MUST fail closed.
    let other_plan = RotationPlan::new(cmd_from_byte(11)?, KeyAlgorithm::Secp256r1);
    let conflict_res =
        prepare_rotation(&mut resumed_ctrl, &mut resumed_custody, &kel0, &other_plan);
    assert!(matches!(
        conflict_res,
        Err(ControllerError::Custody {
            source: CustodyError::PendingRotationConflict
        })
    ));

    // Retrying with the EXACT same command_id and plan recovers cleanly.
    let recovered_pending =
        prepare_rotation(&mut resumed_ctrl, &mut resumed_custody, &kel0, &plan)?;
    assert_eq!(
        recovered_pending.rotation_said(),
        pending_original.rotation_said()
    );
    assert_eq!(
        recovered_pending.promotion_ticket(),
        pending_original.promotion_ticket()
    );

    // Calling prepare_rotation again while Prepared is idempotent for same plan, fails for conflicts.
    let replay = prepare_rotation(&mut resumed_ctrl, &mut resumed_custody, &kel0, &plan)?;
    assert_eq!(replay, recovered_pending);
    assert!(matches!(
        prepare_rotation(
            &mut resumed_ctrl,
            &mut resumed_custody,
            &kel0,
            &conflicting_plan
        ),
        Err(ControllerError::ConflictingRotationPlan)
    ));
    assert!(matches!(
        prepare_rotation(&mut resumed_ctrl, &mut resumed_custody, &kel0, &other_plan),
        Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict
        })
    ));
    Ok(())
}

fn assert_idempotent_post_promote_recovery(
    kel1: &selo_verify::VerifiedKel,
    pending_reloaded: PendingRotation,
    post_promote_cp: &selo_core::SoftwareCustodyCheckpoint,
    cmd: RotationCommandId,
) -> TestOutcome {
    let mut resumed_custody_2 = SoftwareCustody::resume(seed_from_byte(20)?, post_promote_cp)?;
    let mut resumed_ctrl_2 = ControllerLedger::rehydrate(kel1, Some(pending_reloaded), None)?;
    let fin2 = finalize_rotation(&mut resumed_ctrl_2, &mut resumed_custody_2, kel1, cmd)?;
    assert_eq!(fin2.receipt, PromotionReceipt::AlreadyPromoted);
    assert_eq!(fin2.active_generation, 1);
    assert_eq!(resumed_custody_2.active_generation(), 1);
    assert_eq!(resumed_ctrl_2.pending_rotation(), None);

    let fin3 = finalize_rotation(&mut resumed_ctrl_2, &mut resumed_custody_2, kel1, cmd)?;
    assert_eq!(fin3.receipt, PromotionReceipt::AlreadyPromoted);
    assert_eq!(resumed_custody_2.active_generation(), 1);

    let replay_prep = prepare_rotation(
        &mut resumed_ctrl_2,
        &mut resumed_custody_2,
        kel1,
        &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
    );
    assert!(matches!(
        replay_prep,
        Err(ControllerError::Transition {
            source: RotationTransitionError::CommandAlreadyFinalized
        })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn crash_after_kel_commit_and_crash_after_promote_both_recover_idempotently() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(20)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = incepted.inception_frame.as_bytes().to_vec();
    let mut ctrl = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let cmd = cmd_from_byte(21)?;
    let plan = RotationPlan::new(cmd, KeyAlgorithm::Secp256r1);
    let pending = prepare_rotation(&mut ctrl, &mut custody, &kel0, &plan)?;

    let pending_json = serde_json::to_string(&pending)?;
    let pending_reloaded: PendingRotation = serde_json::from_str(&pending_json)?;
    assert_eq!(pending_reloaded, pending);

    assert!(matches!(
        finalize_rotation(&mut ctrl, &mut custody, &kel0, cmd),
        Err(ControllerError::RotationNotCommitted)
    ));
    assert_eq!(ctrl.active_generation(), 0);
    assert_eq!(custody.active_generation(), 0);

    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    let pre_promote_cp = custody.checkpoint();

    let mut resumed_custody_1 = SoftwareCustody::resume(seed_from_byte(20)?, &pre_promote_cp)?;
    let mut resumed_ctrl_1 =
        ControllerLedger::rehydrate(&kel1, Some(pending_reloaded.clone()), None)?;
    assert_eq!(resumed_ctrl_1.active_generation(), 0);
    assert_eq!(
        resumed_ctrl_1.rotation_phase(),
        RotationPhase::Prepared {
            active_generation: 0,
            committed_sn: SequenceNo::ZERO,
            command_id: cmd,
            next_sn: SequenceNo::new(1),
        }
    );

    let fin1 = finalize_rotation(&mut resumed_ctrl_1, &mut resumed_custody_1, &kel1, cmd)?;
    assert_eq!(fin1.receipt, PromotionReceipt::Promoted);
    assert_eq!(fin1.active_generation, 1);
    let post_promote_cp = resumed_custody_1.checkpoint();

    assert_idempotent_post_promote_recovery(&kel1, pending_reloaded, &post_promote_cp, cmd)
}

fn assert_abandon_retry_and_superseding_recovery(
    kel_superseded: &selo_verify::VerifiedKel,
    pending: PendingRotation,
    post_abandon_cp: &selo_core::SoftwareCustodyCheckpoint,
    cmd: RotationCommandId,
) -> TestOutcome {
    let mut resumed_custody = SoftwareCustody::resume(seed_from_byte(30)?, post_abandon_cp)?;
    let mut resumed_ctrl = ControllerLedger::rehydrate(kel_superseded, Some(pending), None)?;
    let retry_receipt =
        abandon_rotation(&mut resumed_ctrl, &mut resumed_custody, kel_superseded, cmd)?;
    assert_eq!(retry_receipt, AbandonReceipt::AlreadyAbandoned);
    assert_eq!(resumed_ctrl.pending_rotation(), None);
    assert_eq!(resumed_ctrl.active_generation(), 0);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn abandon_rotation_refuses_in_flight_signed_rotation_and_allows_abandon_only_after_superseding_establishment()
-> TestOutcome {
    // H12 (anti-self-equivocation): a signed PendingRotation cannot be abandoned while
    // `verified_kel` still ends before `next_sn`; abandonment succeeds only after a
    // different establishment event (e.g. an offline Recovery Kit rotation) commits at
    // `>= next_sn`.
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(30)?)?;
    let recovery_key = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(35)?)?;
    let recovery_commit = recovery_key.pre_rotation_commitment()?;
    let icp_cfg = InceptionConfig::from_custody(&custody)?
        .with_reserve_next_keys(vec![recovery_commit], None);
    let incepted = incept(&custody, &icp_cfg)?;
    let stream = incepted.inception_frame.as_bytes().to_vec();
    let mut ctrl = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let cmd = cmd_from_byte(31)?;
    let plan = RotationPlan::new(cmd, KeyAlgorithm::Secp256r1);
    let pending = prepare_rotation(&mut ctrl, &mut custody, &kel0, &plan)?;

    assert!(matches!(
        abandon_rotation(&mut ctrl, &mut custody, &kel0, cmd_from_byte(32)?),
        Err(ControllerError::Transition {
            source: RotationTransitionError::CommandMismatch
        })
    ));

    let other_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(33)?)?;
    let other_icp = incept(
        &other_custody,
        &InceptionConfig::from_custody(&other_custody)?,
    )?;
    let other_kel = verifier().verify_kel_stream(other_icp.inception_frame.as_bytes())?;
    assert!(matches!(
        abandon_rotation(&mut ctrl, &mut custody, &other_kel, cmd),
        Err(ControllerError::AidMismatch)
    ));

    let mut committed_stream = stream.clone();
    committed_stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel_committed = verifier().verify_kel_stream(&committed_stream)?;
    assert!(matches!(
        abandon_rotation(&mut ctrl, &mut custody, &kel_committed, cmd),
        Err(ControllerError::RotationAlreadyCommitted)
    ));
    assert!(ctrl.pending_rotation().is_some());

    // Refuses abandoning signed pending rotation when KEL has not committed a superseding
    // establishment at >= next_sn (prevents KERI self-equivocation).
    assert!(matches!(
        abandon_rotation(&mut ctrl, &mut custody, &kel0, cmd),
        Err(ControllerError::SignedRotationCannotBeAbandoned)
    ));
    assert!(ctrl.pending_rotation().is_some());

    // A different establishment event committed by the Recovery Kit at sn=1 makes the
    // signed pending rotation permanently dead -> abandonment now succeeds.
    let mut recovery_custody = SoftwareCustody::for_recovery(0, recovery_key, seed_from_byte(36)?)?;
    let mut recovery_ctrl = ControllerLedger::rehydrate(&kel0, None, None)?;
    let recovery_cmd = cmd_from_byte(37)?;
    let recovery_pending = prepare_rotation(
        &mut recovery_ctrl,
        &mut recovery_custody,
        &kel0,
        &RotationPlan::new(recovery_cmd, KeyAlgorithm::Ed25519)
            .with_reserve_policy(ReservePolicy::Drop, None),
    )?;
    let mut superseded_stream = stream;
    superseded_stream.extend_from_slice(recovery_pending.rotation_frame().as_bytes());
    let kel_superseded = verifier().verify_kel_stream(&superseded_stream)?;

    let receipt = abandon_rotation(&mut ctrl, &mut custody, &kel_superseded, cmd)?;
    assert_eq!(receipt, AbandonReceipt::Abandoned);
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    assert_eq!(ctrl.active_generation(), 0);

    let post_abandon_cp = custody.checkpoint();
    assert_abandon_retry_and_superseding_recovery(&kel_superseded, pending, &post_abandon_cp, cmd)
}

#[test]
fn device_denials_at_every_boundary_leave_controller_state_untouched() -> TestOutcome {
    let base = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(50)?)?;
    let mut faulting = FaultingCustody {
        inner: base,
        deny: DenialPoint::None,
    };
    let incepted = incept(&faulting, &InceptionConfig::from_custody(&faulting)?)?;
    let mut stream = incepted.inception_frame.as_bytes().to_vec();
    let mut ctrl = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;
    let cmd = cmd_from_byte(51)?;
    let plan = RotationPlan::new(cmd, KeyAlgorithm::Ed25519);

    // Deny during stage_rotation.
    faulting.deny = DenialPoint::Stage;
    let snap = ctrl.clone();
    assert!(matches!(
        prepare_rotation(&mut ctrl, &mut faulting, &kel0, &plan),
        Err(ControllerError::Custody { .. })
    ));
    assert_eq!(ctrl, snap);

    // Deny during sign_staged_rotation.
    faulting.deny = DenialPoint::SignStaged;
    assert!(matches!(
        prepare_rotation(&mut ctrl, &mut faulting, &kel0, &plan),
        Err(ControllerError::Custody { .. })
    ));
    assert_eq!(ctrl, snap);

    // Allow prepare to succeed cleanly (idempotent retry over staged slot).
    faulting.deny = DenialPoint::None;
    let pending = prepare_rotation(&mut ctrl, &mut faulting, &kel0, &plan)?;
    let prepared_snap = ctrl.clone();

    // Deny during abandon_rotation (after a signed slot) fails closed before touching custody.
    faulting.deny = DenialPoint::Abandon;
    assert!(matches!(
        abandon_rotation(&mut ctrl, &mut faulting, &kel0, cmd),
        Err(ControllerError::SignedRotationCannotBeAbandoned)
    ));
    assert_eq!(ctrl, prepared_snap);

    // Commit to KEL, deny during promote_rotation -> controller remains Prepared.
    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    faulting.deny = DenialPoint::Promote;
    assert!(matches!(
        finalize_rotation(&mut ctrl, &mut faulting, &kel1, cmd),
        Err(ControllerError::Custody { .. })
    ));
    assert_eq!(ctrl, prepared_snap);

    // Retry finalize once device approves -> succeeds.
    faulting.deny = DenialPoint::None;
    let fin = finalize_rotation(&mut ctrl, &mut faulting, &kel1, cmd)?;
    assert_eq!(fin.active_generation, 1);
    Ok(())
}

#[test]
fn tampered_ticket_and_tampered_pending_json_and_wrong_seed_resume_fail_closed() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(60)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let stream = incepted.inception_frame.as_bytes().to_vec();
    let mut ctrl = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let cmd = cmd_from_byte(61)?;
    let pending = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
    )?;

    let forged = PromotionTicket::new(vec![0x77u8; 32])?;
    assert!(matches!(
        custody.promote_rotation(&PromotionOrder {
            command_id: cmd,
            aid: pending.aid(),
            rotation_said: pending.rotation_said(),
            promotion_ticket: &forged,
        }),
        Err(CustodyError::TicketMismatch)
    ));
    assert!(matches!(
        custody.abandon_rotation(&AbandonOrder {
            command_id: cmd,
            aid: pending.aid(),
            promotion_ticket: &forged,
            justification: AbandonJustification::SupersededInKel {
                committed_event_said: pending.prior_said().clone(),
            },
        }),
        Err(CustodyError::TicketMismatch)
    ));

    let mut json_val: serde_json::Value = serde_json::to_value(&pending)?;
    if let Some(bytes_arr) = json_val["rotation_frame"].as_array_mut() {
        let last_idx = bytes_arr.len() - 1;
        let orig = bytes_arr[last_idx].as_u64().unwrap_or(0);
        bytes_arr[last_idx] = serde_json::Value::from(if orig == u64::from(b'A') {
            u64::from(b'B')
        } else {
            u64::from(b'A')
        });
    }
    assert!(serde_json::from_value::<PendingRotation>(json_val).is_err());

    let cp = custody.checkpoint();
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(62)?, &cp),
        Err(CustodyError::InvalidCheckpoint)
    ));
    Ok(())
}

#[test]
fn finalize_observes_trailing_interactions_and_interact_refuses_prepared_state() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(65)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = incepted.inception_frame.as_bytes().to_vec();
    let mut ctrl = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let cmd = cmd_from_byte(66)?;
    let pending = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
    )?;
    let cp = custody.checkpoint();

    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    let mut peer_custody = SoftwareCustody::resume(seed_from_byte(65)?, &cp)?;
    let mut peer_ctrl = ctrl.clone();
    finalize_rotation(&mut peer_ctrl, &mut peer_custody, &kel1, cmd)?;
    let ixn = interact(&mut peer_ctrl, &peer_custody, &kel1, Vec::new())?;
    stream.extend_from_slice(ixn.interaction_frame.as_bytes());
    let kel2 = verifier().verify_kel_stream(&stream)?;

    let fin = finalize_rotation(&mut ctrl, &mut custody, &kel2, cmd)?;
    assert_eq!(fin.committed_sn, SequenceNo::new(1));
    assert_eq!(fin.active_generation, 1);
    assert_eq!(ctrl.committed_sn(), SequenceNo::new(2));
    assert_eq!(ctrl.latest_said(), &ixn.interaction_said);

    let cmd2 = cmd_from_byte(67)?;
    prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel2,
        &RotationPlan::new(cmd2, KeyAlgorithm::Ed25519),
    )?;
    assert!(matches!(
        interact(&mut ctrl, &custody, &kel2, Vec::new()),
        Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict
        })
    ));
    Ok(())
}

#[test]
fn interact_latches_pending_interaction_and_rotation_carries_reserve_commitments_by_default()
-> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(70)?)?;
    let recovery_key = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(71)?)?;
    let recovery_commit = recovery_key.pre_rotation_commitment()?;
    let icp = incept(
        &custody,
        &InceptionConfig::from_custody(&custody)?
            .with_reserve_next_keys(vec![recovery_commit.clone()], None),
    )?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // M2 + M3: PendingInteraction survives serde + rehydrate_with_pending_interaction across
    // a crash before witness commit, replays idempotently, and blocks conflicting anchors.
    let first = interact(&mut ctrl, &custody, &kel0, Vec::new())?;
    let persisted_ixn = ctrl
        .pending_interaction()
        .ok_or("expected latched pending_interaction")?
        .clone();
    let ixn_json = serde_json::to_string(&persisted_ixn)?;
    let restored_ixn: selo_core::PendingInteraction = serde_json::from_str(&ixn_json)?;
    assert_eq!(restored_ixn, persisted_ixn);
    let mut ctrl = ControllerLedger::rehydrate_with_pending_interaction(
        &kel0,
        None,
        Some(restored_ixn),
        None,
    )?;
    let replay = interact(&mut ctrl, &custody, &kel0, Vec::new())?;
    assert_eq!(first, replay);
    let conflicting_seal = keri_events::Seal::Digest {
        d: icp.inception_said.as_said().clone(),
    };
    assert!(matches!(
        interact(&mut ctrl, &custody, &kel0, vec![conflicting_seal]),
        Err(ControllerError::ConflictingPendingInteraction)
    ));
    // N7: prepare_rotation must also refuse while an uncommitted interaction is pending at the
    // same sequence number, preventing KERI self-equivocation and unreachable dual-pending state.
    assert!(matches!(
        prepare_rotation(
            &mut ctrl,
            &mut custody,
            &kel0,
            &RotationPlan::new(cmd_from_byte(71)?, KeyAlgorithm::Ed25519),
        ),
        Err(ControllerError::ConflictingPendingInteraction)
    ));
    stream.extend_from_slice(first.interaction_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    // Rehydrating once `kel1` already committed the interaction clears the latch cleanly.
    let mut ctrl = ControllerLedger::rehydrate_with_pending_interaction(
        &kel1,
        None,
        Some(persisted_ixn),
        None,
    )?;
    assert_eq!(ctrl.pending_interaction(), None);

    // M4: routine RotationPlan::new carries unexposed recovery_commit automatically!
    let cmd = cmd_from_byte(72)?;
    let pending = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel1,
        &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
    )?;
    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel2 = verifier().verify_kel_stream(&stream)?;
    assert_eq!(kel2.state().next_keys().len(), 2);
    assert!(
        kel2.state()
            .next_keys()
            .iter()
            .any(|d| d.as_matter() == recovery_commit.as_matter()),
        "routine rotation must preserve unexposed reserve recovery commitment by default"
    );
    Ok(())
}
