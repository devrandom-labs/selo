//! Exhaustive boundary and negative guard tests ensuring every security, arithmetic,
//! serialization, and state-machine invariant in `selo-core` fails closed.

use bytes::Bytes;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use cesr::crypto::digest;
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{InceptionBuilder, InteractionBuilder, RotationBuilder, Serialize as _};
use keri_events::{
    Digest, Identifier, KeriEvent, OpaqueSeal, RotationEvent, RotationFields, Seal,
    SigningThreshold, ThresholdForm, Toad, Weight, WeightedThreshold,
};
use selo_core::{
    AbandonOrder, AbandonReceipt, CesrFrame, ControllerError, ControllerLedger, CustodyError,
    CustodyPhase, EventSaid, FrameValidationError, InceptionConfig, KelCommitProof, KeyAlgorithm,
    KeyTransferability, LastPromotedRotation, LedgerPromotionRecord, PendingInteraction,
    PendingRotation, PromotionOrder, PromotionReceipt, PromotionTicket, ReservePolicy,
    RotationCommandId, RotationCustody, RotationLedger, RotationPhase, RotationPlan,
    RotationTransitionError, SecretSeed, SequenceNo, SignStagedOrder, Signer, SoftwareCustody,
    SoftwareKeyPair, StageRotationOrder, StagedKeyMaterial, abandon_orphaned_rotation,
    finalize_rotation, incept, interact, prepare_rotation,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

fn seed_from_byte(tag: u8) -> Result<SecretSeed, CustodyError> {
    let mut raw = [tag; 32];
    raw[0] = tag.wrapping_add(17);
    raw[31] = tag.wrapping_mul(7).wrapping_add(13);
    SecretSeed::from_bytes(&mut raw)
}

fn cmd_from_byte(tag: u8) -> Result<RotationCommandId, RotationTransitionError> {
    let mut raw = [0u8; 16];
    raw[0] = tag;
    raw[11] = tag.wrapping_add(0x61);
    RotationCommandId::new(raw)
}

fn bounded_frame(raw: Vec<u8>) -> Result<CesrFrame, FrameValidationError> {
    CesrFrame::new(Bytes::from(raw))
}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

#[test]
fn observe_kel_enforces_monotonic_non_establishment_advances_and_rejects_stale_or_rotated()
-> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(1)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller.clone();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Idempotent no-op when observed_sn == current_sn.
    ctrl.observe_kel(&kel0)?;
    assert_eq!(ctrl.committed_sn(), SequenceNo::new(0));

    // Advance by one interaction.
    let ixn1 = interact(&mut ctrl, &custody, &kel0, Vec::new())?;
    stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    ctrl.observe_kel(&kel1)?;
    assert_eq!(ctrl.committed_sn(), SequenceNo::new(1));

    // Stale KEL (observed_sn < current_sn) must fail with StaleKelHead.
    assert!(matches!(
        ctrl.observe_kel(&kel0),
        Err(ControllerError::StaleKelHead {
            expected_sn,
            actual_sn
        }) if expected_sn == SequenceNo::new(1) && actual_sn == SequenceNo::new(0)
    ));

    // Unobserved establishment rotation must fail with KelHeadMismatch.
    let mut shadow_ctrl = ctrl.clone();
    let pending = prepare_rotation(
        &mut shadow_ctrl,
        &mut custody,
        &kel1,
        &RotationPlan::new(cmd_from_byte(2)?, KeyAlgorithm::Ed25519),
    )?;
    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel2_rot = verifier().verify_kel_stream(&stream)?;
    assert!(matches!(
        ctrl.observe_kel(&kel2_rot),
        Err(ControllerError::KelHeadMismatch)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn observe_kel_and_idle_finalize_reject_same_sn_superseded_establishment_said() -> TestOutcome {
    let mut custody_a = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(3)?)?;
    let mut custody_b = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(3)?)?;
    let icp = incept(&custody_a, &InceptionConfig::from_custody(&custody_a)?)?;
    let base_stream = icp.inception_frame.as_bytes().to_vec();
    let kel0 = verifier().verify_kel_stream(&base_stream)?;

    // Branch A: finalize rotation `rot_a` at sn=1.
    let mut ctrl_a = icp.controller.clone();
    let cmd_a = cmd_from_byte(4)?;
    let pending_a = prepare_rotation(
        &mut ctrl_a,
        &mut custody_a,
        &kel0,
        &RotationPlan::new(cmd_a, KeyAlgorithm::Ed25519),
    )?;
    let mut stream_a = base_stream.clone();
    stream_a.extend_from_slice(pending_a.rotation_frame().as_bytes());
    let kel_a = verifier().verify_kel_stream(&stream_a)?;
    finalize_rotation(&mut ctrl_a, &mut custody_a, &kel_a, cmd_a)?;

    // Branch B: distinct rotation `rot_b` at the SAME sn=1 (different algorithm -> different SAID).
    let mut ctrl_b = icp.controller;
    let pending_b = prepare_rotation(
        &mut ctrl_b,
        &mut custody_b,
        &kel0,
        &RotationPlan::new(cmd_from_byte(5)?, KeyAlgorithm::Secp256r1),
    )?;
    let mut stream_b = base_stream;
    stream_b.extend_from_slice(pending_b.rotation_frame().as_bytes());
    let kel_b = verifier().verify_kel_stream(&stream_b)?;

    // `ctrl_a` has `last_est_sn == 1` matching `kel_b.last_establishment().sn == 1`,
    // but `last_est_said` differs -> `observe_kel`, Idle `finalize_rotation`, AND post-restart
    // `rehydrate` against competing `kel_b` all fail closed.
    let obs_res = ctrl_a.observe_kel(&kel_b);
    assert!(matches!(obs_res, Err(ControllerError::KelHeadMismatch)));
    let fin_res = finalize_rotation(&mut ctrl_a, &mut custody_a, &kel_b, cmd_a);
    assert!(matches!(
        fin_res,
        Err(ControllerError::Transition {
            source: RotationTransitionError::KelNotCommitted
        })
    ));
    let lp_a = ctrl_a.last_promoted().cloned().ok_or("missing lp_a")?;
    let lp_json = serde_json::to_string(&lp_a)?;
    let lp_reloaded: LastPromotedRotation = serde_json::from_str(&lp_json)?;
    assert_eq!(lp_reloaded, lp_a);
    assert!(matches!(
        ControllerLedger::rehydrate(&kel_b, None, Some(lp_reloaded)),
        Err(ControllerError::InvalidRehydrationState)
    ));
    Ok(())
}

#[test]
fn finalize_rejects_superseded_or_stale_kel_and_rehydrate_validates_last_promoted() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(5)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller.clone();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Rotation 1.
    let cmd1 = cmd_from_byte(6)?;
    let pending1 = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(cmd1, KeyAlgorithm::Ed25519),
    )?;
    let pre_fin1_ctrl = ctrl.clone();
    let pre_fin1_cp = custody.checkpoint();
    stream.extend_from_slice(pending1.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    finalize_rotation(&mut ctrl, &mut custody, &kel1, cmd1)?;

    // Rotation 2 (now active establishment is sn=2, superseding sn=1 as latest est).
    let cmd2 = cmd_from_byte(7)?;
    let pending2 = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel1,
        &RotationPlan::new(cmd2, KeyAlgorithm::Ed25519),
    )?;
    stream.extend_from_slice(pending2.rotation_frame().as_bytes());
    let kel2 = verifier().verify_kel_stream(&stream)?;
    finalize_rotation(&mut ctrl, &mut custody, &kel2, cmd2)?;

    let lp = ctrl
        .last_promoted()
        .cloned()
        .ok_or("missing last_promoted")?;
    assert_eq!(lp.command_id(), cmd2);
    assert_eq!(lp.promoted_generation(), 2);
    assert_eq!(lp.committed_sn(), SequenceNo::new(2));
    assert_eq!(lp.rotation_said(), pending2.rotation_said());

    // Idle finalize replay with stale kel1 (sn=1 < promoted.committed_sn=2) fails closed.
    let stale_fin = finalize_rotation(&mut ctrl, &mut custody, &kel1, cmd2);
    assert!(matches!(
        stale_fin,
        Err(ControllerError::Transition {
            source: RotationTransitionError::KelNotCommitted
        })
    ));

    // Attempting to finalize pending1 (sn=1) against kel2 (latest est is sn=2!) fails closed.
    let mut stale_ctrl = pre_fin1_ctrl;
    let mut stale_custody = SoftwareCustody::resume(seed_from_byte(5)?, &pre_fin1_cp)?;
    let superseded_fin = finalize_rotation(&mut stale_ctrl, &mut stale_custody, &kel2, cmd1);
    assert!(matches!(
        superseded_fin,
        Err(ControllerError::RotationNotCommitted)
    ));

    // Rehydrate rejects LastPromotedRotation pointing to an ixn/non-rotation sn.
    let ixn3 = interact(&mut ctrl, &custody, &kel2, Vec::new())?;
    stream.extend_from_slice(ixn3.interaction_frame.as_bytes());
    let kel3 = verifier().verify_kel_stream(&stream)?;
    let bogus_lp = LastPromotedRotation::new(
        cmd_from_byte(8)?,
        2,
        SequenceNo::new(3),
        ixn3.interaction_said,
    );
    assert!(matches!(
        ControllerLedger::rehydrate(&kel3, None, Some(bogus_lp)),
        Err(ControllerError::InvalidRehydrationState)
    ));

    let mut rehyd = ControllerLedger::rehydrate(&kel3, None, Some(lp))?;
    let fin_replay = finalize_rotation(&mut rehyd, &mut custody, &kel3, cmd2)?;
    assert_eq!(fin_replay.receipt, PromotionReceipt::AlreadyPromoted);
    assert_eq!(fin_replay.active_generation, 2);

    assert_rehydrate_prepared_and_wrong_generation(&kel2, cmd1, &pending1, pending2)
}

fn assert_rehydrate_prepared_and_wrong_generation(
    kel2: &selo_verify::VerifiedKel,
    cmd1: RotationCommandId,
    pending1: &PendingRotation,
    pending2: PendingRotation,
) -> TestOutcome {
    let wrong_gen_lp = LastPromotedRotation::new(
        cmd1,
        2,
        SequenceNo::new(1),
        pending1.rotation_said().clone(),
    );
    assert!(matches!(
        ControllerLedger::rehydrate(kel2, None, Some(wrong_gen_lp)),
        Err(ControllerError::InvalidRehydrationState)
    ));
    let rehyd_prep_sn2 = ControllerLedger::rehydrate(
        kel2,
        Some(pending2),
        Some(LastPromotedRotation::new(
            cmd1,
            1,
            SequenceNo::new(1),
            pending1.rotation_said().clone(),
        )),
    )?;
    assert_eq!(rehyd_prep_sn2.active_generation(), 1);
    assert_eq!(rehyd_prep_sn2.committed_sn(), SequenceNo::new(1));
    Ok(())
}

#[test]
fn interact_and_prepare_validate_active_signer_key_and_kel_head() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(12)?)?;
    let other_signer = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(13)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller.clone();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Wrong signer key rejected by interact.
    assert!(matches!(
        interact(&mut ctrl, &other_signer, &kel0, Vec::new()),
        Err(ControllerError::SignerKeyNotActive)
    ));

    // Advance KEL to sn=1 without observing on ctrl -> interact and prepare reject stale head.
    let ixn1 = interact(&mut ctrl, &custody, &kel0, Vec::new())?;
    stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    assert!(matches!(
        interact(&mut ctrl, &custody, &kel1, Vec::new()),
        Err(ControllerError::StaleKelHead {
            expected_sn,
            actual_sn
        }) if expected_sn == SequenceNo::new(0) && actual_sn == SequenceNo::new(1)
    ));
    assert!(matches!(
        prepare_rotation(
            &mut ctrl,
            &mut custody,
            &kel1,
            &RotationPlan::new(cmd_from_byte(14)?, KeyAlgorithm::Ed25519)
        ),
        Err(ControllerError::StaleKelHead {
            expected_sn,
            actual_sn
        }) if expected_sn == SequenceNo::new(0) && actual_sn == SequenceNo::new(1)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn indexed_sig_codes_and_with_initial_keys_and_debug_work() -> TestOutcome {
    let kp_ed = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(20)?)?;
    let kp_p256 = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(21)?)?;
    assert!(format!("{kp_ed:?}").contains("SoftwareKeyPair"));
    assert!(format!("{kp_ed:?}").contains(&kp_ed.verifying_key().to_qb64()));

    assert_eq!(
        kp_ed.sign_indexed(b"m", 0, Some(0))?.code(),
        IndexedSigCode::Ed25519
    );
    assert_eq!(
        kp_ed.sign_indexed(b"m", 63, Some(63))?.code(),
        IndexedSigCode::Ed25519
    );
    assert_eq!(
        kp_ed.sign_indexed(b"m", 64, Some(64))?.code(),
        IndexedSigCode::Ed25519Big
    );
    assert_eq!(
        kp_ed.sign_indexed(b"m", 0, Some(1))?.code(),
        IndexedSigCode::Ed25519Big
    );
    assert_eq!(
        kp_p256.sign_indexed(b"m", 63, Some(63))?.code(),
        IndexedSigCode::ECDSA256r1
    );
    assert_eq!(
        kp_p256.sign_indexed(b"m", 64, Some(64))?.code(),
        IndexedSigCode::ECDSA256r1Big
    );

    let active_ok = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(22)?)?;
    let next_ok = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(23)?)?;
    let c_init = SoftwareCustody::with_initial_keys(active_ok, next_ok, seed_from_byte(24)?)?;
    assert!(format!("{c_init:?}").contains("SoftwareCustody"));
    assert_eq!(c_init.active_generation(), 0);

    let active_ok2 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(22)?)?;
    let next_bad = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(25)?,
    )?;
    assert!(matches!(
        SoftwareCustody::with_initial_keys(active_ok2, next_bad, seed_from_byte(24)?),
        Err(CustodyError::NonTransferableKey)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn custody_domain_tags_ticket_binding_and_recovery_checkpoint_resume() -> TestOutcome {
    let mut c_ed = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(26)?)?;
    let mut c_r1 = SoftwareCustody::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(26)?)?;
    let icp_ed = incept(&c_ed, &InceptionConfig::from_custody(&c_ed)?)?;
    let icp_r1 = incept(&c_r1, &InceptionConfig::from_custody(&c_r1)?)?;
    let cmd = cmd_from_byte(27)?;
    let st_ed = c_ed.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp_ed.aid,
        prior_said: &icp_ed.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let st_r1_same_aid = c_r1.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp_ed.aid,
        prior_said: &icp_ed.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Secp256r1,
    })?;
    assert_ne!(
        st_ed.promotion_ticket().as_bytes(),
        st_r1_same_aid.promotion_ticket().as_bytes()
    );
    assert_eq!(st_ed.promotion_ticket().as_bytes().len(), 32);

    let mut c_ed2 = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(26)?)?;
    let st_ed_other_aid = c_ed2.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp_r1.aid,
        prior_said: &icp_ed.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    assert_ne!(
        st_ed.promotion_ticket().as_bytes(),
        st_ed_other_aid.promotion_ticket().as_bytes()
    );

    let base_for_rec = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(28)?)?;
    let mut cp_json = serde_json::to_value(base_for_rec.checkpoint())?;
    cp_json["active_algorithm"] = serde_json::Value::Null;
    cp_json["active_verifying_key_qb64"] = serde_json::Value::Null;
    let rec_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(cp_json)?;
    let resumed_rec = SoftwareCustody::resume(seed_from_byte(28)?, &rec_cp)?;
    assert!(matches!(
        resumed_rec.current_verifying_key(),
        Err(CustodyError::ActiveKeyUnavailable)
    ));
    Ok(())
}

#[test]
fn sign_staged_rotation_rejects_order_mismatches() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(40)?)?;
    let other_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(41)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let other_icp = incept(
        &other_custody,
        &InceptionConfig::from_custody(&other_custody)?,
    )?;

    let cmd = cmd_from_byte(42)?;
    let staged = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let valid_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![staged.next_key_commitment().clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;

    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd_from_byte(43)?,
            aid: &icp.aid,
            rotation_said: &EventSaid::new(valid_rot.said().clone()),
            payload: valid_rot.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::CommandMismatch)
    ));
    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd,
            aid: &other_icp.aid,
            rotation_said: &EventSaid::new(valid_rot.said().clone()),
            payload: valid_rot.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::AidMismatch)
    ));
    let wrong_ticket = PromotionTicket::new(vec![9u8; 32])?;
    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd,
            aid: &icp.aid,
            rotation_said: &EventSaid::new(valid_rot.said().clone()),
            payload: valid_rot.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: &wrong_ticket,
        }),
        Err(CustodyError::TicketMismatch)
    ));
    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd,
            aid: &icp.aid,
            rotation_said: &other_icp.inception_said,
            payload: valid_rot.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::PayloadKeyMismatch)
    ));
    Ok(())
}

#[test]
fn sign_staged_rotation_rejects_body_prefix_prior_and_sn_mismatches() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(48)?)?;
    let other_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(49)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let other_icp = incept(
        &other_custody,
        &InceptionConfig::from_custody(&other_custody)?,
    )?;
    let cmd = cmd_from_byte(42)?;
    let staged = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;

    let bad_prefix = RotationBuilder::new()
        .prefix(other_icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let bad_prior = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(other_icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let bad_sn = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(2)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    for bad in [bad_prefix, bad_prior, bad_sn] {
        assert!(matches!(
            custody.sign_staged_rotation(&SignStagedOrder {
                command_id: cmd,
                aid: &icp.aid,
                rotation_said: &EventSaid::new(bad.said().clone()),
                payload: bad.as_bytes(),
                index: 0,
                ondex: 0,
                promotion_ticket: staged.promotion_ticket(),
            }),
            Err(CustodyError::PayloadKeyMismatch)
        ));
    }
    Ok(())
}

#[test]
fn pending_rotation_rejects_weak_and_empty_next_keys() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(45)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let cmd = cmd_from_byte(47)?;
    let ticket = PromotionTicket::new(vec![1u8; 32])?;
    let foreign_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(44)?)?;

    let weak_d = Digest::from_matter(digest(
        DigestCode::Blake3_256,
        &foreign_kp.verifying_key().to_qb64b(),
    )?);
    let weak_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![foreign_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![weak_d])
        .build()?;
    let weak_sig = foreign_kp.sign_indexed(weak_rot.as_bytes(), 0, Some(0))?;
    let weak_frame = bounded_frame(weak_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&weak_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, weak_frame, ticket.clone()),
        Err(FrameValidationError::WeakPreRotationDigest)
    ));

    let empty_n_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![foreign_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .build()?;
    let empty_sig = foreign_kp.sign_indexed(empty_n_rot.as_bytes(), 0, Some(0))?;
    let empty_frame = bounded_frame(empty_n_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&empty_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, empty_frame, ticket),
        Err(FrameValidationError::MissingPreRotationCommitments)
    ));
    Ok(())
}

#[test]
fn sign_staged_promote_and_abandon_enforce_commitments_and_aid_binding() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(45)?)?;
    let other_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(46)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let other_icp = incept(
        &other_custody,
        &InceptionConfig::from_custody(&other_custody)?,
    )?;
    let cmd = cmd_from_byte(47)?;
    let staged = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;

    let foreign_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(44)?)?;
    let missing_staged = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![foreign_kp.pre_rotation_commitment()?])
        .build()?;
    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd,
            aid: &icp.aid,
            rotation_said: &EventSaid::new(missing_staged.said().clone()),
            payload: missing_staged.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::PayloadCommitmentMismatch)
    ));

    let valid_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let _ = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(valid_rot.said().clone()),
        payload: valid_rot.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged.promotion_ticket(),
    })?;
    assert!(matches!(
        custody.promote_rotation(&PromotionOrder {
            command_id: cmd,
            aid: &other_icp.aid,
            rotation_said: &EventSaid::new(valid_rot.said().clone()),
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::AidMismatch)
    ));
    assert!(matches!(
        custody.abandon_rotation(&AbandonOrder {
            command_id: cmd,
            aid: &other_icp.aid,
            promotion_ticket: staged.promotion_ticket(),
            justification: selo_core::AbandonJustification::SupersededInKel {
                committed_event_said: other_icp.inception_said.clone(),
            },
        }),
        Err(CustodyError::AidMismatch)
    ));
    Ok(())
}

#[test]
fn custody_generation_overflow_boundaries_are_exact() -> TestOutcome {
    let max_ok = u64::MAX - 2;
    let first_overflow = u64::MAX - 1;
    let cmd = cmd_from_byte(50)?;
    let cmd2 = cmd_from_byte(51)?;

    let next_ok = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(52)?)?;
    let mut cust_at_max = SoftwareCustody::for_recovery(max_ok, next_ok, seed_from_byte(53)?)?;
    let icp_dummy = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(54)?)?;
    let icp = incept(&icp_dummy, &InceptionConfig::from_custody(&icp_dummy)?)?;
    let staged_max = cust_at_max.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let rot_at_max = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged_max.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged_max.next_key_commitment().clone()])
        .build()?;
    let _ = cust_at_max.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot_at_max.said().clone()),
        payload: rot_at_max.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged_max.promotion_ticket(),
    })?;
    let staged_cp_at_max = serde_json::to_value(cust_at_max.checkpoint())?;
    let promoted = cust_at_max.promote_rotation(&PromotionOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot_at_max.said().clone()),
        promotion_ticket: staged_max.promotion_ticket(),
    })?;
    assert_eq!(promoted, PromotionReceipt::Promoted);
    assert_eq!(cust_at_max.active_generation(), first_overflow);
    assert!(matches!(
        cust_at_max.stage_rotation(&StageRotationOrder {
            command_id: cmd2,
            aid: &icp.aid,
            prior_said: &EventSaid::new(rot_at_max.said().clone()),
            next_sn: SequenceNo::new(2),
            next_key_algorithm: KeyAlgorithm::Ed25519,
        }),
        Err(CustodyError::GenerationOverflow)
    ));
    let mut overflow_staged_cp = serde_json::to_value(cust_at_max.checkpoint())?;
    overflow_staged_cp["active_algorithm"] = serde_json::Value::Null;
    overflow_staged_cp["active_verifying_key_qb64"] = serde_json::Value::Null;
    overflow_staged_cp["staged"] = staged_cp_at_max["staged"].clone();
    let bad_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(overflow_staged_cp)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(53)?, &bad_cp),
        Err(CustodyError::InvalidCheckpoint | CustodyError::GenerationOverflow)
    ));

    let next_over = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(55)?)?;
    assert!(matches!(
        SoftwareCustody::for_recovery(first_overflow, next_over, seed_from_byte(56)?),
        Err(CustodyError::GenerationOverflow)
    ));
    Ok(())
}

#[test]
fn resume_staged_slot_succeeds_at_exact_max_preparable_generation() -> TestOutcome {
    let max_ok = u64::MAX - 2;
    let cmd_pre = cmd_from_byte(59)?;
    let cmd_at_max = cmd_from_byte(60)?;
    let icp_dummy = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(54)?)?;
    let icp = incept(&icp_dummy, &InceptionConfig::from_custody(&icp_dummy)?)?;

    let next_before_max = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(59)?)?;
    let mut cust = SoftwareCustody::for_recovery(max_ok - 1, next_before_max, seed_from_byte(53)?)?;
    let st_pre = cust.stage_rotation(&StageRotationOrder {
        command_id: cmd_pre,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let rot_pre = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![st_pre.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![st_pre.next_key_commitment().clone()])
        .build()?;
    let _ = cust.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd_pre,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot_pre.said().clone()),
        payload: rot_pre.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: st_pre.promotion_ticket(),
    })?;
    cust.promote_rotation(&PromotionOrder {
        command_id: cmd_pre,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot_pre.said().clone()),
        promotion_ticket: st_pre.promotion_ticket(),
    })?;
    let _ = cust.stage_rotation(&StageRotationOrder {
        command_id: cmd_at_max,
        aid: &icp.aid,
        prior_said: &EventSaid::new(rot_pre.said().clone()),
        next_sn: SequenceNo::new(2),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let mut exact_max_staged_cp = serde_json::to_value(cust.checkpoint())?;
    exact_max_staged_cp["active_algorithm"] = serde_json::Value::Null;
    exact_max_staged_cp["active_verifying_key_qb64"] = serde_json::Value::Null;
    let exact_max_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(exact_max_staged_cp)?;
    assert_eq!(
        SoftwareCustody::resume(seed_from_byte(53)?, &exact_max_cp)?.active_generation(),
        max_ok
    );
    Ok(())
}

#[test]
fn rotation_ledger_overflow_boundaries_are_exact() -> TestOutcome {
    let max_ok = u64::MAX - 2;
    let first_overflow = u64::MAX - 1;
    let cmd = cmd_from_byte(57)?;

    assert!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: max_ok,
                committed_sn: SequenceNo::new(0),
                command_id: cmd,
                next_sn: SequenceNo::new(1),
            },
            None,
            None,
        )
        .is_ok()
    );
    assert!(matches!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: first_overflow,
                committed_sn: SequenceNo::new(0),
                command_id: cmd,
                next_sn: SequenceNo::new(1),
            },
            None,
            None,
        ),
        Err(RotationTransitionError::InvalidLedgerInvariant)
    ));

    let mut idle_at_max = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation: max_ok,
            committed_sn: SequenceNo::new(0),
        },
        None,
        None,
    )?;
    let prep_max = idle_at_max.prepare(cmd, SequenceNo::new(1));
    assert!(prep_max.is_ok());

    let mut idle_at_overflow = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation: first_overflow,
            committed_sn: SequenceNo::new(0),
        },
        None,
        None,
    )?;
    let prep_over = idle_at_overflow.prepare(cmd, SequenceNo::new(1));
    assert!(matches!(
        prep_over,
        Err(RotationTransitionError::GenerationOverflow)
    ));
    Ok(())
}

#[test]
fn rotation_ledger_from_parts_and_idle_replay_guards_are_exact() -> TestOutcome {
    let cmd = cmd_from_byte(57)?;
    let cmd2 = cmd_from_byte(58)?;
    let cmd3 = cmd_from_byte(59)?;
    let idle_g2 = RotationPhase::Idle {
        active_generation: 2,
        committed_sn: SequenceNo::new(2),
    };
    let valid_idle = RotationLedger::from_parts(
        idle_g2,
        Some(LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(2))),
        Some(cmd3),
    )?;
    let lp_rec = valid_idle.last_promoted().ok_or("missing lp_rec")?;
    assert_eq!(lp_rec.command_id(), cmd);
    assert_eq!(lp_rec.promoted_generation(), 2);
    assert_eq!(lp_rec.committed_sn(), SequenceNo::new(2));
    assert_eq!(valid_idle.last_abandoned(), Some(cmd3));
    for invalid_rec in [
        LedgerPromotionRecord::new(cmd, 0, SequenceNo::new(2)),
        LedgerPromotionRecord::new(cmd, 3, SequenceNo::new(2)),
        LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(0)),
        LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(3)),
    ] {
        assert!(RotationLedger::from_parts(idle_g2, Some(invalid_rec), None).is_err());
    }
    assert!(matches!(
        RotationLedger::from_parts(
            idle_g2,
            Some(LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(2))),
            Some(cmd),
        ),
        Err(RotationTransitionError::InvalidLedgerInvariant)
    ));

    assert!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: 2,
                committed_sn: SequenceNo::new(2),
                command_id: cmd2,
                next_sn: SequenceNo::new(3),
            },
            Some(LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(2))),
            Some(cmd3),
        )
        .is_ok()
    );
    assert!(matches!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: 2,
                committed_sn: SequenceNo::new(2),
                command_id: cmd,
                next_sn: SequenceNo::new(3),
            },
            Some(LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(2))),
            None,
        ),
        Err(RotationTransitionError::InvalidLedgerInvariant)
    ));
    assert!(matches!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: 2,
                committed_sn: SequenceNo::new(2),
                command_id: cmd2,
                next_sn: SequenceNo::new(3),
            },
            None,
            Some(cmd2),
        ),
        Err(RotationTransitionError::InvalidLedgerInvariant)
    ));
    Ok(())
}

#[test]
fn rotation_ledger_finalize_enforces_committed_proof_and_exact_sn() -> TestOutcome {
    let cmd = cmd_from_byte(57)?;
    let cmd2 = cmd_from_byte(58)?;
    let mut prep_ledger = RotationLedger::from_parts(
        RotationPhase::Prepared {
            active_generation: 0,
            committed_sn: SequenceNo::new(0),
            command_id: cmd,
            next_sn: SequenceNo::new(1),
        },
        None,
        None,
    )?;
    let fin_uncommitted =
        prep_ledger.finalize(cmd, SequenceNo::new(1), KelCommitProof::NotCommitted);
    assert_eq!(
        fin_uncommitted,
        Err(RotationTransitionError::KelNotCommitted)
    );
    let fin_wrong_sn = prep_ledger.finalize(cmd, SequenceNo::new(2), KelCommitProof::Committed);
    assert_eq!(fin_wrong_sn, Err(RotationTransitionError::KelNotCommitted));

    let idle_g2 = RotationPhase::Idle {
        active_generation: 2,
        committed_sn: SequenceNo::new(2),
    };
    let mut idle_promoted = RotationLedger::from_parts(
        idle_g2,
        Some(LedgerPromotionRecord::new(cmd, 2, SequenceNo::new(2))),
        None,
    )?;
    assert_eq!(idle_promoted.last_abandoned(), None);
    let idle_uncommitted =
        idle_promoted.finalize(cmd, SequenceNo::new(2), KelCommitProof::NotCommitted);
    assert_eq!(
        idle_uncommitted,
        Err(RotationTransitionError::KelNotCommitted)
    );
    let idle_stale = idle_promoted.finalize(cmd, SequenceNo::new(1), KelCommitProof::Committed);
    assert_eq!(idle_stale, Err(RotationTransitionError::KelNotCommitted));
    let idle_ok = idle_promoted.finalize(cmd, SequenceNo::new(2), KelCommitProof::Committed);
    assert_eq!(idle_ok, Ok(PromotionReceipt::AlreadyPromoted));
    let idle_later = idle_promoted.finalize(cmd, SequenceNo::new(5), KelCommitProof::Committed);
    assert_eq!(idle_later, Ok(PromotionReceipt::AlreadyPromoted));
    let idle_other = idle_promoted.finalize(cmd2, SequenceNo::new(2), KelCommitProof::Committed);
    assert_eq!(idle_other, Err(RotationTransitionError::NoPendingRotation));
    Ok(())
}

#[test]
fn sign_staged_failure_does_not_latch_and_ondex_conflict_is_rejected() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(70)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let cmd = cmd_from_byte(71)?;
    let staged = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let valid_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;

    // Signing with out-of-range ondex=4096 fails in `sign_indexed` and MUST NOT latch `signed_latch`.
    let bad_sign = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(valid_rot.said().clone()),
        payload: valid_rot.as_bytes(),
        index: 0,
        ondex: 4096,
        promotion_ticket: staged.promotion_ticket(),
    });
    assert!(matches!(
        bad_sign,
        Err(CustodyError::SignatureEncoding { .. })
    ));
    let prem_promote = custody.promote_rotation(&PromotionOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(valid_rot.said().clone()),
        promotion_ticket: staged.promotion_ticket(),
    });
    assert!(matches!(prem_promote, Err(CustodyError::RotationNotSigned)));

    // Valid sign latches `(said, payload_blake3_256, index=0, ondex=0)`.
    let _ = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(valid_rot.said().clone()),
        payload: valid_rot.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged.promotion_ticket(),
    })?;

    // Retry with conflicting `ondex=1` MUST fail closed.
    let conflict_ondex = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(valid_rot.said().clone()),
        payload: valid_rot.as_bytes(),
        index: 0,
        ondex: 1,
        promotion_ticket: staged.promotion_ticket(),
    });
    assert!(matches!(
        conflict_ondex,
        Err(CustodyError::ConflictingRotationPayload)
    ));
    Ok(())
}

#[test]
fn pending_rotation_rejects_sn_zero_and_non_transferable_prefix_or_keys() -> TestOutcome {
    let trans_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(75)?)?;
    let nontrans_kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(76)?,
    )?;
    let next_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(77)?)?;
    let icp = incept(
        &trans_kp,
        &InceptionConfig::single_key(next_kp.pre_rotation_commitment()?),
    )?;
    let cmd = cmd_from_byte(78)?;
    let ticket = PromotionTicket::new(vec![0x5Au8; 32])?;

    // 1. Canonical signed `rot` with `sn == 0` must fail closed (`ZeroRotationSequence`).
    let sn_zero_ev = KeriEvent::Rotation(RotationEvent::new(RotationFields {
        prefix: icp.aid.as_identifier().clone(),
        sn: Number::new(0),
        said: icp.inception_said.as_said().clone(),
        prior_event_said: icp.inception_said.as_said().clone(),
        keys: vec![trans_kp.verifying_key()],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![next_kp.pre_rotation_commitment()?],
        next_threshold: SigningThreshold::Simple(1),
        witness_additions: Vec::new(),
        witness_removals: Vec::new(),
        witness_threshold: Toad::from_wire(0),
        anchors: Vec::new(),
        threshold_form: ThresholdForm::default(),
    })?);
    let sn_zero_ser = sn_zero_ev.serialize()?;
    let sn_zero_sig = trans_kp.sign_indexed(sn_zero_ser.as_bytes(), 0, Some(0))?;
    let sn_zero_frame = bounded_frame(sn_zero_ser.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&sn_zero_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, sn_zero_frame, ticket.clone()),
        Err(FrameValidationError::ZeroRotationSequence)
    ));

    // 2. Canonical signed `rot` with non-transferable prefix (`B...`) must fail closed.
    let nt_prefix_rot = RotationBuilder::new()
        .prefix(Identifier::Basic(nontrans_kp.basic_prefix()))
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![trans_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![next_kp.pre_rotation_commitment()?])
        .build()?;
    let nt_prefix_sig = trans_kp.sign_indexed(nt_prefix_rot.as_bytes(), 0, Some(0))?;
    let nt_prefix_frame = bounded_frame(nt_prefix_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&nt_prefix_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, nt_prefix_frame, ticket.clone()),
        Err(FrameValidationError::NonTransferableRotation)
    ));

    // 3. Canonical signed `rot` with non-transferable verifying key in `k` must fail closed.
    let nt_key_rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![nontrans_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![next_kp.pre_rotation_commitment()?])
        .build()?;
    let nt_key_sig = nontrans_kp.sign_indexed(nt_key_rot.as_bytes(), 0, Some(0))?;
    let nt_key_frame = bounded_frame(nt_key_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&nt_key_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, nt_key_frame, ticket),
        Err(FrameValidationError::NonTransferableRotation)
    ));
    Ok(())
}

#[test]
fn prepare_rotation_invalid_plan_and_mismatch_never_wedge_custody() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(80)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller.clone();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Invalid witness threshold in plan must fail BEFORE staging custody.
    let bad_plan = RotationPlan::new(cmd_from_byte(81)?, KeyAlgorithm::Secp256r1)
        .with_witness_changes(Vec::new(), Vec::new(), Some(5));
    let bad_res = prepare_rotation(&mut ctrl, &mut custody, &kel0, &bad_plan);
    assert!(matches!(bad_res, Err(ControllerError::Codec { .. })));
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    assert_eq!(ctrl.pending_rotation(), None);

    // Mismatched custody pre-rotation key must fail BEFORE staging custody.
    let mut wrong_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(82)?)?;
    let mismatch_res = prepare_rotation(
        &mut ctrl,
        &mut wrong_custody,
        &kel0,
        &RotationPlan::new(cmd_from_byte(83)?, KeyAlgorithm::Ed25519),
    );
    assert!(matches!(
        mismatch_res,
        Err(ControllerError::PreRotationCommitmentMismatch)
    ));
    assert_eq!(wrong_custody.phase(), CustodyPhase::Idle);

    // Original custody remains completely un-wedged and can prepare a valid rotation with a fresh cmd.
    let fresh_cmd = cmd_from_byte(84)?;
    let pending = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(fresh_cmd, KeyAlgorithm::Ed25519),
    )?;
    assert_eq!(pending.command_id(), fresh_cmd);
    Ok(())
}

#[test]
fn abandon_orphaned_rotation_recovers_unsigned_staged_custody() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(85)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let stream = icp.inception_frame.as_bytes().to_vec();
    let ctrl = icp.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let unsigned_cmd = cmd_from_byte(84)?;
    let _staged = custody.stage_rotation(&StageRotationOrder {
        command_id: unsigned_cmd,
        aid: ctrl.aid(),
        prior_said: ctrl.latest_said(),
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let unsigned_target = custody
        .staged_abandon_target()
        .ok_or("expected unsigned staged target")?;
    assert_eq!(unsigned_target.command_id(), unsigned_cmd);
    let receipt = abandon_orphaned_rotation(&ctrl, &mut custody, &kel0, &unsigned_target)?;
    assert_eq!(receipt, AbandonReceipt::Abandoned);
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    assert_eq!(custody.staged_abandon_target(), None);
    Ok(())
}

#[test]
fn abandon_orphaned_rotation_refuses_signed_or_committed_kel() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(85)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let stream = icp.inception_frame.as_bytes().to_vec();
    let ctrl = icp.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    let mut transient_ctrl = ctrl.clone();
    let cmd = cmd_from_byte(86)?;
    let pending = prepare_rotation(
        &mut transient_ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
    )?;
    let target = custody
        .staged_abandon_target()
        .ok_or("expected staged target")?;
    assert_eq!(target.command_id(), cmd);
    assert_eq!(target.aid(), ctrl.aid());
    assert_eq!(target.next_sn(), SequenceNo::new(1));

    // Refuses when controller actually has a PendingRotation (must use `abandon_rotation`).
    let pending_ab = abandon_orphaned_rotation(&transient_ctrl, &mut custody, &kel0, &target);
    assert!(matches!(
        pending_ab,
        Err(ControllerError::Transition {
            source: RotationTransitionError::PendingRotationConflict
        })
    ));

    // Refuses abandoning a signed slot when KEL ends at sn=0 (prevents self-equivocation).
    assert!(matches!(
        abandon_orphaned_rotation(&ctrl, &mut custody, &kel0, &target),
        Err(ControllerError::Custody {
            source: CustodyError::SignedRotationCannotBeAbandoned
        })
    ));

    // F2: Refuses abandoning an orphaned signed slot when KEL already committed that exact
    // rotation (must NOT wipe active g + 1 key from custody; caller finalizes instead).
    let mut committed_stream = stream;
    committed_stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&committed_stream)?;
    assert_eq!(target.signed_rotation_said(), Some(pending.rotation_said()));
    assert!(matches!(
        abandon_orphaned_rotation(&ctrl, &mut custody, &kel1, &target),
        Err(ControllerError::RotationAlreadyCommitted)
    ));
    let self_committed_order = selo_core::AbandonOrder {
        command_id: cmd,
        aid: ctrl.aid(),
        promotion_ticket: target.promotion_ticket(),
        justification: selo_core::AbandonJustification::SupersededInKel {
            committed_event_said: pending.rotation_said().clone(),
        },
    };
    assert!(matches!(
        custody.abandon_rotation(&self_committed_order),
        Err(CustodyError::SignedRotationCannotBeAbandoned)
    ));

    // Confirm signed slot still recovers cleanly via finalize_rotation!
    let fin = finalize_rotation(&mut transient_ctrl, &mut custody, &kel1, cmd)?;
    assert_eq!(fin.active_generation, 1);
    let _ = ctrl.latest_said();
    Ok(())
}

#[test]
fn abandon_orphaned_rotation_unsigned_stage_tracks_sn2_after_interaction() -> TestOutcome {
    let mut custody2 = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(88)?)?;
    let icp2 = incept(&custody2, &InceptionConfig::from_custody(&custody2)?)?;
    let mut ctrl2 = icp2.controller;
    let kel2_0 = verifier().verify_kel_stream(icp2.inception_frame.as_bytes())?;
    let ixn1 = interact(&mut ctrl2, &custody2, &kel2_0, Vec::new())?;
    let mut ixn_stream = icp2.inception_frame.as_bytes().to_vec();
    ixn_stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel_ixn = verifier().verify_kel_stream(&ixn_stream)?;
    ctrl2.observe_kel(&kel_ixn)?;
    let cmd_sn2 = cmd_from_byte(87)?;
    let _staged_sn2 = custody2.stage_rotation(&StageRotationOrder {
        command_id: cmd_sn2,
        aid: ctrl2.aid(),
        prior_said: ctrl2.latest_said(),
        next_sn: SequenceNo::new(2),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let target_sn2 = custody2
        .staged_abandon_target()
        .ok_or("expected sn=2 staged target")?;
    assert_eq!(target_sn2.next_sn(), SequenceNo::new(2));
    let receipt = abandon_orphaned_rotation(&ctrl2, &mut custody2, &kel_ixn, &target_sn2)?;
    assert_eq!(receipt, AbandonReceipt::Abandoned);
    Ok(())
}

#[test]
fn checkpoint_resume_validates_promoted_abandoned_and_cross_field_invariants() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(90)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller.clone();
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Complete one rotation so `last_promoted` is populated, then abandon an unsigned staged
    // slot so `last_abandoned` is populated.
    let cmd1 = cmd_from_byte(91)?;
    let p1 = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(cmd1, KeyAlgorithm::Ed25519),
    )?;
    stream.extend_from_slice(p1.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    finalize_rotation(&mut ctrl, &mut custody, &kel1, cmd1)?;

    let cmd2 = cmd_from_byte(92)?;
    let staged2 = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd2,
        aid: ctrl.aid(),
        prior_said: ctrl.latest_said(),
        next_sn: SequenceNo::new(2),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let _ = custody.abandon_rotation(&AbandonOrder {
        command_id: cmd2,
        aid: ctrl.aid(),
        promotion_ticket: staged2.promotion_ticket(),
        justification: selo_core::AbandonJustification::UnsignedStagedSlot,
    })?;

    let valid_cp = custody.checkpoint();
    assert!(SoftwareCustody::resume(seed_from_byte(90)?, &valid_cp).is_ok());
    let valid_cp_val = serde_json::to_value(&valid_cp)?;

    let cmd3 = cmd_from_byte(94)?;
    let _p3 = prepare_rotation(
        &mut ctrl,
        &mut custody,
        &kel1,
        &RotationPlan::new(cmd3, KeyAlgorithm::Ed25519),
    )?;
    assert!(SoftwareCustody::resume(seed_from_byte(90)?, &custody.checkpoint()).is_ok());

    assert_tampered_tickets_fail_closed(&valid_cp_val)?;
    assert_cross_gen_and_command_collisions_fail_closed(&icp.controller, &kel0, cmd1, &valid_cp_val)
}

fn assert_tampered_tickets_fail_closed(valid_cp_val: &serde_json::Value) -> TestOutcome {
    let mut bad_prom = valid_cp_val.clone();
    bad_prom["last_promoted"]["ticket"]["bytes"] = serde_json::json!([1, 2, 3, 4]);
    let bad_prom_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(bad_prom)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &bad_prom_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));

    let mut bad_ab = valid_cp_val.clone();
    bad_ab["last_abandoned"]["ticket"]["bytes"] = serde_json::json!([9, 8, 7, 6]);
    let bad_ab_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(bad_ab)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &bad_ab_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));

    let mut bad_rot_said = valid_cp_val.clone();
    bad_rot_said["last_promoted"]["rotation_said_qb64"] = serde_json::json!("not-a-said");
    let bad_rot_said_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(bad_rot_said)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &bad_rot_said_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));
    Ok(())
}

fn assert_cross_gen_and_command_collisions_fail_closed(
    genesis_ctrl: &ControllerLedger,
    _kel0: &selo_verify::VerifiedKel,
    cmd1: RotationCommandId,
    valid_cp_val: &serde_json::Value,
) -> TestOutcome {
    let mut alt_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(90)?)?;
    let staged1 = alt_custody.stage_rotation(&StageRotationOrder {
        command_id: cmd1,
        aid: genesis_ctrl.aid(),
        prior_said: genesis_ctrl.latest_said(),
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let _ = alt_custody.abandon_rotation(&AbandonOrder {
        command_id: cmd1,
        aid: genesis_ctrl.aid(),
        promotion_ticket: staged1.promotion_ticket(),
        justification: selo_core::AbandonJustification::UnsignedStagedSlot,
    })?;
    let alt_cp_val = serde_json::to_value(alt_custody.checkpoint())?;

    let mut collide_prom_ab = valid_cp_val.clone();
    collide_prom_ab["last_abandoned"] = alt_cp_val["last_abandoned"].clone();
    let collide_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(collide_prom_ab)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &collide_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));

    let mut alt_custody2 = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(90)?)?;
    let cmd_ab0 = cmd_from_byte(93)?;
    let staged_ab0 = alt_custody2.stage_rotation(&StageRotationOrder {
        command_id: cmd_ab0,
        aid: genesis_ctrl.aid(),
        prior_said: genesis_ctrl.latest_said(),
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let _ = alt_custody2.abandon_rotation(&AbandonOrder {
        command_id: cmd_ab0,
        aid: genesis_ctrl.aid(),
        promotion_ticket: staged_ab0.promotion_ticket(),
        justification: selo_core::AbandonJustification::UnsignedStagedSlot,
    })?;
    let ab0_val = serde_json::to_value(alt_custody2.checkpoint())?;
    let mut carry_ab0 = valid_cp_val.clone();
    carry_ab0["last_abandoned"] = ab0_val["last_abandoned"].clone();
    let carry_ab0_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(carry_ab0)?;
    assert!(SoftwareCustody::resume(seed_from_byte(90)?, &carry_ab0_cp).is_ok());

    let mut gen0_with_prom = ab0_val.clone();
    gen0_with_prom["last_promoted"] = valid_cp_val["last_promoted"].clone();
    let gen0_prom_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(gen0_with_prom)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &gen0_prom_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));

    let mut gen0_with_gen1_ab = ab0_val;
    gen0_with_gen1_ab["last_abandoned"] = valid_cp_val["last_abandoned"].clone();
    let gen0_ab_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(gen0_with_gen1_ab)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(90)?, &gen0_ab_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));
    Ok(())
}

#[test]
fn resume_with_external_key_rejects_algorithm_or_verkey_mismatch() -> TestOutcome {
    let ext_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(98)?)?;
    let mut rec = SoftwareCustody::for_recovery(0, ext_kp, seed_from_byte(99)?)?;
    let mid_cp_val = serde_json::to_value(rec.checkpoint())?;

    // Mid-recovery (`RecoveryPending`): tampered `next_algorithm` (with matching verkey) fails closed.
    let mut bad_next_algo = mid_cp_val.clone();
    bad_next_algo["next_algorithm"] = serde_json::json!("Secp256r1");
    let bad_next_algo_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(bad_next_algo)?;
    let ext_reload1 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(98)?)?;
    assert!(matches!(
        SoftwareCustody::resume_with_external_key(
            seed_from_byte(99)?,
            ext_reload1,
            &bad_next_algo_cp
        ),
        Err(CustodyError::InvalidCheckpoint)
    ));

    // Mid-recovery: wrong external key (same algorithm, different verkey) fails closed.
    let mid_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(mid_cp_val)?;
    let wrong_ext = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(94)?)?;
    assert!(matches!(
        SoftwareCustody::resume_with_external_key(seed_from_byte(99)?, wrong_ext, &mid_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));

    // Promote once so `ext_kp` moves into `active`, then test post-recovery `active_algorithm` + `verkey` guards.
    let seed_icp = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(93)?)?;
    let icp = incept(
        &seed_icp,
        &InceptionConfig::single_key(rec.next_key_commitment()?),
    )?;
    let cmd = cmd_from_byte(99)?;
    let staged = rec.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let rot = RotationBuilder::new()
        .prefix(icp.aid.as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let _ = rec.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot.said().clone()),
        payload: rot.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged.promotion_ticket(),
    })?;
    let _ = rec.promote_rotation(&PromotionOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &EventSaid::new(rot.said().clone()),
        promotion_ticket: staged.promotion_ticket(),
    })?;

    let post_cp_val = serde_json::to_value(rec.checkpoint())?;
    let mut bad_active_algo = post_cp_val.clone();
    bad_active_algo["active_algorithm"] = serde_json::json!("Secp256r1");
    let bad_active_algo_cp: selo_core::SoftwareCustodyCheckpoint =
        serde_json::from_value(bad_active_algo)?;
    let ext_reload2 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(98)?)?;
    assert!(matches!(
        SoftwareCustody::resume_with_external_key(
            seed_from_byte(99)?,
            ext_reload2,
            &bad_active_algo_cp
        ),
        Err(CustodyError::InvalidCheckpoint)
    ));

    let post_cp: selo_core::SoftwareCustodyCheckpoint = serde_json::from_value(post_cp_val)?;
    let wrong_active_ext = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(94)?)?;
    assert!(matches!(
        SoftwareCustody::resume_with_external_key(seed_from_byte(99)?, wrong_active_ext, &post_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));
    Ok(())
}

#[test]
fn interact_rejects_unsatisfied_multisig_threshold() -> TestOutcome {
    let kp1 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(95)?)?;
    let kp2 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(96)?)?;
    let next = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(97)?)?;
    let icp_ser = InceptionBuilder::new()
        .keys(vec![kp1.verifying_key(), kp2.verifying_key()])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![next.pre_rotation_commitment()?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let first_sig = kp1.sign_indexed(icp_ser.as_bytes(), 0, Some(0))?;
    let second_sig = kp2.sign_indexed(icp_ser.as_bytes(), 1, Some(1))?;
    let sig_group = ControllerIdxSigs::from_indexed_signatures(&[first_sig, second_sig])?;
    let frame = icp_ser.frame_v1(&sig_group, None)?;
    let kel = verifier().verify_kel_stream(&frame)?;
    let mut ctrl = ControllerLedger::rehydrate(&kel, None, None)?;

    let res = interact(&mut ctrl, &kp1, &kel, Vec::new());
    assert!(matches!(
        res,
        Err(ControllerError::SigningThresholdUnsatisfied)
    ));
    Ok(())
}

#[test]
fn rehydrate_with_pending_interaction_preserves_uncommitted_and_checks_both_bounds() -> TestOutcome
{
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(103)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let kel0 = verifier().verify_kel_stream(icp.inception_frame.as_bytes())?;
    let mut ctrl0 = icp.controller;
    let first_seal = Seal::Opaque(OpaqueSeal::verbatim(r#"{"ixn":1}"#.to_owned()));
    let _anchored1 = interact(&mut ctrl0, &custody, &kel0, vec![first_seal.clone()])?;
    let pending1 = ctrl0
        .pending_interaction()
        .cloned()
        .ok_or("expected latched pending interaction")?;
    assert_eq!(pending1.anchors(), core::slice::from_ref(&first_seal));

    let rehydrated = ControllerLedger::rehydrate_with_pending_interaction(
        &kel0,
        None,
        Some(pending1.clone()),
        None,
    )?;
    assert_eq!(rehydrated.pending_interaction(), Some(&pending1));

    // Branch 1 (`pending.sn() != expected_sn` while `pending.prior_said() == latest_said`):
    let gap_ixn = InteractionBuilder::new()
        .prefix(rehydrated.aid().as_identifier().clone())
        .prior_event_said(icp.inception_said.as_said().clone())
        .sn(3)
        .build()?;
    let gap_sig = custody.sign_indexed(gap_ixn.as_bytes(), 0, Some(0))?;
    let gap_sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&gap_sig))?;
    let gap_frame = bounded_frame(gap_ixn.frame_v1(&gap_sigs, None)?)?;
    let gap_pending: PendingInteraction =
        serde_json::from_value(serde_json::json!({ "interaction_frame": gap_frame }))?;
    assert!(matches!(
        ControllerLedger::rehydrate_with_pending_interaction(&kel0, None, Some(gap_pending), None),
        Err(ControllerError::InvalidRehydrationState)
    ));

    // Branch 2 (`pending.sn() == expected_sn` while `pending.prior_said() != latest_said`):
    let mut stream_a = icp.inception_frame.as_bytes().to_vec();
    stream_a.extend_from_slice(pending1.interaction_frame().as_bytes());
    let kel1_a = verifier().verify_kel_stream(&stream_a)?;
    let mut ctrl1_a = ControllerLedger::rehydrate(&kel1_a, None, None)?;
    let _anchored2_a = interact(&mut ctrl1_a, &custody, &kel1_a, Vec::new())?;
    let pending2_a = ctrl1_a
        .pending_interaction()
        .cloned()
        .ok_or("expected sn=2 pending interaction")?;

    let mut ctrl0_b = ControllerLedger::rehydrate(&kel0, None, None)?;
    let alt_seal = Seal::Opaque(OpaqueSeal::verbatim(r#"{"alt":1}"#.to_owned()));
    let anchored1_b = interact(&mut ctrl0_b, &custody, &kel0, vec![alt_seal])?;
    let mut stream_b = icp.inception_frame.as_bytes().to_vec();
    stream_b.extend_from_slice(anchored1_b.interaction_frame.as_bytes());
    let kel1_b = verifier().verify_kel_stream(&stream_b)?;
    assert!(matches!(
        ControllerLedger::rehydrate_with_pending_interaction(&kel1_b, None, Some(pending2_a), None),
        Err(ControllerError::InvalidRehydrationState)
    ));
    Ok(())
}

#[test]
fn abandon_orphaned_rotation_distinguishes_interaction_from_superseding_rotation() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(104)?)?;
    let signer_copy = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(104)?)?;
    let reserve_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(105)?)?;
    let cfg = InceptionConfig::from_custody(&custody)?
        .with_reserve_next_keys(vec![reserve_kp.pre_rotation_commitment()?], None);
    let icp = incept(&custody, &cfg)?;
    let kel0 = verifier().verify_kel_stream(icp.inception_frame.as_bytes())?;
    let ctrl = icp.controller;

    let mut transient_ctrl = ctrl.clone();
    let orphaned_cmd = cmd_from_byte(106)?;
    let _pending = prepare_rotation(
        &mut transient_ctrl,
        &mut custody,
        &kel0,
        &RotationPlan::new(orphaned_cmd, KeyAlgorithm::Ed25519),
    )?;
    let target = custody
        .staged_abandon_target()
        .ok_or("expected orphaned signed target")?;

    // Interaction committed at sn=1 (`last_establishment().sn == 0 < target.next_sn()`): refused!
    let mut ixn_ctrl = ctrl.clone();
    let ixn1 = interact(&mut ixn_ctrl, &signer_copy, &kel0, Vec::new())?;
    let mut ixn_stream = icp.inception_frame.as_bytes().to_vec();
    ixn_stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel_ixn1 = verifier().verify_kel_stream(&ixn_stream)?;
    assert!(matches!(
        abandon_orphaned_rotation(&ctrl, &mut custody, &kel_ixn1, &target),
        Err(ControllerError::RotationAlreadyCommitted)
    ));
    assert_eq!(
        custody.phase(),
        CustodyPhase::Staged {
            command_id: orphaned_cmd,
            next_sn: SequenceNo::new(1),
        }
    );

    // Superseding rotation committed at sn=1 (`last_establishment().sn == 1 >= target.next_sn()`): abandoned!
    let mut rec_custody = SoftwareCustody::for_recovery(0, reserve_kp, seed_from_byte(107)?)?;
    let mut rec_ctrl = ctrl.clone();
    let sup_rot = prepare_rotation(
        &mut rec_ctrl,
        &mut rec_custody,
        &kel0,
        &RotationPlan::new(cmd_from_byte(108)?, KeyAlgorithm::Ed25519),
    )?;
    let mut sup_stream = icp.inception_frame.as_bytes().to_vec();
    sup_stream.extend_from_slice(sup_rot.rotation_frame().as_bytes());
    let kel_sup1 = verifier().verify_kel_stream(&sup_stream)?;
    let receipt = abandon_orphaned_rotation(&ctrl, &mut custody, &kel_sup1, &target)?;
    assert_eq!(receipt, AbandonReceipt::Abandoned);
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    Ok(())
}

struct WeakCommitmentMockCustody {
    active_kp: SoftwareKeyPair,
    weak_next: Digest<'static>,
    stage_invocations: usize,
}

impl Signer for WeakCommitmentMockCustody {
    type Error = CustodyError;

    fn current_verifying_key(&self) -> Result<keri_events::VerifyingKey<'static>, Self::Error> {
        self.active_kp.current_verifying_key()
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<cesr::core::primitives::Siger<'static>, Self::Error> {
        self.active_kp.sign_indexed(payload, index, ondex)
    }

    fn sign_unindexed(
        &self,
        payload: &[u8],
    ) -> Result<cesr::core::primitives::Cigar<'static>, Self::Error> {
        self.active_kp.sign_unindexed(payload)
    }
}

impl RotationCustody for WeakCommitmentMockCustody {
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error> {
        Ok(self.weak_next.clone())
    }

    fn stage_rotation(
        &mut self,
        _order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error> {
        self.stage_invocations += 1;
        Err(CustodyError::WeakPreRotationDigest)
    }

    fn sign_staged_rotation(
        &mut self,
        _order: &SignStagedOrder<'_>,
    ) -> Result<cesr::core::primitives::Siger<'static>, Self::Error> {
        Err(CustodyError::RotationNotSigned)
    }

    fn promote_rotation(
        &mut self,
        _order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error> {
        Err(CustodyError::RotationNotSigned)
    }

    fn abandon_rotation(
        &mut self,
        _order: &AbandonOrder<'_>,
    ) -> Result<AbandonReceipt, Self::Error> {
        Err(CustodyError::RotationNotSigned)
    }
}

#[test]
fn prepare_rotation_preview_reserves_enforces_exact_weighted_arity_and_pre_stage_weak_digest()
-> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(109)?)?;
    let res_a = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(110)?)?;
    let res_b = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(111)?)?;
    // Place `custody.next_key_commitment()` at index 1 between two unexposed reserves so
    // `CarryUnexposed` must drop index 1 and carry exact 2 reserves (`1 + 2 = 3` next keys).
    let cfg = InceptionConfig::single_key(res_a.pre_rotation_commitment()?).with_reserve_next_keys(
        vec![
            custody.next_key_commitment()?,
            res_b.pre_rotation_commitment()?,
        ],
        Some(SigningThreshold::Simple(1)),
    );
    let icp = incept(&custody, &cfg)?;
    let kel0 = verifier().verify_kel_stream(icp.inception_frame.as_bytes())?;
    let mut ctrl = icp.controller;

    let half = Weight::new(1, 2)?;
    let exact_three_clause = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![
        vec![half, half, half],
    ])?);
    let plan = RotationPlan::new(cmd_from_byte(112)?, KeyAlgorithm::Ed25519)
        .with_reserve_policy(ReservePolicy::CarryUnexposed, Some(exact_three_clause));
    let pending = prepare_rotation(&mut ctrl, &mut custody, &kel0, &plan)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    assert_eq!(kel1.state().next_keys().len(), 3);

    // Also verify a weak `Blake3_256` commitment matching `n[0]` fails in `resolve_preview_reserves`
    // BEFORE `stage_rotation` is ever invoked on `RotationCustody`.
    let active_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(113)?)?;
    let weak_next = Digest::from_matter(digest(
        DigestCode::Blake3_256,
        &active_kp.verifying_key().to_qb64b(),
    )?);
    let weak_icp = InceptionBuilder::new()
        .keys(vec![active_kp.verifying_key()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![weak_next.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let weak_sig = active_kp.sign_indexed(weak_icp.as_bytes(), 0, Some(0))?;
    let weak_sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&weak_sig))?;
    let weak_kel = verifier().verify_kel_stream(&weak_icp.frame_v1(&weak_sigs, None)?)?;
    let mut weak_ctrl = ControllerLedger::rehydrate(&weak_kel, None, None)?;
    let mut mock_custody = WeakCommitmentMockCustody {
        active_kp,
        weak_next,
        stage_invocations: 0,
    };
    let weak_res = prepare_rotation(
        &mut weak_ctrl,
        &mut mock_custody,
        &weak_kel,
        &RotationPlan::new(cmd_from_byte(114)?, KeyAlgorithm::Ed25519),
    );
    assert!(matches!(
        weak_res,
        Err(ControllerError::WeakPreRotationDigest)
    ));
    assert_eq!(
        mock_custody.stage_invocations, 0,
        "weak pre-rotation digest must be rejected before stage_rotation mutates custody"
    );
    Ok(())
}
