//! Exhaustive boundary and negative guard tests ensuring every security, arithmetic,
//! serialization, and state-machine invariant in `selo-core` fails closed.

use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::RotationBuilder;
use keri_events::{Digest, SigningThreshold};
use selo_core::{
    AbandonOrder, CesrFrame, ControllerError, ControllerLedger, CustodyError, FrameValidationError,
    InceptionConfig, KelCommitProof, KeyAlgorithm, KeyTransferability, LastPromotedRotation,
    PendingRotation, PromotionOrder, PromotionReceipt, PromotionTicket, RotationCommandId,
    RotationCustody, RotationLedger, RotationPhase, RotationPlan, RotationTransitionError,
    SecretSeed, SignStagedOrder, Signer, SoftwareCustody, SoftwareKeyPair, StageRotationOrder,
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

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

#[test]
fn observe_kel_enforces_monotonic_non_establishment_advances_and_rejects_stale_or_rotated()
-> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(1)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Idempotent no-op when observed_sn == current_sn.
    ctrl.observe_kel(&kel0)?;
    assert_eq!(ctrl.committed_sn(), 0);

    // Advance by one interaction.
    let ixn1 = interact(&ctrl, &custody, &kel0, Vec::new())?;
    stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    ctrl.observe_kel(&kel1)?;
    assert_eq!(ctrl.committed_sn(), 1);

    // Stale KEL (observed_sn < current_sn) must fail with StaleKelHead.
    assert!(matches!(
        ctrl.observe_kel(&kel0),
        Err(ControllerError::StaleKelHead {
            expected_sn: 1,
            actual_sn: 0
        })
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
    // but `last_est_said` differs -> both `observe_kel` and Idle `finalize_rotation` fail closed.
    assert!(matches!(
        ctrl_a.observe_kel(&kel_b),
        Err(ControllerError::KelHeadMismatch)
    ));
    assert!(matches!(
        finalize_rotation(&mut ctrl_a, &mut custody_a, &kel_b, cmd_a),
        Err(ControllerError::Transition {
            source: RotationTransitionError::KelNotCommitted
        })
    ));
    Ok(())
}

#[test]
fn finalize_rejects_superseded_or_stale_kel_and_rehydrate_validates_last_promoted() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(5)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller;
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

    let lp = ctrl.last_promoted().ok_or("missing last_promoted")?;
    assert_eq!(lp.command_id(), cmd2);
    assert_eq!(lp.promoted_generation(), 2);
    assert_eq!(lp.committed_sn(), 2);

    // Idle finalize replay with stale kel1 (sn=1 < promoted.committed_sn=2) fails closed.
    assert!(matches!(
        finalize_rotation(&mut ctrl, &mut custody, &kel1, cmd2),
        Err(ControllerError::Transition {
            source: RotationTransitionError::KelNotCommitted
        })
    ));

    // Attempting to finalize pending1 (sn=1) against kel2 (latest est is sn=2!) fails closed.
    let mut stale_ctrl = pre_fin1_ctrl;
    let mut stale_custody = SoftwareCustody::resume(seed_from_byte(5)?, &pre_fin1_cp)?;
    assert!(matches!(
        finalize_rotation(&mut stale_ctrl, &mut stale_custody, &kel2, cmd1),
        Err(ControllerError::RotationNotCommitted)
    ));

    // Rehydrate rejects LastPromotedRotation pointing to an ixn/non-rotation sn.
    let ixn3 = interact(&ctrl, &custody, &kel2, Vec::new())?;
    stream.extend_from_slice(ixn3.interaction_frame.as_bytes());
    let kel3 = verifier().verify_kel_stream(&stream)?;
    let bogus_lp = LastPromotedRotation::new(cmd_from_byte(8)?, 2, 3);
    assert!(matches!(
        ControllerLedger::rehydrate(&kel3, None, Some(bogus_lp)),
        Err(ControllerError::InvalidRehydrationState)
    ));

    // Rehydrate with valid LastPromotedRotation at sn=2 allows Idle finalize replay.
    let mut rehyd = ControllerLedger::rehydrate(&kel3, None, Some(lp))?;
    let fin_replay = finalize_rotation(&mut rehyd, &mut custody, &kel3, cmd2)?;
    assert_eq!(fin_replay.receipt, PromotionReceipt::AlreadyPromoted);

    // Rehydrate a `Prepared` rotation at `next_sn = 2` (so `prior_sn = 1 > 0` with `icp(0)` before it).
    let rehyd_prep_sn2 = ControllerLedger::rehydrate(
        &kel2,
        Some(pending2),
        Some(LastPromotedRotation::new(cmd1, 1, 1)),
    )?;
    assert_eq!(rehyd_prep_sn2.active_generation(), 1);
    assert_eq!(rehyd_prep_sn2.committed_sn(), 1);
    Ok(())
}

#[test]
fn interact_and_prepare_validate_active_signer_key_and_kel_head() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(12)?)?;
    let other_signer = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(13)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut stream = icp.inception_frame.as_bytes().to_vec();
    let mut ctrl = icp.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Wrong signer key rejected by interact.
    assert!(matches!(
        interact(&ctrl, &other_signer, &kel0, Vec::new()),
        Err(ControllerError::SignerKeyNotActive)
    ));

    // Advance KEL to sn=1 without observing on ctrl -> interact and prepare reject stale head.
    let ixn1 = interact(&ctrl, &custody, &kel0, Vec::new())?;
    stream.extend_from_slice(ixn1.interaction_frame.as_bytes());
    let kel1 = verifier().verify_kel_stream(&stream)?;
    assert!(matches!(
        interact(&ctrl, &custody, &kel1, Vec::new()),
        Err(ControllerError::StaleKelHead {
            expected_sn: 0,
            actual_sn: 1
        })
    ));
    assert!(matches!(
        prepare_rotation(
            &mut ctrl,
            &mut custody,
            &kel1,
            &RotationPlan::new(cmd_from_byte(14)?, KeyAlgorithm::Ed25519)
        ),
        Err(ControllerError::StaleKelHead {
            expected_sn: 0,
            actual_sn: 1
        })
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let st_r1_same_aid = c_r1.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp_ed.aid,
        prior_said: &icp_ed.inception_said,
        next_sn: 1,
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
        next_sn: 1,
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let valid_rot = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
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
            rotation_said: valid_rot.said(),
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
            rotation_said: valid_rot.said(),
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
            rotation_said: valid_rot.said(),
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;

    let bad_prefix = RotationBuilder::new()
        .prefix(other_icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let bad_prior = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(other_icp.inception_said.clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let bad_sn = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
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
                rotation_said: bad.said(),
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
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
        .keys(vec![foreign_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![weak_d])
        .build()?;
    let weak_sig = foreign_kp.sign_indexed(weak_rot.as_bytes(), 0, Some(0))?;
    let weak_frame = CesrFrame::from_single_event_default(weak_rot.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&weak_sig))?,
        None,
    )?)?;
    assert!(matches!(
        PendingRotation::new(cmd, weak_frame, ticket.clone()),
        Err(FrameValidationError::WeakPreRotationDigest)
    ));

    let empty_n_rot = RotationBuilder::new()
        .prefix(icp.aid)
        .prior_event_said(icp.inception_said)
        .keys(vec![foreign_kp.verifying_key()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .build()?;
    let empty_sig = foreign_kp.sign_indexed(empty_n_rot.as_bytes(), 0, Some(0))?;
    let empty_frame = CesrFrame::from_single_event_default(empty_n_rot.frame_v1(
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;

    let foreign_kp = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(44)?)?;
    let missing_staged = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![foreign_kp.pre_rotation_commitment()?])
        .build()?;
    assert!(matches!(
        custody.sign_staged_rotation(&SignStagedOrder {
            command_id: cmd,
            aid: &icp.aid,
            rotation_said: missing_staged.said(),
            payload: missing_staged.as_bytes(),
            index: 0,
            ondex: 0,
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::PayloadCommitmentMismatch)
    ));

    let valid_rot = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said)
        .keys(vec![staged.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged.next_key_commitment().clone()])
        .build()?;
    let _ = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: valid_rot.said(),
        payload: valid_rot.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged.promotion_ticket(),
    })?;
    assert!(matches!(
        custody.promote_rotation(&PromotionOrder {
            command_id: cmd,
            aid: &other_icp.aid,
            rotation_said: valid_rot.said(),
            promotion_ticket: staged.promotion_ticket(),
        }),
        Err(CustodyError::AidMismatch)
    ));
    assert!(matches!(
        custody.abandon_rotation(&AbandonOrder {
            command_id: cmd,
            aid: &other_icp.aid,
            promotion_ticket: staged.promotion_ticket(),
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let rot_at_max = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said.clone())
        .keys(vec![staged_max.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![staged_max.next_key_commitment().clone()])
        .build()?;
    let _ = cust_at_max.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: rot_at_max.said(),
        payload: rot_at_max.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged_max.promotion_ticket(),
    })?;
    let staged_cp_at_max = serde_json::to_value(cust_at_max.checkpoint())?;
    let promoted = cust_at_max.promote_rotation(&PromotionOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: rot_at_max.said(),
        promotion_ticket: staged_max.promotion_ticket(),
    })?;
    assert_eq!(promoted, PromotionReceipt::Promoted);
    assert_eq!(cust_at_max.active_generation(), first_overflow);
    assert!(matches!(
        cust_at_max.stage_rotation(&StageRotationOrder {
            command_id: cmd2,
            aid: &icp.aid,
            prior_said: rot_at_max.said(),
            next_sn: 2,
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
        Err(CustodyError::GenerationOverflow)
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
        next_sn: 1,
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;
    let rot_pre = RotationBuilder::new()
        .prefix(icp.aid.clone())
        .prior_event_said(icp.inception_said)
        .keys(vec![st_pre.exposed_verifying_key().clone()])
        .prior_witnesses(Vec::new())
        .sn(1)
        .next_keys(vec![st_pre.next_key_commitment().clone()])
        .build()?;
    let _ = cust.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd_pre,
        aid: &icp.aid,
        rotation_said: rot_pre.said(),
        payload: rot_pre.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: st_pre.promotion_ticket(),
    })?;
    cust.promote_rotation(&PromotionOrder {
        command_id: cmd_pre,
        aid: &icp.aid,
        rotation_said: rot_pre.said(),
        promotion_ticket: st_pre.promotion_ticket(),
    })?;
    let _ = cust.stage_rotation(&StageRotationOrder {
        command_id: cmd_at_max,
        aid: &icp.aid,
        prior_said: rot_pre.said(),
        next_sn: 2,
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
                committed_sn: 0,
                command_id: cmd,
                next_sn: 1,
            },
            None,
        )
        .is_ok()
    );
    assert!(matches!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: first_overflow,
                committed_sn: 0,
                command_id: cmd,
                next_sn: 1,
            },
            None,
        ),
        Err(RotationTransitionError::InvalidLedgerInvariant)
    ));

    let mut idle_at_max = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation: max_ok,
            committed_sn: 0,
        },
        None,
    )?;
    assert!(idle_at_max.prepare(cmd, 1).is_ok());

    let mut idle_at_overflow = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation: first_overflow,
            committed_sn: 0,
        },
        None,
    )?;
    assert!(matches!(
        idle_at_overflow.prepare(cmd, 1),
        Err(RotationTransitionError::GenerationOverflow)
    ));
    Ok(())
}

#[test]
fn rotation_ledger_from_parts_and_idle_replay_guards_are_exact() -> TestOutcome {
    let cmd = cmd_from_byte(57)?;
    let cmd2 = cmd_from_byte(58)?;
    let idle_g2 = RotationPhase::Idle {
        active_generation: 2,
        committed_sn: 2,
    };
    assert!(
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 2, 2))).is_ok()
    );
    assert!(
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 0, 2))).is_err()
    );
    assert!(
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 3, 2))).is_err()
    );
    assert!(
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 2, 0))).is_err()
    );
    assert!(
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 2, 3))).is_err()
    );

    assert!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: 2,
                committed_sn: 2,
                command_id: cmd2,
                next_sn: 3,
            },
            Some(LastPromotedRotation::new(cmd, 2, 2)),
        )
        .is_ok()
    );
    assert!(matches!(
        RotationLedger::from_parts(
            RotationPhase::Prepared {
                active_generation: 2,
                committed_sn: 2,
                command_id: cmd,
                next_sn: 3,
            },
            Some(LastPromotedRotation::new(cmd, 2, 2)),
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
            committed_sn: 0,
            command_id: cmd,
            next_sn: 1,
        },
        None,
    )?;
    assert_eq!(
        prep_ledger.finalize(cmd, 1, KelCommitProof::NotCommitted),
        Err(RotationTransitionError::KelNotCommitted)
    );
    assert_eq!(
        prep_ledger.finalize(cmd, 2, KelCommitProof::Committed),
        Err(RotationTransitionError::KelNotCommitted)
    );

    let idle_g2 = RotationPhase::Idle {
        active_generation: 2,
        committed_sn: 2,
    };
    let mut idle_promoted =
        RotationLedger::from_parts(idle_g2, Some(LastPromotedRotation::new(cmd, 2, 2)))?;
    assert_eq!(
        idle_promoted.finalize(cmd, 2, KelCommitProof::NotCommitted),
        Err(RotationTransitionError::KelNotCommitted)
    );
    assert_eq!(
        idle_promoted.finalize(cmd, 1, KelCommitProof::Committed),
        Err(RotationTransitionError::KelNotCommitted)
    );
    assert_eq!(
        idle_promoted.finalize(cmd, 2, KelCommitProof::Committed),
        Ok(PromotionReceipt::AlreadyPromoted)
    );
    assert_eq!(
        idle_promoted.finalize(cmd, 5, KelCommitProof::Committed),
        Ok(PromotionReceipt::AlreadyPromoted)
    );
    assert_eq!(
        idle_promoted.finalize(cmd2, 2, KelCommitProof::Committed),
        Err(RotationTransitionError::NoPendingRotation)
    );
    Ok(())
}
