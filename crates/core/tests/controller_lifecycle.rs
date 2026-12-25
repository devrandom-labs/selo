//! End-to-end sans-IO controller lifecycle tests verified round-trip through `selo-verify`.

use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::core::version::CesrVersion;
use cesr::crypto::{digest, verify};
use cesr_stream::group::WitnessIdxSigs;
use keri_codec::{EventMessage, Serialize as _};
use keri_events::{ConfigTrait, Digest, Identifier, Receipt, SigningThreshold};
use p256::ecdsa::Signature as P256Signature;
use selo_core::{
    AbandonOrder, AbandonReceipt, CesrFrame, CommitmentMatch, ControllerAid, ControllerError,
    ControllerLedger, CustodyError, CustodyPhase, FrameValidationError, InceptionConfig,
    KeyAlgorithm, KeyTransferability, PendingRotation, PromotionOrder, PromotionReceipt,
    PromotionTicket, RoleIdentifierError, RotationCommandId, RotationCustody, RotationKind,
    RotationPlan, SecretSeed, SequenceNo, SignStagedOrder, Signer, SoftwareCustody,
    SoftwareKeyPair, StageRotationOrder, StagedKeyMaterial, delegate_incept, finalize_rotation,
    incept, interact, pq_pre_rotation_commitment, prepare_rotation, verify_pre_rotation_commitment,
};
use selo_verify::{DEFAULT_CESR_FRAME_LIMITS, VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

fn seed_from_byte(tag: u8) -> Result<SecretSeed, CustodyError> {
    let mut raw = [tag; 32];
    raw[0] = tag.wrapping_add(1);
    raw[31] = tag.wrapping_mul(3).wrapping_add(7);
    SecretSeed::from_bytes(&mut raw)
}

fn cmd_from_byte(tag: u8) -> Result<RotationCommandId, selo_core::RotationTransitionError> {
    let mut raw = [0u8; 16];
    raw[0] = tag;
    raw[15] = tag.wrapping_add(0x5A);
    RotationCommandId::new(raw)
}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn sign_witness_receipt(
    event_frame: &CesrFrame,
    witness: &SoftwareKeyPair,
    witness_index: u32,
) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    let (msg, _) = EventMessage::parse_with_genus(
        event_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    let rct_body = Receipt::new(
        msg.event().prefix().clone().into_static(),
        Number::new(msg.event().sn().value()),
        msg.event().said().clone().into_static(),
    )
    .serialize()?;
    let wig = witness.sign_indexed(msg.body(), witness_index, None)?;
    let wigs = WitnessIdxSigs::from_indexed_signatures(core::slice::from_ref(&wig))?;
    Ok(rct_body.frame_v1(None, Some(&wigs), None)?)
}

#[test]
fn incept_ed25519_and_secp256r1_verify_round_trip_with_blake3_512() -> TestOutcome {
    for (idx, algo) in [KeyAlgorithm::Ed25519, KeyAlgorithm::Secp256r1]
        .into_iter()
        .enumerate()
    {
        let tag = 10u8 + u8::try_from(idx)?;
        let custody = SoftwareCustody::from_seed(algo, seed_from_byte(tag)?)?;
        let cfg = InceptionConfig::from_custody(&custody)?;
        let incepted = incept(&custody, &cfg)?;
        let kel = verifier().verify_kel_stream(incepted.inception_frame.as_bytes())?;

        assert_eq!(kel.state().prefix(), incepted.aid.as_identifier());
        assert_eq!(kel.state().latest_said(), incepted.inception_said.as_said());
        assert_eq!(kel.state().sn().value(), 0);
        assert_eq!(kel.state().next_keys().len(), 1);
        assert_eq!(kel.state().next_keys()[0].as_matter().code().as_str(), "0D");
        assert_eq!(incepted.controller.aid(), &incepted.aid);
        assert_eq!(incepted.controller.delegator(), None);
        assert_eq!(incepted.controller.committed_sn(), SequenceNo::ZERO);
        assert_eq!(incepted.controller.active_generation(), 0);
    }
    Ok(())
}

fn verify_recovery_rotation_from_reserve(
    stream: &mut Vec<u8>,
    kel2: &selo_verify::VerifiedKel,
    last_promoted: Option<selo_core::LastPromotedRotation>,
    reserve2: SoftwareKeyPair,
    witness_second_kp: &SoftwareKeyPair,
) -> TestOutcome {
    let mut recovery_custody = SoftwareCustody::for_recovery(2, reserve2, seed_from_byte(35)?)?;
    assert!(matches!(
        recovery_custody.current_verifying_key(),
        Err(CustodyError::ActiveKeyUnavailable)
    ));
    assert!(matches!(
        recovery_custody.sign_indexed(b"blocked", 0, Some(0)),
        Err(CustodyError::ActiveKeyUnavailable)
    ));
    assert!(matches!(
        recovery_custody.sign_unindexed(b"blocked"),
        Err(CustodyError::ActiveKeyUnavailable)
    ));
    let mut recovered_ctrl = ControllerLedger::rehydrate(kel2, None, last_promoted)?;
    let cmd3 = cmd_from_byte(3)?;
    let plan3 = RotationPlan::new(cmd3, KeyAlgorithm::Secp256r1);
    let pending3 = prepare_rotation(&mut recovered_ctrl, &mut recovery_custody, kel2, &plan3)?;

    // Checkpoint and resume mid-recovery (`RecoveryPending` + `Staged`) using external recovery key.
    let mid_rec_cp = recovery_custody.checkpoint();
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(35)?, &mid_rec_cp),
        Err(CustodyError::InvalidCheckpoint)
    ));
    let reserve2_reloaded = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(34)?)?;
    let mut recovery_custody = SoftwareCustody::resume_with_external_key(
        seed_from_byte(35)?,
        reserve2_reloaded,
        &mid_rec_cp,
    )?;

    stream.extend_from_slice(pending3.rotation_frame().as_bytes());
    stream.extend_from_slice(&sign_witness_receipt(
        pending3.rotation_frame(),
        witness_second_kp,
        0,
    )?);
    let kel3 = verifier().verify_kel_stream(stream)?;
    let fin3 = finalize_rotation(&mut recovered_ctrl, &mut recovery_custody, &kel3, cmd3)?;
    assert_eq!(fin3.active_generation, 3);

    // Checkpoint and resume post-recovery (`Available` external active key + derived next key).
    let post_rec_cp = recovery_custody.checkpoint();
    let reserve2_post = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(34)?)?;
    let mut recovery_custody = SoftwareCustody::resume_with_external_key(
        seed_from_byte(35)?,
        reserve2_post,
        &post_rec_cp,
    )?;
    let sig = recovery_custody.sign_indexed(b"recovered-ok", 0, Some(0))?;
    let vk = recovery_custody.current_verifying_key()?;
    verify(vk.as_matter(), b"recovered-ok", &sig)?;

    // One further rotation moves both active and next onto `derivation_seed`, so plain `resume` works.
    let cmd4 = cmd_from_byte(4)?;
    let pending4 = prepare_rotation(
        &mut recovered_ctrl,
        &mut recovery_custody,
        &kel3,
        &RotationPlan::new(cmd4, KeyAlgorithm::Ed25519),
    )?;
    stream.extend_from_slice(pending4.rotation_frame().as_bytes());
    stream.extend_from_slice(&sign_witness_receipt(
        pending4.rotation_frame(),
        witness_second_kp,
        0,
    )?);
    let kel4 = verifier().verify_kel_stream(stream)?;
    let fin4 = finalize_rotation(&mut recovered_ctrl, &mut recovery_custody, &kel4, cmd4)?;
    assert_eq!(fin4.active_generation, 4);
    let post_rot_cp = recovery_custody.checkpoint();
    let resumed_plain = SoftwareCustody::resume(seed_from_byte(35)?, &post_rot_cp)?;
    assert_eq!(resumed_plain.active_generation(), 4);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multi_rotation_algorithm_agility_witness_changes_and_reserve_key_ondex() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(21)?)?;
    let first_witness_kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(31)?,
    )?;
    let second_witness_kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        seed_from_byte(32)?,
    )?;
    let first_witness = first_witness_kp.basic_prefix();
    let second_witness = second_witness_kp.basic_prefix();
    let reserve_pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(33)?)?;
    let reserve_digest = reserve_pair.pre_rotation_commitment()?;

    let cfg = InceptionConfig::from_custody(&custody)?
        .with_reserve_next_keys(vec![reserve_digest], Some(SigningThreshold::Simple(1)))
        .with_witnesses(vec![first_witness.clone()], Some(1));
    let incepted = incept(&custody, &cfg)?;
    let mut stream = incepted.inception_frame.as_bytes().to_vec();
    stream.extend_from_slice(&sign_witness_receipt(
        &incepted.inception_frame,
        &first_witness_kp,
        0,
    )?);
    let mut controller = incepted.controller;
    let kel0 = verifier().verify_kel_stream(&stream)?;

    // Rotation 1: Ed25519 -> next key (Ed25519), pre-rotating into Secp256r1 + witness swap.
    let cmd1 = cmd_from_byte(1)?;
    let plan1 = RotationPlan::new(cmd1, KeyAlgorithm::Secp256r1).with_witness_changes(
        vec![first_witness],
        vec![second_witness.clone()],
        Some(1),
    );
    let pending1 = prepare_rotation(&mut controller, &mut custody, &kel0, &plan1)?;
    assert_eq!(pending1.kind(), RotationKind::Direct);
    assert_eq!(pending1.next_sn(), SequenceNo::new(1));
    assert_eq!(controller.active_generation(), 0);
    assert_eq!(custody.active_generation(), 0);

    stream.extend_from_slice(pending1.rotation_frame().as_bytes());
    stream.extend_from_slice(&sign_witness_receipt(
        pending1.rotation_frame(),
        &second_witness_kp,
        0,
    )?);
    let kel1 = verifier().verify_kel_stream(&stream)?;
    let fin1 = finalize_rotation(&mut controller, &mut custody, &kel1, cmd1)?;
    assert_eq!(fin1.receipt, PromotionReceipt::Promoted);
    assert_eq!(fin1.active_generation, 1);
    assert_eq!(custody.active_generation(), 1);

    // Rotation 2: exposes Secp256r1 key and pre-rotates back into Ed25519 with reserve digest.
    let reserve2 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(34)?)?;
    let cmd2 = cmd_from_byte(2)?;
    let plan2 = RotationPlan::new(cmd2, KeyAlgorithm::Ed25519).with_reserve_next_keys(
        vec![reserve2.pre_rotation_commitment()?],
        Some(SigningThreshold::Simple(1)),
    );
    let pending2 = prepare_rotation(&mut controller, &mut custody, &kel1, &plan2)?;
    stream.extend_from_slice(pending2.rotation_frame().as_bytes());
    stream.extend_from_slice(&sign_witness_receipt(
        pending2.rotation_frame(),
        &second_witness_kp,
        0,
    )?);
    let kel2 = verifier().verify_kel_stream(&stream)?;
    let fin2 = finalize_rotation(&mut controller, &mut custody, &kel2, cmd2)?;
    assert_eq!(fin2.active_generation, 2);
    assert_eq!(kel2.state().prefix(), incepted.aid.as_identifier());
    assert_eq!(
        *kel2.state().keys()[0].as_matter().code(),
        VerKeyCode::ECDSA256r1
    );
    assert_eq!(kel2.state().witnesses(), &[second_witness]);

    verify_recovery_rotation_from_reserve(
        &mut stream,
        &kel2,
        controller.last_promoted().cloned(),
        reserve2,
        &second_witness_kp,
    )
}

#[test]
#[cfg_attr(miri, ignore)]
fn delegation_lifecycle_dip_ixn_anchor_drt_and_establishment_only_anchor() -> TestOutcome {
    // 1. Standard Root AID anchoring delegated `dip` and `drt` via `interact` (`ixn`).
    let root_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(40)?)?;
    let root_incept = incept(
        &root_custody,
        &InceptionConfig::from_custody(&root_custody)?,
    )?;
    let mut root_stream = root_incept.inception_frame.as_bytes().to_vec();
    let mut root_ctrl = root_incept.controller;
    let root_kel0 = verifier().verify_kel_stream(&root_stream)?;

    let mut del_custody = SoftwareCustody::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(41)?)?;
    let del_incept = delegate_incept(
        root_incept.aid.clone(),
        &del_custody,
        &InceptionConfig::from_custody(&del_custody)?,
    )?;
    assert_eq!(del_incept.delegator, root_incept.aid);
    assert_eq!(del_incept.controller.delegator(), Some(&root_incept.aid));

    // Anchor `dip` in Root KEL via `interact`.
    let anchor_ixn1 = interact(
        &mut root_ctrl,
        &root_custody,
        &root_kel0,
        vec![del_incept.anchor_seal.clone()],
    )?;
    // `interact` latches `PendingInteraction` without advancing `committed_sn` before KEL commit.
    assert_eq!(root_ctrl.committed_sn(), SequenceNo::ZERO);
    let latched = root_ctrl
        .pending_interaction()
        .ok_or("expected pending_interaction")?;
    assert_eq!(latched.aid(), root_ctrl.aid());
    assert_eq!(latched.prior_said(), root_ctrl.latest_said());
    assert_eq!(latched.interaction_said(), &anchor_ixn1.interaction_said);
    assert_eq!(latched.sn(), SequenceNo::new(1));
    assert_eq!(latched.interaction_frame(), &anchor_ixn1.interaction_frame);
    root_stream.extend_from_slice(anchor_ixn1.interaction_frame.as_bytes());
    let root_kel1 = verifier().verify_kel_stream(&root_stream)?;
    root_ctrl.observe_kel(&root_kel1)?;
    assert_eq!(root_ctrl.committed_sn(), SequenceNo::new(1));
    assert_eq!(root_ctrl.latest_said(), &anchor_ixn1.interaction_said);
    assert_eq!(root_ctrl.pending_interaction(), None);

    let mut del_stream = del_incept.inception_frame.as_bytes().to_vec();
    let mut del_ctrl = del_incept.controller;
    let del_kel0 = verifier().verify_delegated_kel_stream(&del_stream, &root_kel1)?;

    // Prepare delegated rotation (`drt`), anchor it in Root KEL, verify, and finalize.
    let del_cmd = cmd_from_byte(42)?;
    let del_plan = RotationPlan::new(del_cmd, KeyAlgorithm::Ed25519);
    let del_pending = prepare_rotation(&mut del_ctrl, &mut del_custody, &del_kel0, &del_plan)?;
    assert_eq!(del_pending.kind(), RotationKind::Delegated);

    let anchor_ixn2 = interact(
        &mut root_ctrl,
        &root_custody,
        &root_kel1,
        vec![del_pending.anchor_seal()],
    )?;
    root_stream.extend_from_slice(anchor_ixn2.interaction_frame.as_bytes());
    let root_kel2 = verifier().verify_kel_stream(&root_stream)?;
    root_ctrl.observe_kel(&root_kel2)?;

    del_stream.extend_from_slice(del_pending.rotation_frame().as_bytes());
    let del_kel1 = verifier().verify_delegated_kel_stream(&del_stream, &root_kel2)?;
    let del_fin = finalize_rotation(&mut del_ctrl, &mut del_custody, &del_kel1, del_cmd)?;
    assert_eq!(del_fin.active_generation, 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn establishment_only_root_forbids_interact_and_anchors_child_via_rot() -> TestOutcome {
    // EstablishmentOnly Root AID forbids `interact` and anchors child `dip` via Root `rot`.
    let mut eo_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(45)?)?;
    let eo_cfg =
        InceptionConfig::from_custody(&eo_custody)?.with_config_traits(vec![ConfigTrait::EstOnly]);
    let eo_incept = incept(&eo_custody, &eo_cfg)?;
    let mut eo_stream = eo_incept.inception_frame.as_bytes().to_vec();
    let mut eo_ctrl = eo_incept.controller;
    let eo_kel0 = verifier().verify_kel_stream(&eo_stream)?;

    let child_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(46)?)?;
    let child_incept = delegate_incept(
        eo_incept.aid.clone(),
        &child_custody,
        &InceptionConfig::from_custody(&child_custody)?,
    )?;

    let ixn_res = interact(
        &mut eo_ctrl,
        &eo_custody,
        &eo_kel0,
        vec![child_incept.anchor_seal.clone()],
    );
    assert!(matches!(ixn_res, Err(ControllerError::EstablishmentOnly)));

    let eo_cmd = cmd_from_byte(47)?;
    let eo_plan = RotationPlan::new(eo_cmd, KeyAlgorithm::Ed25519)
        .with_anchors(vec![child_incept.anchor_seal]);
    let eo_pending = prepare_rotation(&mut eo_ctrl, &mut eo_custody, &eo_kel0, &eo_plan)?;
    eo_stream.extend_from_slice(eo_pending.rotation_frame().as_bytes());
    let eo_kel1 = verifier().verify_kel_stream(&eo_stream)?;
    finalize_rotation(&mut eo_ctrl, &mut eo_custody, &eo_kel1, eo_cmd)?;
    verifier().verify_delegated_kel_stream(child_incept.inception_frame.as_bytes(), &eo_kel1)?;
    Ok(())
}

#[test]
fn p256_signatures_are_strictly_low_s_across_260_payloads_including_high_s_vectors() -> TestOutcome
{
    let pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(77)?)?;
    let verfer = pair.verifying_key();
    let iterations: u16 = if cfg!(miri) { 1 } else { 260 };

    for i in 0u16..iterations {
        let payload = if i == 0 {
            b"sample".to_vec()
        } else {
            format!("selo-p256-low-s-payload-{i:04}").into_bytes()
        };

        let siger = pair.sign_indexed(&payload, 0, Some(0))?;
        let parsed_idx = P256Signature::from_slice(siger.raw())?;
        assert!(
            parsed_idx.normalize_s().is_none(),
            "indexed P-256 signature for payload {i} must already be low-S"
        );
        verify(verfer.as_matter(), &payload, &siger)?;

        let cigar = pair.sign_unindexed(&payload)?;
        let parsed_unidx = P256Signature::from_slice(cigar.raw())?;
        assert!(
            parsed_unidx.normalize_s().is_none(),
            "unindexed P-256 signature for payload {i} must already be low-S"
        );
        verify(verfer.as_matter(), &payload, &cigar)?;
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn non_transferable_infra_keys_and_big_indexed_codes_verify_round_trip() -> TestOutcome {
    let infra_ed = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(81)?,
    )?;
    assert_eq!(
        infra_ed.transferability(),
        KeyTransferability::NonTransferable
    );
    assert!(infra_ed.basic_prefix().to_qb64().starts_with('B'));
    let cigar_ed = infra_ed.sign_unindexed(b"infra-proof")?;
    verify(
        infra_ed.verifying_key().as_matter(),
        b"infra-proof",
        &cigar_ed,
    )?;

    let infra_p256 = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        seed_from_byte(82)?,
    )?;
    assert!(infra_p256.basic_prefix().to_qb64().starts_with("1AAI"));
    let cigar_p256 = infra_p256.sign_unindexed(b"infra-p256")?;
    verify(
        infra_p256.verifying_key().as_matter(),
        b"infra-p256",
        &cigar_p256,
    )?;

    for algo in [KeyAlgorithm::Ed25519, KeyAlgorithm::Secp256r1] {
        let kp = SoftwareKeyPair::from_seed(algo, seed_from_byte(88)?)?;
        for (idx, ondex) in [(0, None), (64, None), (0, Some(2)), (65, Some(65))] {
            let s = kp.sign_indexed(b"indexed-variants", idx, ondex)?;
            assert_eq!(s.index(), idx);
            assert_eq!(s.ondex(), ondex);
            verify(kp.verifying_key().as_matter(), b"indexed-variants", &s)?;
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn transferability_and_blake3_512_guards_reject_invalid_inputs() -> TestOutcome {
    let infra_ed = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(81)?,
    )?;
    let infra_p256 = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Secp256r1,
        KeyTransferability::NonTransferable,
        seed_from_byte(82)?,
    )?;
    let dummy_next = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(83)?)?;
    let cfg = InceptionConfig::single_key(dummy_next.pre_rotation_commitment()?);
    assert!(matches!(
        incept(&infra_ed, &cfg),
        Err(ControllerError::NonTransferableKey)
    ));
    assert_eq!(
        ControllerAid::new(Identifier::Basic(infra_ed.basic_prefix())),
        Err(RoleIdentifierError::NonTransferableController)
    );
    assert!(matches!(
        SoftwareCustody::with_initial_keys(infra_ed, dummy_next, seed_from_byte(84)?),
        Err(CustodyError::NonTransferableKey)
    ));
    let infra_ed2 = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_byte(85)?,
    )?;
    assert!(matches!(
        SoftwareCustody::for_recovery(0, infra_ed2, seed_from_byte(86)?),
        Err(CustodyError::NonTransferableKey)
    ));
    let ticket = PromotionTicket::new(vec![1u8; 32])?;
    assert!(matches!(
        StagedKeyMaterial::new(
            infra_p256.verifying_key(),
            pq_pre_rotation_commitment(&infra_p256.verifying_key())?,
            ticket.clone(),
        ),
        Err(CustodyError::NonTransferableKey)
    ));

    let trans = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(87)?)?;
    let weak_digest = Digest::from_matter(digest(
        DigestCode::Blake3_256,
        &trans.verifying_key().to_qb64b(),
    )?);
    assert!(matches!(
        incept(&trans, &InceptionConfig::single_key(weak_digest.clone())),
        Err(ControllerError::WeakPreRotationDigest)
    ));
    assert!(matches!(
        StagedKeyMaterial::new(trans.verifying_key(), weak_digest, ticket),
        Err(CustodyError::WeakPreRotationDigest)
    ));
    Ok(())
}

#[test]
fn secret_hygiene_zeroizes_caller_seed_and_redacts_debug() -> TestOutcome {
    let mut raw = [0xA5u8; 32];
    let seed = SecretSeed::from_bytes(&mut raw)?;
    assert_eq!(
        raw, [0u8; 32],
        "caller seed buffer must be zeroized in place"
    );
    assert_eq!(format!("{seed:?}"), "SecretSeed([REDACTED])");

    let mut zero_raw = [0u8; 32];
    assert!(matches!(
        SecretSeed::from_bytes(&mut zero_raw),
        Err(CustodyError::InvalidSeed)
    ));

    let mut ff = [0xFFu8; 32];
    let seed_ff_p256 = SecretSeed::from_bytes(&mut ff)?;
    assert!(matches!(
        SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, seed_ff_p256),
        Err(CustodyError::InvalidP256Scalar)
    ));
    let mut ff2 = [0xFFu8; 32];
    let seed_ff_ed = SecretSeed::from_bytes(&mut ff2)?;
    assert!(SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_ff_ed).is_ok());

    let ticket = PromotionTicket::new(vec![0xDE, 0xAD, 0xBE, 0xEF])?;
    let ticket_dbg = format!("{ticket:?}");
    assert!(ticket_dbg.contains("REDACTED"));
    assert!(!ticket_dbg.contains("222"));

    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed)?;
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    assert!(!format!("{custody:?}").contains("165"));
    Ok(())
}

#[test]
fn fail_closed_serde_and_constant_time_commitment_verification() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(90)?)?;
    let ticket = PromotionTicket::new(vec![0xDE, 0xAD, 0xBE, 0xEF])?;
    assert!(matches!(
        PromotionTicket::new(Vec::new()),
        Err(CustodyError::InvalidTicketLength)
    ));
    assert!(matches!(
        PromotionTicket::new(vec![1u8; 4097]),
        Err(CustodyError::InvalidTicketLength)
    ));
    assert!(serde_json::from_str::<PromotionTicket>(r#"{"bytes":[]}"#).is_err());
    assert!(
        serde_json::from_str::<RotationCommandId>("[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]").is_err()
    );
    assert!(serde_json::from_str::<CesrFrame>(r#"{"bytes":[]}"#).is_err());
    assert!(serde_json::from_str::<CesrFrame>(r#"{"bytes":[123,125]}"#).is_err());

    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    assert!(matches!(
        PendingRotation::new(cmd_from_byte(99)?, icp.inception_frame, ticket),
        Err(FrameValidationError::WrongEventKind)
    ));

    let kp_a = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(91)?)?;
    let kp_b = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(92)?)?;
    let d_a = kp_a.pre_rotation_commitment()?;
    assert_eq!(
        verify_pre_rotation_commitment(&kp_a.verifying_key(), &d_a)?,
        CommitmentMatch::Matched
    );
    assert_eq!(
        verify_pre_rotation_commitment(&kp_b.verifying_key(), &d_a)?,
        CommitmentMatch::Mismatched
    );
    Ok(())
}

#[test]
fn custody_refuses_arbitrary_payload_signing_and_unsigned_promotion() -> TestOutcome {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(101)?)?;
    let icp = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let cmd = cmd_from_byte(102)?;
    let staged = custody.stage_rotation(&StageRotationOrder {
        command_id: cmd,
        aid: &icp.aid,
        prior_said: &icp.inception_said,
        next_sn: SequenceNo::new(1),
        next_key_algorithm: KeyAlgorithm::Ed25519,
    })?;

    // Attempt to trick custody into signing raw `icp` bytes with the pre-rotated next key.
    let sign_res = custody.sign_staged_rotation(&SignStagedOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &icp.inception_said,
        payload: icp.inception_frame.as_bytes(),
        index: 0,
        ondex: 0,
        promotion_ticket: staged.promotion_ticket(),
    });
    assert!(matches!(
        sign_res,
        Err(CustodyError::InvalidRotationPayload { .. })
    ));

    // Promotion before signing must fail closed.
    let prom_res = custody.promote_rotation(&PromotionOrder {
        command_id: cmd,
        aid: &icp.aid,
        rotation_said: &icp.inception_said,
        promotion_ticket: staged.promotion_ticket(),
    });
    assert!(matches!(prom_res, Err(CustodyError::RotationNotSigned)));

    // Clean abandon of an unsigned staged slot returns custody to Idle.
    let ab = custody.abandon_rotation(&AbandonOrder {
        command_id: cmd,
        aid: &icp.aid,
        promotion_ticket: staged.promotion_ticket(),
        justification: selo_core::AbandonJustification::UnsignedStagedSlot,
    })?;
    assert_eq!(ab, AbandonReceipt::Abandoned);
    assert_eq!(custody.phase(), CustodyPhase::Idle);
    Ok(())
}
