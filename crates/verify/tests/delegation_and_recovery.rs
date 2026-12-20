//! Delegated KEL (`dip`/`drt`), multi-level delegation, K4 `DoNotDelegate` order,
//! superseding recovery (Rules A, B1, B2, B3, C), and authenticated conflict tests.

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use keri::{DelegationError, EvidenceError, Rejection};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, InceptionBuilder, InteractionBuilder,
    RotationBuilder, Serialize, SerializedEvent,
};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, Receipt, Said, Seal, SigningThreshold,
    VerifyingKey,
};
use selo_verify::{RecoveryVerdict, VerificationPolicy, VerifiedKel, Verifier, VerifyError};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

struct GeneratedKey {
    pair: KeyPair<Ed25519>,
    vk: VerifyingKey<'static>,
    next_digest: Digest<'static>,
}

fn gen_key() -> Result<GeneratedKey, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(digest(DigestCode::Blake3_512, &vk.to_qb64b())?);
    Ok(GeneratedKey {
        pair,
        vk,
        next_digest,
    })
}

fn gen_witness() -> Result<(KeyPair<Ed25519>, BasicPrefix<'static>), Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok((pair, prefix))
}

fn sign_event(
    event: &SerializedEvent,
    controller: &KeyPair<Ed25519>,
    witnesses: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig = controller.sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    if witnesses.is_empty() {
        return Ok(event.frame_v1(&sigs, None)?);
    }
    let mut wig_list = Vec::with_capacity(witnesses.len());
    for &(idx, wit) in witnesses {
        wig_list.push(wit.sign_indexed(event.as_bytes(), idx, IndexMode::CurrentOnly)?);
    }
    let wigs = WitnessIdxSigs::from_indexed_signatures(&wig_list)?;
    Ok(event.frame_v1(&sigs, Some(&wigs))?)
}

fn event_seal(event: &SerializedEvent, prefix: &Identifier<'static>, sn: u128) -> Seal<'static> {
    Seal::Event {
        i: prefix.clone(),
        s: Number::new(sn),
        d: event.said().clone(),
    }
}

fn build_detached_wig_rct(
    prefix: &Identifier<'static>,
    sn: u128,
    said: &Said<'static>,
    event_bytes: &[u8],
    witness_index: u32,
    witness_key: &KeyPair<Ed25519>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let rct = Receipt::new(prefix.clone(), Number::new(sn), said.clone());
    let serialized = rct.serialize()?;
    let wig = witness_key.sign_indexed(event_bytes, witness_index, IndexMode::CurrentOnly)?;
    let wigs = WitnessIdxSigs::from_indexed_signatures(std::slice::from_ref(&wig))?;
    Ok(serialized.frame_v1(None, Some(&wigs), None)?)
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn build_simple_icp(
    cur: &GeneratedKey,
    next: &GeneratedKey,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InceptionBuilder::new()
        .keys(vec![cur.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

fn build_simple_dip(
    delegator: &Identifier<'static>,
    cur: &GeneratedKey,
    next: &GeneratedKey,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(DelegatedInceptionBuilder::new(delegator.clone())
        .keys(vec![cur.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

fn build_simple_drt(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    cur: &GeneratedKey,
    next: &GeneratedKey,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(DelegatedRotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .keys(vec![cur.vk.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .anchors(anchors)
        .build()?)
}

fn build_anchor_ixn(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .sn(sn)
        .anchors(anchors)
        .build()?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn delegated_dip_drt_ixn_and_multi_level_chain_verify() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (root_k0, root_k1) = (gen_key()?, gen_key()?);
    let (mid_k0, mid_k1, mid_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (leaf_k0, leaf_k1) = (gen_key()?, gen_key()?);

    let root_icp = build_simple_icp(&root_k0, &root_k1)?;
    let root_aid = root_icp.identifier().ok_or("root aid")?;
    let root_icp_frame = sign_event(&root_icp, &root_k0.pair, &[])?;

    let mid_dip = build_simple_dip(&root_aid, &mid_k0, &mid_k1)?;
    let mid_aid = mid_dip.identifier().ok_or("mid aid")?;
    let mid_dip_frame = sign_event(&mid_dip, &mid_k0.pair, &[])?;

    let root_ixn_1 = build_anchor_ixn(
        &root_aid,
        root_icp.said(),
        1,
        vec![event_seal(&mid_dip, &mid_aid, 0)],
    )?;
    let mid_drt = build_simple_drt(&mid_aid, mid_dip.said(), 1, &mid_k1, &mid_k2, vec![])?;
    let mid_drt_frame = sign_event(&mid_drt, &mid_k1.pair, &[])?;

    let root_ixn_2 = build_anchor_ixn(
        &root_aid,
        root_ixn_1.said(),
        2,
        vec![event_seal(&mid_drt, &mid_aid, 1)],
    )?;
    let leaf_dip = build_simple_dip(&mid_aid, &leaf_k0, &leaf_k1)?;
    let leaf_aid = leaf_dip.identifier().ok_or("leaf aid")?;
    let leaf_dip_frame = sign_event(&leaf_dip, &leaf_k0.pair, &[])?;

    let mid_ixn_2 = build_anchor_ixn(
        &mid_aid,
        mid_drt.said(),
        2,
        vec![event_seal(&leaf_dip, &leaf_aid, 0)],
    )?;
    let mid_ixn_2_frame = sign_event(&mid_ixn_2, &mid_k1.pair, &[])?;

    let root_kel = verifier.verify_kel_stream(&concat(&[
        &root_icp_frame,
        &sign_event(&root_ixn_1, &root_k0.pair, &[])?,
        &sign_event(&root_ixn_2, &root_k0.pair, &[])?,
    ]))?;
    let mid_kel = verifier.verify_delegated_kel_stream(
        &concat(&[&mid_dip_frame, &mid_drt_frame, &mid_ixn_2_frame]),
        &root_kel,
    )?;
    assert_eq!(mid_kel.event_count(), 3);
    assert_eq!(mid_kel.state().delegator(), Some(&root_aid));

    let leaf_kel = verifier.verify_delegated_kel_stream(&leaf_dip_frame, &mid_kel)?;
    assert_eq!(leaf_kel.event_count(), 1);
    assert_eq!(leaf_kel.state().delegator(), Some(&mid_aid));

    assert_delegation_misuse_rejected(
        verifier,
        &root_kel,
        &root_aid,
        root_icp.said(),
        &root_icp_frame,
        &root_k1,
        &mid_aid,
        mid_ixn_2.said(),
        &concat(&[&mid_dip_frame, &mid_drt_frame, &mid_ixn_2_frame]),
        &mid_dip_frame,
        &mid_k2,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper verifying three negative delegation misuse paths"
)]
fn assert_delegation_misuse_rejected(
    verifier: Verifier,
    root_kel: &VerifiedKel,
    root_aid: &Identifier<'static>,
    root_icp_said: &Said<'static>,
    root_icp_frame: &[u8],
    root_k1: &GeneratedKey,
    mid_aid: &Identifier<'static>,
    mid_tail_said: &Said<'static>,
    mid_stream: &[u8],
    mid_dip_frame: &[u8],
    mid_k2: &GeneratedKey,
) -> TestOutcome {
    assert!(matches!(
        verifier.verify_kel_stream(mid_dip_frame),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::EvidenceRequired
        )))
    ));

    let bad_rot = RotationBuilder::new()
        .prefix(mid_aid.clone())
        .prior_event_said(mid_tail_said.clone())
        .keys(vec![mid_k2.vk.clone()])
        .prior_witnesses(vec![])
        .sn(3)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let bad_rot_frame = sign_event(&bad_rot, &mid_k2.pair, &[])?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(&concat(&[mid_stream, &bad_rot_frame]), root_kel),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::PlainRotationOnDelegatedState
        )))
    ));

    let bad_drt = build_simple_drt(root_aid, root_icp_said, 1, root_k1, root_k1, vec![])?;
    let bad_drt_frame = sign_event(&bad_drt, &root_k1.pair, &[])?;
    assert!(matches!(
        verifier.verify_kel_stream(&concat(&[root_icp_frame, &bad_drt_frame])),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::DelegatorUnknown
        )))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn do_not_delegate_is_terminal_denied_even_without_seal_and_lax_delegator_rejected() -> TestOutcome
{
    let lax = Verifier::new(VerificationPolicy::standard());
    let strict = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);

    let dnd_icp = InceptionBuilder::new()
        .keys(vec![del_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![del_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .config(vec![ConfigTrait::DoNotDelegate])
        .build()?;
    let dnd_aid = dnd_icp.identifier().ok_or("dnd aid")?;
    let dnd_kel = lax.verify_kel_stream(&sign_event(&dnd_icp, &del_k0.pair, &[])?)?;

    let dip = build_simple_dip(&dnd_aid, &sub_k0, &sub_k1)?;
    let dip_frame = sign_event(&dip, &sub_k0.pair, &[])?;

    assert!(matches!(
        lax.verify_delegated_kel_stream(&dip_frame, &dnd_kel),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::Denied
        )))
    ));
    assert!(matches!(
        strict.verify_delegated_kel_stream(&dip_frame, &dnd_kel),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn superseded_delegator_anchor_is_rejected_for_new_delegation() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (del_k0, del_k1, del_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);

    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("del aid")?;
    let del_icp_frame = sign_event(&del_icp, &del_k0.pair, &[])?;

    let sub_dip = build_simple_dip(&del_aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &sub_k0.pair, &[])?;

    let del_ixn = build_anchor_ixn(
        &del_aid,
        del_icp.said(),
        1,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;
    let del_rot = RotationBuilder::new()
        .prefix(del_aid.clone())
        .prior_event_said(del_icp.said().clone())
        .keys(vec![del_k1.vk.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![del_k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;

    let del_kel = verifier.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &sign_event(&del_ixn, &del_k0.pair, &[])?,
        &sign_event(&del_rot, &del_k1.pair, &[])?,
    ]))?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(&sub_dip_frame, &del_kel),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound
        )))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn recovery_with_witness_change_detached_rct_uses_post_cut_add_witness_set() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let (k0, k1, k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (w0_key, w0_prefix) = gen_witness()?;
    let (w1_key, w1_prefix) = gen_witness()?;

    let icp = InceptionBuilder::new()
        .keys(vec![k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0_prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_event(&icp, &k0.pair, &[(0, &w0_key)])?;

    let ixn = build_anchor_ixn(&aid, icp.said(), 1, vec![])?;
    let ixn_frame = sign_event(&ixn, &k0.pair, &[(0, &w0_key)])?;

    let rot = RotationBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp.said().clone())
        .keys(vec![k1.vk.clone()])
        .prior_witnesses(vec![w0_prefix.clone()])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(vec![w0_prefix])
        .witness_additions(vec![w1_prefix])
        .witness_threshold(1)
        .build()?;
    let rot_controller = sign_event(&rot, &k1.pair, &[])?;

    let new_rct = build_detached_wig_rct(&aid, 1, rot.said(), rot.as_bytes(), 0, &w1_key)?;
    let recovered = verifier.verify_kel_stream(&concat(&[
        &icp_frame,
        &ixn_frame,
        &rot_controller,
        &new_rct,
    ]))?;
    assert_eq!(recovered.event_count(), 2);
    assert_eq!(recovered.state().latest_said(), rot.said());

    let old_rct = build_detached_wig_rct(&aid, 1, rot.said(), rot.as_bytes(), 0, &w0_key)?;
    assert!(matches!(
        verifier.verify_kel_stream(&concat(&[
            &icp_frame,
            &ixn_frame,
            &rot_controller,
            &old_rct
        ])),
        Err(VerifyError::Receipt(_))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn delegated_recovery_rules_b1_and_b2_supersedes_and_yields() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1, sub_k2, sub_k3) = (gen_key()?, gen_key()?, gen_key()?, gen_key()?);

    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("del aid")?;
    let del_icp_frame = sign_event(&del_icp, &del_k0.pair, &[])?;

    let sub_dip = build_simple_dip(&del_aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &sub_k0.pair, &[])?;

    let incumbent_drt = build_simple_drt(&sub_aid, sub_dip.said(), 1, &sub_k1, &sub_k2, vec![])?;
    let incumbent_frame = sign_event(&incumbent_drt, &sub_k1.pair, &[])?;
    let challenger_drt = build_simple_drt(&sub_aid, sub_dip.said(), 1, &sub_k1, &sub_k3, vec![])?;
    let challenger_frame = sign_event(&challenger_drt, &sub_k1.pair, &[])?;

    let del_ixn_1 = build_anchor_ixn(
        &del_aid,
        del_icp.said(),
        1,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;
    let del_ixn_2 = build_anchor_ixn(
        &del_aid,
        del_ixn_1.said(),
        2,
        vec![event_seal(&incumbent_drt, &sub_aid, 1)],
    )?;
    let del_ixn_3 = build_anchor_ixn(
        &del_aid,
        del_ixn_2.said(),
        3,
        vec![event_seal(&challenger_drt, &sub_aid, 1)],
    )?;
    let del_kel_b1 = verifier.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &sign_event(&del_ixn_1, &del_k0.pair, &[])?,
        &sign_event(&del_ixn_2, &del_k0.pair, &[])?,
        &sign_event(&del_ixn_3, &del_k0.pair, &[])?,
    ]))?;

    let recovered_b1 = verifier.verify_delegated_kel_stream(
        &concat(&[&sub_dip_frame, &incumbent_frame, &challenger_frame]),
        &del_kel_b1,
    )?;
    assert_eq!(recovered_b1.state().latest_said(), challenger_drt.said());

    // Rule B2: same delegating event with [incumbent, challenger] -> later seal supersedes.
    let del_ixn_both = build_anchor_ixn(
        &del_aid,
        del_ixn_1.said(),
        2,
        vec![
            event_seal(&incumbent_drt, &sub_aid, 1),
            event_seal(&challenger_drt, &sub_aid, 1),
        ],
    )?;
    let del_kel_b2 = verifier.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &sign_event(&del_ixn_1, &del_k0.pair, &[])?,
        &sign_event(&del_ixn_both, &del_k0.pair, &[])?,
    ]))?;

    let recovered_b2 = verifier.verify_delegated_kel_stream(
        &concat(&[&sub_dip_frame, &incumbent_frame, &challenger_frame]),
        &del_kel_b2,
    )?;
    assert_eq!(recovered_b2.state().latest_said(), challenger_drt.said());
    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[&sub_dip_frame, &challenger_frame, &incumbent_frame]),
            &del_kel_b2,
        ),
        Err(VerifyError::InferiorRecovery { sn: 1 })
    ));
    assert_eq!(
        verifier.verify_same_sn_contest(&recovered_b2, &incumbent_frame, &[&del_kel_b2])?,
        RecoveryVerdict::Yields
    );
    Ok(())
}

struct CascadeFixture {
    root_kel: VerifiedKel,
    mid_before_b3: VerifiedKel,
    mid_after_b3: VerifiedKel,
    mid_after_c: VerifiedKel,
    leaf_dip_frame: Vec<u8>,
    leaf_drt_old_frame: Vec<u8>,
    leaf_drt_new_frame: Vec<u8>,
    leaf_drt_c_frame: Vec<u8>,
}

fn build_root_anchor_kel(
    verifier: Verifier,
    root_icp: &SerializedEvent,
    root_aid: &Identifier<'static>,
    root_k0: &GeneratedKey,
    seals: &[Seal<'static>],
) -> Result<VerifiedKel, Box<dyn std::error::Error>> {
    let mut stream = sign_event(root_icp, &root_k0.pair, &[])?;
    let mut prior_said = root_icp.said().clone();
    for (idx, seal) in seals.iter().enumerate() {
        let sn = u128::try_from(idx + 1)?;
        let ixn = build_anchor_ixn(root_aid, &prior_said, sn, vec![seal.clone()])?;
        stream.extend_from_slice(&sign_event(&ixn, &root_k0.pair, &[])?);
        prior_said = ixn.said().clone();
    }
    Ok(verifier.verify_kel_stream(&stream)?)
}

fn build_b3_c_fixture(verifier: Verifier) -> Result<CascadeFixture, Box<dyn std::error::Error>> {
    let (root_k0, root_k1) = (gen_key()?, gen_key()?);
    let (mid_k0, mid_k1, mid_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (leaf_k0, leaf_k1, leaf_k2, leaf_k3) = (gen_key()?, gen_key()?, gen_key()?, gen_key()?);

    let root_icp = build_simple_icp(&root_k0, &root_k1)?;
    let root_aid = root_icp.identifier().ok_or("root aid")?;
    let mid_dip = build_simple_dip(&root_aid, &mid_k0, &mid_k1)?;
    let mid_aid = mid_dip.identifier().ok_or("mid aid")?;
    let leaf_dip = build_simple_dip(&mid_aid, &leaf_k0, &leaf_k1)?;
    let leaf_aid = leaf_dip.identifier().ok_or("leaf aid")?;

    let leaf_drt_old = build_simple_drt(&leaf_aid, leaf_dip.said(), 1, &leaf_k1, &leaf_k2, vec![])?;
    let leaf_drt_new = build_simple_drt(&leaf_aid, leaf_dip.said(), 1, &leaf_k1, &leaf_k3, vec![])?;
    let leaf_drt_c = build_simple_drt(&leaf_aid, leaf_dip.said(), 1, &leaf_k1, &leaf_k0, vec![])?;

    let mid_ixn_1 = build_anchor_ixn(
        &mid_aid,
        mid_dip.said(),
        1,
        vec![event_seal(&leaf_dip, &leaf_aid, 0)],
    )?;
    let mid_ixn_2 = build_anchor_ixn(
        &mid_aid,
        mid_ixn_1.said(),
        2,
        vec![event_seal(&leaf_drt_old, &leaf_aid, 1)],
    )?;
    let mid_first_drt = build_simple_drt(
        &mid_aid,
        mid_ixn_1.said(),
        2,
        &mid_k1,
        &mid_k2,
        vec![event_seal(&leaf_drt_new, &leaf_aid, 1)],
    )?;
    let mid_second_drt = build_simple_drt(
        &mid_aid,
        mid_ixn_1.said(),
        2,
        &mid_k1,
        &mid_k0,
        vec![event_seal(&leaf_drt_c, &leaf_aid, 1)],
    )?;

    let root_kel = build_root_anchor_kel(
        verifier,
        &root_icp,
        &root_aid,
        &root_k0,
        &[
            event_seal(&mid_dip, &mid_aid, 0),
            event_seal(&mid_first_drt, &mid_aid, 2),
            event_seal(&mid_second_drt, &mid_aid, 2),
        ],
    )?;

    let mid_dip_frame = sign_event(&mid_dip, &mid_k0.pair, &[])?;
    let mid_ixn_1_frame = sign_event(&mid_ixn_1, &mid_k0.pair, &[])?;
    let mid_ixn_2_frame = sign_event(&mid_ixn_2, &mid_k0.pair, &[])?;
    let mid_first_frame = sign_event(&mid_first_drt, &mid_k1.pair, &[])?;
    let mid_second_frame = sign_event(&mid_second_drt, &mid_k1.pair, &[])?;

    let mid_before_b3 = verifier.verify_delegated_kel_stream(
        &concat(&[&mid_dip_frame, &mid_ixn_1_frame, &mid_ixn_2_frame]),
        &root_kel,
    )?;
    let mid_after_b3 = verifier.verify_delegated_kel_stream(
        &concat(&[
            &mid_dip_frame,
            &mid_ixn_1_frame,
            &mid_ixn_2_frame,
            &mid_first_frame,
        ]),
        &root_kel,
    )?;
    let mid_after_c = verifier.verify_delegated_kel_stream(
        &concat(&[
            &mid_dip_frame,
            &mid_ixn_1_frame,
            &mid_first_frame,
            &mid_second_frame,
        ]),
        &root_kel,
    )?;

    Ok(CascadeFixture {
        root_kel,
        mid_before_b3,
        mid_after_b3,
        mid_after_c,
        leaf_dip_frame: sign_event(&leaf_dip, &leaf_k0.pair, &[])?,
        leaf_drt_old_frame: sign_event(&leaf_drt_old, &leaf_k1.pair, &[])?,
        leaf_drt_new_frame: sign_event(&leaf_drt_new, &leaf_k1.pair, &[])?,
        leaf_drt_c_frame: sign_event(&leaf_drt_c, &leaf_k1.pair, &[])?,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn delegated_recovery_rule_b3_and_rule_c_multi_level_cascade() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let fx = build_b3_c_fixture(verifier)?;

    let leaf_incumbent_b3 = verifier.verify_delegated_kel_stream(
        &concat(&[&fx.leaf_dip_frame, &fx.leaf_drt_old_frame]),
        &fx.mid_before_b3,
    )?;
    assert_eq!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_b3,
            &fx.leaf_drt_new_frame,
            &[&fx.mid_after_b3],
        )?,
        RecoveryVerdict::Supersedes
    );

    let leaf_incumbent_c = verifier.verify_delegated_kel_stream(
        &concat(&[&fx.leaf_dip_frame, &fx.leaf_drt_new_frame]),
        &fx.mid_after_b3,
    )?;
    assert_eq!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_c,
            &fx.leaf_drt_c_frame,
            &[&fx.mid_after_c],
        )?,
        RecoveryVerdict::Undecided
    );
    assert_eq!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_c,
            &fx.leaf_drt_c_frame,
            &[&fx.mid_after_c, &fx.root_kel],
        )?,
        RecoveryVerdict::Supersedes
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn unauthenticated_conflicts_and_bad_prior_digest_never_report_duplicity_or_supersedes()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (k0, k1, k2, attacker) = (gen_key()?, gen_key()?, gen_key()?, gen_key()?);

    let icp = build_simple_icp(&k0, &k1)?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_event(&icp, &k0.pair, &[])?;

    let ixn_1 = build_anchor_ixn(&aid, icp.said(), 1, vec![])?;
    let ixn_1_frame = sign_event(&ixn_1, &k0.pair, &[])?;

    let forged_ixn_1 = build_anchor_ixn(
        &aid,
        icp.said(),
        1,
        vec![Seal::Digest {
            d: icp.said().clone(),
        }],
    )?;
    let forged_ixn_1_frame = sign_event(&forged_ixn_1, &attacker.pair, &[])?;

    assert!(matches!(
        verifier.verify_kel_stream(&concat(&[&icp_frame, &ixn_1_frame, &forged_ixn_1_frame])),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));

    let kel = verifier.verify_kel_stream(&concat(&[&icp_frame, &ixn_1_frame]))?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&kel, &forged_ixn_1_frame, &[]),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));

    let future_ixn = build_anchor_ixn(&aid, ixn_1.said(), 2, vec![])?;
    let future_frame = sign_event(&future_ixn, &k0.pair, &[])?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&kel, &future_frame, &[]),
        Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingNotStale {
                incoming_sn: 2,
                state_sn: 1
            }
        ))
    ));

    let bad_p_rot = RotationBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(ixn_1.said().clone())
        .keys(vec![k1.vk.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let bad_p_rot_frame = sign_event(&bad_p_rot, &k1.pair, &[])?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&kel, &bad_p_rot_frame, &[]),
        Err(VerifyError::Rejected(Rejection::PriorDigestMismatch))
    ));
    Ok(())
}
