//! Delegated KEL (`dip`/`drt`), multi-level delegation, K4 `DoNotDelegate` order,
//! superseding recovery (Rules A, B1, B2, B3, C), and authenticated conflict tests.

use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use keri::{DelegationError, EvidenceError, Rejection, StructuralError};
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

struct GeneratedWitness {
    pair: KeyPair<Ed25519>,
    prefix: BasicPrefix<'static>,
}

fn gen_witness() -> Result<GeneratedWitness, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok(GeneratedWitness { pair, prefix })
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
        &DelegationMisuseCases {
            root_kel: &root_kel,
            root_aid: &root_aid,
            root_icp_said: root_icp.said(),
            root_icp_frame: &root_icp_frame,
            root_k1: &root_k1,
            mid_aid: &mid_aid,
            mid_tail_said: mid_ixn_2.said(),
            mid_stream: &concat(&[&mid_dip_frame, &mid_drt_frame, &mid_ixn_2_frame]),
            mid_dip_frame: &mid_dip_frame,
            mid_k2: &mid_k2,
        },
    )
}

struct DelegationMisuseCases<'a> {
    root_kel: &'a VerifiedKel,
    root_aid: &'a Identifier<'static>,
    root_icp_said: &'a Said<'static>,
    root_icp_frame: &'a [u8],
    root_k1: &'a GeneratedKey,
    mid_aid: &'a Identifier<'static>,
    mid_tail_said: &'a Said<'static>,
    mid_stream: &'a [u8],
    mid_dip_frame: &'a [u8],
    mid_k2: &'a GeneratedKey,
}

fn assert_delegation_misuse_rejected(
    verifier: Verifier,
    cases: &DelegationMisuseCases<'_>,
) -> TestOutcome {
    assert!(matches!(
        verifier.verify_kel_stream(cases.mid_dip_frame),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::EvidenceRequired
        )))
    ));
    assert!(matches!(
        verifier.verify_delegated_kel_stream(cases.root_icp_frame, cases.root_kel),
        Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::NotDelegatedInception
        )))
    ));

    let bad_rot = RotationBuilder::new()
        .prefix(cases.mid_aid.clone())
        .prior_event_said(cases.mid_tail_said.clone())
        .keys(vec![cases.mid_k2.vk.clone()])
        .prior_witnesses(vec![])
        .sn(3)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let bad_rot_frame = sign_event(&bad_rot, &cases.mid_k2.pair, &[])?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[cases.mid_stream, &bad_rot_frame]),
            cases.root_kel
        ),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::PlainRotationOnDelegatedState
        )))
    ));

    let bad_drt = build_simple_drt(
        cases.root_aid,
        cases.root_icp_said,
        1,
        cases.root_k1,
        cases.root_k1,
        vec![],
    )?;
    let bad_drt_frame = sign_event(&bad_drt, &cases.root_k1.pair, &[])?;
    assert!(matches!(
        verifier.verify_kel_stream(&concat(&[cases.root_icp_frame, &bad_drt_frame])),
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

    let del_ixn_frame = sign_event(&del_ixn, &del_k0.pair, &[])?;
    let del_rot_frame = sign_event(&del_rot, &del_k1.pair, &[])?;
    let del_kel =
        verifier.verify_kel_stream(&concat(&[&del_icp_frame, &del_ixn_frame, &del_rot_frame]))?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(&sub_dip_frame, &del_kel),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound
        )))
    ));

    // Re-anchoring the same dip after recovery MUST succeed with the new active anchor coordinate
    // (proving anchor_index pruned the superseded sn=1 entry on recovery rewind).
    let del_reanchor = build_anchor_ixn(
        &del_aid,
        del_rot.said(),
        2,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;
    let del_kel_reanchored = verifier.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &del_ixn_frame,
        &del_rot_frame,
        &sign_event(&del_reanchor, &del_k1.pair, &[])?,
    ]))?;
    let sub_kel = verifier.verify_delegated_kel_stream(&sub_dip_frame, &del_kel_reanchored)?;
    assert_eq!(
        sub_kel
            .events()
            .first()
            .and_then(|ev| ev.delegation_anchor())
            .map(|c| c.sn().value()),
        Some(2)
    );
    assert_eq!(
        sub_kel
            .events()
            .first()
            .and_then(|ev| ev.delegation_anchor())
            .map(selo_verify::EventCoordinate::said),
        Some(del_reanchor.said())
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn recovery_with_witness_change_detached_rct_uses_post_cut_add_witness_set() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let (k0, k1, k2) = (gen_key()?, gen_key()?, gen_key()?);
    let w0 = gen_witness()?;
    let w1 = gen_witness()?;
    let (w0_key, w0_prefix) = (w0.pair, w0.prefix);
    let (w1_key, w1_prefix) = (w1.pair, w1.prefix);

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

    // Stream Undecided path: challenger anchored at earlier delegator sn=2 vs incumbent at sn=3
    // reaches SameSnVerdict::Undecided; valid sig -> UndecidedRecovery, forged sig -> UnauthenticatedConflict.
    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[&sub_dip_frame, &challenger_frame, &incumbent_frame]),
            &del_kel_b1,
        ),
        Err(VerifyError::UndecidedRecovery { sn: 1 })
    ));
    let forged_incumbent_frame = sign_event(&incumbent_drt, &del_k0.pair, &[])?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[&sub_dip_frame, &challenger_frame, &forged_incumbent_frame]),
            &del_kel_b1,
        ),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));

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
    leaf_drt_c_forged_frame: Vec<u8>,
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
        leaf_drt_c_forged_frame: sign_event(&leaf_drt_c, &root_k0.pair, &[])?,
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
    // Anchored Undecided challenger with junk controller signature MUST fail with UnauthenticatedConflict.
    assert!(matches!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_c,
            &fx.leaf_drt_c_forged_frame,
            &[&fx.mid_after_c],
        ),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));
    assert_eq!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_c,
            &fx.leaf_drt_c_frame,
            &[&fx.mid_after_c, &fx.root_kel],
        )?,
        RecoveryVerdict::Supersedes
    );
    // Unrelated ancestor KEL at level 1 MUST fail loudly with DelegatorMismatch, not silent Undecided.
    assert!(matches!(
        verifier.verify_same_sn_contest(
            &leaf_incumbent_c,
            &fx.leaf_drt_c_frame,
            &[&fx.mid_after_c, &leaf_incumbent_c],
        ),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::DelegatorMismatch
        )))
    ));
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

struct BasicIcpFixture {
    frame: Vec<u8>,
    aid: Identifier<'static>,
    said: Said<'static>,
}

fn build_basic_icp_at_sn(
    controller: &GeneratedKey,
    next: Option<&GeneratedKey>,
    sn_hex: &str,
) -> Result<BasicIcpFixture, Box<dyn std::error::Error>> {
    let basic_aid = controller.vk.to_qb64();
    let placeholder = "#".repeat(44);
    let (nt, next_field) = match next {
        Some(n) => ("1", format!("[\"{}\"]", n.next_digest.to_qb64())),
        None => ("0", "[]".to_string()),
    };
    let draft = format!(
        "{{\"v\":\"KERI10JSON000000_\",\"t\":\"icp\",\"d\":\"{placeholder}\",\"i\":\"{basic_aid}\",\"s\":\"{sn_hex}\",\"kt\":\"1\",\"k\":[\"{basic_aid}\"],\"nt\":\"{nt}\",\"n\":{next_field},\"bt\":\"0\",\"b\":[],\"c\":[],\"a\":[]}}"
    );
    let sized = draft.replacen("000000", &format!("{:06x}", draft.len()), 1);
    let computed_matter = digest(DigestCode::Blake3_256, sized.as_bytes())?;
    let body = sized.replacen(&placeholder, &computed_matter.to_qb64(), 1);
    let sig = controller
        .pair
        .sign_indexed(body.as_bytes(), 0, IndexMode::Both)?;
    let mut frame = body.into_bytes();
    frame.extend_from_slice(&CounterCodeV1::ControllerIdxSigs.encode_count_auto(1)?);
    frame.extend_from_slice(sig.to_qb64().as_bytes());
    let aid = Identifier::Basic(BasicPrefix::from_matter(
        controller.vk.as_matter().clone().into_static(),
    ));
    let said = Said::from_matter(computed_matter.into_static());
    Ok(BasicIcpFixture { frame, aid, said })
}

#[test]
#[cfg_attr(miri, ignore)]
fn revoked_basic_genesis_key_cannot_forge_sn_gt_zero_icp_duplicity() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (k0, k1, k2) = (gen_key()?, gen_key()?, gen_key()?);

    let genesis = build_basic_icp_at_sn(&k0, Some(&k1), "0")?;
    let (icp_frame, aid, icp_said) = (genesis.frame, genesis.aid, genesis.said);

    let rot = RotationBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp_said)
        .keys(vec![k1.vk.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let rot_frame = sign_event(&rot, &k1.pair, &[])?;

    let ixn_2 = build_anchor_ixn(&aid, rot.said(), 2, vec![])?;
    let ixn_2_frame = sign_event(&ixn_2, &k1.pair, &[])?;

    // Revoked genesis key k0 crafts an illegal `icp` at sn = 2.
    let forged_icp_sn2 = build_basic_icp_at_sn(&k0, None, "2")?.frame;

    assert!(matches!(
        verifier.verify_kel_stream(&concat(&[
            &icp_frame,
            &rot_frame,
            &ixn_2_frame,
            &forged_icp_sn2
        ])),
        Err(VerifyError::UnauthenticatedConflict {
            sn: 2,
            cause: Rejection::Structural(StructuralError::NonZeroGenesisSn { sn: 2 })
        })
    ));

    let kel = verifier.verify_kel_stream(&concat(&[&icp_frame, &rot_frame, &ixn_2_frame]))?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&kel, &forged_icp_sn2, &[]),
        Err(VerifyError::UnauthenticatedConflict {
            sn: 2,
            cause: Rejection::Structural(StructuralError::NonZeroGenesisSn { sn: 2 })
        })
    ));
    Ok(())
}

struct TwoDrtDelegatedFixture {
    del_aid: Identifier<'static>,
    del_k1: GeneratedKey,
    del_k2: GeneratedKey,
    del_prefix_through_2: Vec<u8>,
    del_ixn_2_said: Said<'static>,
    del_ixn_3_frame: Vec<u8>,
    del_kel: VerifiedKel,
    sub_aid: Identifier<'static>,
    sub_dip_said: Said<'static>,
    sub_drt_1_said: Said<'static>,
    sub_k1: GeneratedKey,
    sub_k2: GeneratedKey,
    sub_k3: GeneratedKey,
    sub_stream: Vec<u8>,
    sub_drt_2_frame: Vec<u8>,
    sub_kel: VerifiedKel,
}

fn build_two_drt_delegated_fixture(
    verifier: Verifier,
) -> Result<TwoDrtDelegatedFixture, Box<dyn std::error::Error>> {
    let (del_k0, del_k1, del_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (sub_k0, sub_k1, sub_k2, sub_k3) = (gen_key()?, gen_key()?, gen_key()?, gen_key()?);

    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("del aid")?;
    let del_icp_frame = sign_event(&del_icp, &del_k0.pair, &[])?;

    let sub_dip = build_simple_dip(&del_aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &sub_k0.pair, &[])?;
    let del_ixn_1 = build_anchor_ixn(
        &del_aid,
        del_icp.said(),
        1,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;
    let del_ixn_1_frame = sign_event(&del_ixn_1, &del_k0.pair, &[])?;

    let sub_drt_1 = build_simple_drt(&sub_aid, sub_dip.said(), 1, &sub_k1, &sub_k2, vec![])?;
    let sub_drt_1_frame = sign_event(&sub_drt_1, &sub_k1.pair, &[])?;
    let del_ixn_2 = build_anchor_ixn(
        &del_aid,
        del_ixn_1.said(),
        2,
        vec![event_seal(&sub_drt_1, &sub_aid, 1)],
    )?;
    let del_ixn_2_frame = sign_event(&del_ixn_2, &del_k0.pair, &[])?;

    let sub_drt_2 = build_simple_drt(&sub_aid, sub_drt_1.said(), 2, &sub_k2, &sub_k3, vec![])?;
    let sub_drt_2_frame = sign_event(&sub_drt_2, &sub_k2.pair, &[])?;
    let del_ixn_3 = build_anchor_ixn(
        &del_aid,
        del_ixn_2.said(),
        3,
        vec![event_seal(&sub_drt_2, &sub_aid, 2)],
    )?;
    let del_ixn_3_frame = sign_event(&del_ixn_3, &del_k0.pair, &[])?;

    let del_prefix_through_2 = concat(&[&del_icp_frame, &del_ixn_1_frame, &del_ixn_2_frame]);
    let del_kel =
        verifier.verify_kel_stream(&concat(&[&del_prefix_through_2, &del_ixn_3_frame]))?;
    let sub_stream = concat(&[&sub_dip_frame, &sub_drt_1_frame, &sub_drt_2_frame]);
    let sub_kel = verifier.verify_delegated_kel_stream(&sub_stream, &del_kel)?;

    Ok(TwoDrtDelegatedFixture {
        del_aid,
        del_k1,
        del_k2,
        del_prefix_through_2,
        del_ixn_2_said: del_ixn_2.said().clone(),
        del_ixn_3_frame,
        del_kel,
        sub_aid,
        sub_dip_said: sub_dip.said().clone(),
        sub_drt_1_said: sub_drt_1.said().clone(),
        sub_k1,
        sub_k2,
        sub_k3,
        sub_stream,
        sub_drt_2_frame,
        sub_kel,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn historical_drt_duplicity_duplicate_drt_and_contest_policy_checks() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let fx = build_two_drt_delegated_fixture(verifier)?;

    // Historical conflicting drt at sn = 1 (< last_est_sn = 2) MUST report Duplicitous, NOT SealNotFound.
    let sub_drt_1_alt = build_simple_drt(
        &fx.sub_aid,
        &fx.sub_dip_said,
        1,
        &fx.sub_k1,
        &fx.sub_k3,
        vec![Seal::Digest {
            d: fx.sub_dip_said.clone(),
        }],
    )?;
    let sub_drt_1_alt_frame = sign_event(&sub_drt_1_alt, &fx.sub_k1.pair, &[])?;
    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[&fx.sub_stream, &sub_drt_1_alt_frame]),
            &fx.del_kel
        ),
        Err(VerifyError::DuplicitousEvent { sn: 1, .. })
    ));
    assert!(matches!(
        verifier.verify_same_sn_contest(&fx.sub_kel, &sub_drt_1_alt_frame, &[&fx.del_kel]),
        Ok(RecoveryVerdict::Duplicitous { .. })
    ));

    // Duplicate drt_2 after delegator supersedes del_ixn_3 MUST return Duplicate, NOT SealNotFound.
    let del_rot_3 = RotationBuilder::new()
        .prefix(fx.del_aid.clone())
        .prior_event_said(fx.del_ixn_2_said.clone())
        .keys(vec![fx.del_k1.vk.clone()])
        .prior_witnesses(vec![])
        .sn(3)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![fx.del_k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let del_kel_superseded = verifier.verify_kel_stream(&concat(&[
        &fx.del_prefix_through_2,
        &fx.del_ixn_3_frame,
        &sign_event(&del_rot_3, &fx.del_k1.pair, &[])?,
    ]))?;
    assert_eq!(
        verifier.verify_same_sn_contest(
            &fx.sub_kel,
            &fx.sub_drt_2_frame,
            &[&del_kel_superseded]
        )?,
        RecoveryVerdict::Duplicate
    );

    // Wrong prefix drt -> IncomingIdentifierMismatch BEFORE build_verified_contest_chain.
    let wrong_prefix_drt = build_simple_drt(
        &fx.del_aid,
        &fx.del_ixn_2_said,
        2,
        &fx.del_k1,
        &fx.del_k2,
        vec![],
    )?;
    let wrong_prefix_drt_frame = sign_event(&wrong_prefix_drt, &fx.del_k1.pair, &[])?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&fx.sub_kel, &wrong_prefix_drt_frame, &[&fx.del_kel]),
        Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingIdentifierMismatch
        ))
    ));
    let other_k0 = gen_key()?;
    let other_kel = verifier.verify_kel_stream(&sign_event(
        &build_simple_icp(&other_k0, &fx.del_k2)?,
        &other_k0.pair,
        &[],
    )?)?;
    let sub_drt_2_alt = build_simple_drt(
        &fx.sub_aid,
        &fx.sub_drt_1_said,
        2,
        &fx.sub_k2,
        &fx.sub_k1,
        vec![Seal::Digest {
            d: fx.sub_drt_1_said.clone(),
        }],
    )?;
    let sub_drt_2_alt_frame = sign_event(&sub_drt_2_alt, &fx.sub_k2.pair, &[])?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&fx.sub_kel, &sub_drt_2_alt_frame, &[&other_kel]),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::DelegatorMismatch
        )))
    ));
    let depth_1 = Verifier::new(VerificationPolicy::standard().max_delegation_depth(1));
    assert!(matches!(
        depth_1.verify_same_sn_contest(
            &fx.sub_kel,
            &sub_drt_2_alt_frame,
            &[&fx.del_kel, &other_kel]
        ),
        Err(VerifyError::DelegationDepthExceeded { limit: 1 })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn anchored_unauthenticated_drt_challenger_fails_as_unauthenticated_conflict() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1, sub_k2, attacker) = (gen_key()?, gen_key()?, gen_key()?, gen_key()?);

    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("del aid")?;
    let del_icp_frame = sign_event(&del_icp, &del_k0.pair, &[])?;

    let sub_dip = build_simple_dip(&del_aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &sub_k0.pair, &[])?;

    // Challenger anchored earlier in the same delegator event (Rule B2 -> Yields),
    // signed by an unauthenticated attacker key.
    let drt_earlier = build_simple_drt(&sub_aid, sub_dip.said(), 1, &sub_k1, &sub_k2, vec![])?;
    let forged_earlier_frame = sign_event(&drt_earlier, &attacker.pair, &[])?;

    // Incumbent anchored later in the same delegator event (higher seal position).
    let drt_later = build_simple_drt(
        &sub_aid,
        sub_dip.said(),
        1,
        &sub_k1,
        &sub_k2,
        vec![Seal::Digest {
            d: sub_dip.said().clone(),
        }],
    )?;
    let drt_later_frame = sign_event(&drt_later, &sub_k1.pair, &[])?;

    let del_ixn_1 = build_anchor_ixn(
        &del_aid,
        del_icp.said(),
        1,
        vec![
            event_seal(&sub_dip, &sub_aid, 0),
            event_seal(&drt_earlier, &sub_aid, 1),
            event_seal(&drt_later, &sub_aid, 1),
        ],
    )?;
    let del_kel = verifier.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &sign_event(&del_ixn_1, &del_k0.pair, &[])?,
    ]))?;

    assert!(matches!(
        verifier.verify_delegated_kel_stream(
            &concat(&[&sub_dip_frame, &drt_later_frame, &forged_earlier_frame]),
            &del_kel
        ),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));

    let sub_kel = verifier
        .verify_delegated_kel_stream(&concat(&[&sub_dip_frame, &drt_later_frame]), &del_kel)?;
    assert!(matches!(
        verifier.verify_same_sn_contest(&sub_kel, &forged_earlier_frame, &[&del_kel]),
        Err(VerifyError::UnauthenticatedConflict { sn: 1, .. })
    ));
    Ok(())
}

#[test]
fn contest_witness_floor_and_plain_rot_precedence_on_delegated_kel() -> TestOutcome {
    let lax = Verifier::new(VerificationPolicy::standard());
    let strict = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1, sub_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let w0 = gen_witness()?;
    let fake_w = gen_witness()?;

    // Delegator has 0 witnesses; subordinate has 1 witness (min_verified_toad = 1).
    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("del aid")?;
    let del_icp_frame = sign_event(&del_icp, &del_k0.pair, &[])?;

    let sub_dip = DelegatedInceptionBuilder::new(del_aid.clone())
        .keys(vec![sub_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![sub_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0.prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &sub_k0.pair, &[(0, &w0.pair)])?;

    let del_ixn_1 = build_anchor_ixn(
        &del_aid,
        del_icp.said(),
        1,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;
    let del_kel = lax.verify_kel_stream(&concat(&[
        &del_icp_frame,
        &sign_event(&del_ixn_1, &del_k0.pair, &[])?,
    ]))?;
    let sub_kel = lax.verify_delegated_kel_stream(&sub_dip_frame, &del_kel)?;

    // Contest witness floor: kel has 0 witnesses -> InsufficientWitnessPolicy.
    assert!(matches!(
        strict.verify_same_sn_contest(&del_kel, &del_icp_frame, &[]),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));
    // Contest witness floor: sub_kel satisfies min_witnesses(1), but delegator has 0 -> InsufficientWitnessPolicy.
    assert!(matches!(
        strict.verify_same_sn_contest(&sub_kel, &sub_dip_frame, &[&del_kel]),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));

    // Plain rot with invalid witness removals on a delegated KEL MUST fail with PlainRotationOnDelegatedState.
    let bad_plain_rot = RotationBuilder::new()
        .prefix(sub_aid)
        .prior_event_said(sub_dip.said().clone())
        .keys(vec![sub_k1.vk.clone()])
        .prior_witnesses(vec![fake_w.prefix.clone()])
        .witness_removals(vec![fake_w.prefix])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![sub_k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    assert!(matches!(
        lax.verify_delegated_kel_stream(
            &concat(&[
                &sub_dip_frame,
                &sign_event(&bad_plain_rot, &sub_k1.pair, &[])?
            ]),
            &del_kel
        ),
        Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::PlainRotationOnDelegatedState
        )))
    ));
    Ok(())
}
