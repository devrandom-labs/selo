//! Provenance of a verified delegation: which delegator events a delegate's authority rests
//! on, in which order, and every way a chain that is not whole is refused.

use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use keri::{DelegationError, Rejection};
use keri_codec::{DelegatedInceptionBuilder, InceptionBuilder, RotationBuilder};
use keri_events::{BasicPrefix, Identifier, Said, SigningThreshold};
use selo_verify::{
    VerificationPolicy, VerifiedDelegationChain, VerifiedKel, Verifier, VerifyError,
};

mod delegated_kel_fixtures;

use delegated_kel_fixtures::{
    GeneratedKey, build_anchor_ixn, build_simple_dip, build_simple_drt, build_simple_icp, concat,
    event_seal, gen_key, gen_witness, sign_event,
};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;
type ChainOutcome = Result<VerifiedDelegationChain, VerifyError>;

fn standard() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn refused_as(outcome: &ChainOutcome, reason: &DelegationError) -> bool {
    matches!(
        outcome,
        Err(VerifyError::Rejected(Rejection::Delegation(found))) if found == reason
    )
}

/// A root, the middle identifier it delegated to, and the leaf the middle delegated to.
///
/// The root anchors the middle's inception at sequence number 1 and its rotation at 2. The
/// middle anchors the leaf's inception at sequence number 3, so no two anchors of one chain
/// share a sequence number.
struct Lineage {
    root_aid: Identifier<'static>,
    mid_aid: Identifier<'static>,
    leaf_aid: Identifier<'static>,
    root: VerifiedKel,
    root_before_the_mid_rotated: VerifiedKel,
    mid_at_inception: VerifiedKel,
    mid: VerifiedKel,
    leaf: VerifiedKel,
    root_anchor_of_the_mid_inception: Said<'static>,
    root_anchor_of_the_mid_rotation: Said<'static>,
    mid_anchor_of_the_leaf_inception: Said<'static>,
}

fn lineage() -> Result<Lineage, Box<dyn std::error::Error>> {
    let verifier = standard();
    let (root_k0, root_k1) = (gen_key()?, gen_key()?);
    let (mid_k0, mid_k1, mid_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (leaf_k0, leaf_k1) = (gen_key()?, gen_key()?);

    let root_icp = build_simple_icp(&root_k0, &root_k1)?;
    let root_aid = root_icp.identifier().ok_or("root aid")?;
    let mid_dip = build_simple_dip(&root_aid, &mid_k0, &mid_k1)?;
    let mid_aid = mid_dip.identifier().ok_or("mid aid")?;
    let root_ixn_1 = build_anchor_ixn(
        &root_aid,
        root_icp.said(),
        1,
        vec![event_seal(&mid_dip, &mid_aid, 0)],
    )?;
    let mid_drt = build_simple_drt(&mid_aid, mid_dip.said(), 1, &mid_k1, &mid_k2, vec![])?;
    let root_ixn_2 = build_anchor_ixn(
        &root_aid,
        root_ixn_1.said(),
        2,
        vec![event_seal(&mid_drt, &mid_aid, 1)],
    )?;
    let mid_ixn_2 = build_anchor_ixn(&mid_aid, mid_drt.said(), 2, vec![])?;
    let leaf_dip = build_simple_dip(&mid_aid, &leaf_k0, &leaf_k1)?;
    let leaf_aid = leaf_dip.identifier().ok_or("leaf aid")?;
    let mid_ixn_3 = build_anchor_ixn(
        &mid_aid,
        mid_ixn_2.said(),
        3,
        vec![event_seal(&leaf_dip, &leaf_aid, 0)],
    )?;

    let root_icp_frame = sign_event(&root_icp, &root_k0.pair, &[])?;
    let root_ixn_1_frame = sign_event(&root_ixn_1, &root_k0.pair, &[])?;
    let root_ixn_2_frame = sign_event(&root_ixn_2, &root_k0.pair, &[])?;
    let mid_dip_frame = sign_event(&mid_dip, &mid_k0.pair, &[])?;

    let root = verifier.verify_kel_stream(&concat(&[
        &root_icp_frame,
        &root_ixn_1_frame,
        &root_ixn_2_frame,
    ]))?;
    let root_before_the_mid_rotated =
        verifier.verify_kel_stream(&concat(&[&root_icp_frame, &root_ixn_1_frame]))?;
    let mid_at_inception = verifier.verify_delegated_kel_stream(&mid_dip_frame, &root)?;
    let mid = verifier.verify_delegated_kel_stream(
        &concat(&[
            &mid_dip_frame,
            &sign_event(&mid_drt, &mid_k1.pair, &[])?,
            &sign_event(&mid_ixn_2, &mid_k1.pair, &[])?,
            &sign_event(&mid_ixn_3, &mid_k1.pair, &[])?,
        ]),
        &root,
    )?;
    let leaf =
        verifier.verify_delegated_kel_stream(&sign_event(&leaf_dip, &leaf_k0.pair, &[])?, &mid)?;

    Ok(Lineage {
        root_aid,
        mid_aid,
        leaf_aid,
        root,
        root_before_the_mid_rotated,
        mid_at_inception,
        mid,
        leaf,
        root_anchor_of_the_mid_inception: root_ixn_1.said().clone(),
        root_anchor_of_the_mid_rotation: root_ixn_2.said().clone(),
        mid_anchor_of_the_leaf_inception: mid_ixn_3.said().clone(),
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_of_one_delegator_names_the_event_that_anchors_the_delegates_inception() -> TestOutcome {
    let lineage = lineage()?;

    let chain = standard().verify_delegation_chain(&lineage.mid_at_inception, &[&lineage.root])?;

    assert_eq!(chain.delegator(), &lineage.root_aid);
    assert_eq!(chain.delegatee(), &lineage.mid_aid);
    assert_eq!(
        chain.authority_chain_saids(),
        [lineage.root_anchor_of_the_mid_inception].as_slice()
    );
    assert_eq!(chain.anchoring_kel_sn().value(), 1);
    assert_eq!(chain.min_expires_at(), None);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_names_the_anchor_of_the_delegates_latest_rotation_and_not_of_its_inception() -> TestOutcome
{
    let lineage = lineage()?;

    let chain = standard().verify_delegation_chain(&lineage.mid, &[&lineage.root])?;

    assert_eq!(chain.delegator(), &lineage.root_aid);
    assert_eq!(chain.delegatee(), &lineage.mid_aid);
    assert_eq!(
        chain.authority_chain_saids(),
        [lineage.root_anchor_of_the_mid_rotation].as_slice()
    );
    assert_eq!(chain.anchoring_kel_sn().value(), 2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_of_two_delegators_lists_anchors_from_the_nearest_delegator_to_the_root() -> TestOutcome {
    let lineage = lineage()?;

    let chain =
        standard().verify_delegation_chain(&lineage.leaf, &[&lineage.mid, &lineage.root])?;

    assert_eq!(chain.delegator(), &lineage.mid_aid);
    assert_eq!(chain.delegatee(), &lineage.leaf_aid);
    assert_eq!(
        chain.authority_chain_saids(),
        [
            lineage.mid_anchor_of_the_leaf_inception,
            lineage.root_anchor_of_the_mid_rotation
        ]
        .as_slice()
    );
    assert_eq!(chain.anchoring_kel_sn().value(), 3);
    assert_eq!(chain.min_expires_at(), None);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_whose_delegator_log_holds_no_anchor_is_refused_at_whichever_hop_lacks_it() -> TestOutcome {
    let lineage = lineage()?;
    let verifier = standard();

    let nearest_hop =
        verifier.verify_delegation_chain(&lineage.mid, &[&lineage.root_before_the_mid_rotated]);
    let root_hop = verifier.verify_delegation_chain(
        &lineage.leaf,
        &[&lineage.mid, &lineage.root_before_the_mid_rotated],
    );

    assert!(
        refused_as(&nearest_hop, &DelegationError::SealNotFound),
        "an unanchored rotation answered {nearest_hop:?}"
    );
    assert!(
        refused_as(&root_hop, &DelegationError::SealNotFound),
        "an unanchored middle delegator answered {root_hop:?}"
    );
    Ok(())
}

/// A delegator, the delegate whose inception it anchors at sequence number 1, and the same
/// delegator after a recovery rotation superseded that anchor and after it anchored anew.
struct RecoveredDelegator {
    delegate: VerifiedKel,
    delegator: VerifiedKel,
    recovered: VerifiedKel,
    reanchored: VerifiedKel,
    first_anchor: Said<'static>,
    second_anchor: Said<'static>,
}

fn recovered_delegator() -> Result<RecoveredDelegator, Box<dyn std::error::Error>> {
    let verifier = standard();
    let (del_k0, del_k1, del_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);

    let del_icp = build_simple_icp(&del_k0, &del_k1)?;
    let del_aid = del_icp.identifier().ok_or("delegator aid")?;
    let sub_dip = build_simple_dip(&del_aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("delegate aid")?;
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
    let del_reanchor = build_anchor_ixn(
        &del_aid,
        del_rot.said(),
        2,
        vec![event_seal(&sub_dip, &sub_aid, 0)],
    )?;

    let before_recovery = concat(&[
        &sign_event(&del_icp, &del_k0.pair, &[])?,
        &sign_event(&del_ixn, &del_k0.pair, &[])?,
    ]);
    let after_recovery = concat(&[&before_recovery, &sign_event(&del_rot, &del_k1.pair, &[])?]);
    let after_reanchoring = concat(&[
        &after_recovery,
        &sign_event(&del_reanchor, &del_k1.pair, &[])?,
    ]);

    let delegator = verifier.verify_kel_stream(&before_recovery)?;
    let delegate = verifier
        .verify_delegated_kel_stream(&sign_event(&sub_dip, &sub_k0.pair, &[])?, &delegator)?;
    Ok(RecoveredDelegator {
        delegate,
        delegator,
        recovered: verifier.verify_kel_stream(&after_recovery)?,
        reanchored: verifier.verify_kel_stream(&after_reanchoring)?,
        first_anchor: del_ixn.said().clone(),
        second_anchor: del_reanchor.said().clone(),
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_whose_anchor_a_delegator_recovery_superseded_is_refused_until_anchored_anew() -> TestOutcome
{
    let logs = recovered_delegator()?;
    let verifier = standard();

    let before = verifier.verify_delegation_chain(&logs.delegate, &[&logs.delegator])?;
    let superseded = verifier.verify_delegation_chain(&logs.delegate, &[&logs.recovered]);
    let anew = verifier.verify_delegation_chain(&logs.delegate, &[&logs.reanchored])?;

    assert_eq!(
        before.authority_chain_saids(),
        [logs.first_anchor].as_slice()
    );
    assert_eq!(before.anchoring_kel_sn().value(), 1);
    assert!(
        refused_as(&superseded, &DelegationError::SealNotFound),
        "a superseded anchor answered {superseded:?}"
    );
    assert_eq!(
        anew.authority_chain_saids(),
        [logs.second_anchor].as_slice()
    );
    assert_eq!(anew.anchoring_kel_sn().value(), 2);
    Ok(())
}

/// One signed inception of the basic-prefix identifier of `controller`, with `config` as the
/// JSON text of its configuration traits.
///
/// A basic prefix is the controller's key and commits to no inception, so two inceptions
/// that differ only in their traits name the same identifier.
struct BasicInception {
    frame: Vec<u8>,
    aid: Identifier<'static>,
    said: Said<'static>,
}

fn basic_inception(
    controller: &GeneratedKey,
    next: &GeneratedKey,
    config: &str,
) -> Result<BasicInception, Box<dyn std::error::Error>> {
    let basic_aid = controller.vk.to_qb64();
    let next_digest = next.next_digest.to_qb64();
    let placeholder = "#".repeat(44);
    let draft = format!(
        "{{\"v\":\"KERI10JSON000000_\",\"t\":\"icp\",\"d\":\"{placeholder}\",\"i\":\"{basic_aid}\",\"s\":\"0\",\"kt\":\"1\",\"k\":[\"{basic_aid}\"],\"nt\":\"1\",\"n\":[\"{next_digest}\"],\"bt\":\"0\",\"b\":[],\"c\":{config},\"a\":[]}}"
    );
    let sized = draft.replacen("000000", &format!("{:06x}", draft.len()), 1);
    let computed = digest(DigestCode::Blake3_256, sized.as_bytes())?;
    let body = sized.replacen(&placeholder, &computed.to_qb64(), 1);
    let signature = controller
        .pair
        .sign_indexed(body.as_bytes(), 0, IndexMode::Both)?;
    let mut frame = body.into_bytes();
    frame.extend_from_slice(&CounterCodeV1::ControllerIdxSigs.encode_count_auto(1)?);
    frame.extend_from_slice(signature.to_qb64().as_bytes());
    Ok(BasicInception {
        frame,
        aid: Identifier::Basic(BasicPrefix::from_matter(
            controller.vk.as_matter().clone().into_static(),
        )),
        said: Said::from_matter(computed.into_static()),
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_whose_delegator_log_forbids_delegation_is_denied() -> TestOutcome {
    let verifier = standard();
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);
    let allowing = basic_inception(&del_k0, &del_k1, "[]")?;
    let forbidding = basic_inception(&del_k0, &del_k1, "[\"DND\"]")?;
    let sub_dip = build_simple_dip(&allowing.aid, &sub_k0, &sub_k1)?;
    let sub_aid = sub_dip.identifier().ok_or("delegate aid")?;
    let anchor = |inception: &BasicInception| {
        build_anchor_ixn(
            &inception.aid,
            &inception.said,
            1,
            vec![event_seal(&sub_dip, &sub_aid, 0)],
        )
    };
    let allowing_anchor = anchor(&allowing)?;
    let allowing_log = verifier.verify_kel_stream(&concat(&[
        &allowing.frame,
        &sign_event(&allowing_anchor, &del_k0.pair, &[])?,
    ]))?;
    let forbidding_log = verifier.verify_kel_stream(&concat(&[
        &forbidding.frame,
        &sign_event(&anchor(&forbidding)?, &del_k0.pair, &[])?,
    ]))?;
    let delegate = verifier
        .verify_delegated_kel_stream(&sign_event(&sub_dip, &sub_k0.pair, &[])?, &allowing_log)?;

    let allowed = verifier.verify_delegation_chain(&delegate, &[&allowing_log])?;
    let forbidden = verifier.verify_delegation_chain(&delegate, &[&forbidding_log]);

    assert_eq!(allowing.aid, forbidding.aid);
    assert_eq!(
        allowed.authority_chain_saids(),
        [allowing_anchor.said().clone()].as_slice()
    );
    assert!(
        refused_as(&forbidden, &DelegationError::Denied),
        "a delegator that forbids delegation answered {forbidden:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_given_a_log_that_is_not_the_named_delegators_is_refused_at_either_hop() -> TestOutcome {
    let stranger = lineage()?;
    let lineage = lineage()?;
    let verifier = standard();

    let nearest_hop = verifier.verify_delegation_chain(&lineage.leaf, &[&lineage.root]);
    let root_hop = verifier.verify_delegation_chain(&lineage.leaf, &[&lineage.mid, &stranger.root]);

    assert!(
        refused_as(&nearest_hop, &DelegationError::DelegatorMismatch),
        "another identifier's log as the nearest delegator answered {nearest_hop:?}"
    );
    assert!(
        refused_as(&root_hop, &DelegationError::DelegatorMismatch),
        "another identifier's log as the root answered {root_hop:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_that_stops_before_an_undelegated_root_is_refused() -> TestOutcome {
    let lineage = lineage()?;
    let verifier = standard();

    let no_delegator = verifier.verify_delegation_chain(&lineage.leaf, &[]);
    let no_root = verifier.verify_delegation_chain(&lineage.leaf, &[&lineage.mid]);

    assert!(
        refused_as(&no_delegator, &DelegationError::EvidenceRequired),
        "a delegate without its delegator answered {no_delegator:?}"
    );
    assert!(
        refused_as(&no_root, &DelegationError::EvidenceRequired),
        "a chain ending at a delegated identifier answered {no_root:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_that_names_a_delegator_for_an_undelegated_identifier_is_refused() -> TestOutcome {
    let stranger = lineage()?;
    let lineage = lineage()?;
    let verifier = standard();

    let undelegated_alone = verifier.verify_delegation_chain(&lineage.root, &[]);
    let undelegated_subject = verifier.verify_delegation_chain(&lineage.root, &[&stranger.root]);
    let past_the_root =
        verifier.verify_delegation_chain(&lineage.mid, &[&lineage.root, &stranger.root]);

    assert!(
        refused_as(&undelegated_alone, &DelegationError::DelegatorUnknown),
        "an undelegated identifier answered {undelegated_alone:?}"
    );
    assert!(
        refused_as(&undelegated_subject, &DelegationError::DelegatorUnknown),
        "a delegator for an undelegated identifier answered {undelegated_subject:?}"
    );
    assert!(
        refused_as(&past_the_root, &DelegationError::DelegatorUnknown),
        "a delegator past the root answered {past_the_root:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_of_as_many_delegators_as_the_policy_allows_verifies_and_one_more_is_refused() -> TestOutcome
{
    let lineage = lineage()?;
    let two_deep = Verifier::new(VerificationPolicy::standard().max_delegation_depth(2));
    let one_deep = Verifier::new(VerificationPolicy::standard().max_delegation_depth(1));

    let within = two_deep.verify_delegation_chain(&lineage.leaf, &[&lineage.mid, &lineage.root])?;
    let beyond = one_deep.verify_delegation_chain(&lineage.leaf, &[&lineage.mid, &lineage.root]);

    assert_eq!(within.authority_chain_saids().len(), 2);
    assert!(
        matches!(
            beyond,
            Err(VerifyError::DelegationDepthExceeded { limit: 1 })
        ),
        "a chain one delegator too deep answered {beyond:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_over_a_log_below_the_witness_floor_is_refused_whichever_log_it_is() -> TestOutcome {
    let lax = standard();
    let strict = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let witness = gen_witness()?;
    let (del_k0, del_k1) = (gen_key()?, gen_key()?);
    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);

    // An unwitnessed delegator with a witnessed delegate.
    let bare_icp = build_simple_icp(&del_k0, &del_k1)?;
    let bare_aid = bare_icp.identifier().ok_or("bare delegator aid")?;
    let witnessed_dip = DelegatedInceptionBuilder::new(bare_aid.clone())
        .keys(vec![sub_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![sub_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![witness.prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let witnessed_sub_aid = witnessed_dip.identifier().ok_or("witnessed delegate aid")?;
    let bare_ixn = build_anchor_ixn(
        &bare_aid,
        bare_icp.said(),
        1,
        vec![event_seal(&witnessed_dip, &witnessed_sub_aid, 0)],
    )?;
    let bare_delegator = lax.verify_kel_stream(&concat(&[
        &sign_event(&bare_icp, &del_k0.pair, &[])?,
        &sign_event(&bare_ixn, &del_k0.pair, &[])?,
    ]))?;
    let witnessed_delegate = lax.verify_delegated_kel_stream(
        &sign_event(&witnessed_dip, &sub_k0.pair, &[(0, &witness.pair)])?,
        &bare_delegator,
    )?;

    // A witnessed delegator with an unwitnessed delegate.
    let witnessed_icp = InceptionBuilder::new()
        .keys(vec![del_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![del_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![witness.prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let witnessed_aid = witnessed_icp
        .identifier()
        .ok_or("witnessed delegator aid")?;
    let bare_dip = build_simple_dip(&witnessed_aid, &sub_k0, &sub_k1)?;
    let bare_sub_aid = bare_dip.identifier().ok_or("bare delegate aid")?;
    let witnessed_ixn = build_anchor_ixn(
        &witnessed_aid,
        witnessed_icp.said(),
        1,
        vec![event_seal(&bare_dip, &bare_sub_aid, 0)],
    )?;
    let witnessed_delegator = lax.verify_kel_stream(&concat(&[
        &sign_event(&witnessed_icp, &del_k0.pair, &[(0, &witness.pair)])?,
        &sign_event(&witnessed_ixn, &del_k0.pair, &[(0, &witness.pair)])?,
    ]))?;
    let bare_delegate = lax.verify_delegated_kel_stream(
        &sign_event(&bare_dip, &sub_k0.pair, &[])?,
        &witnessed_delegator,
    )?;

    let lax_chain = lax.verify_delegation_chain(&witnessed_delegate, &[&bare_delegator])?;
    let bare_delegator_refused =
        strict.verify_delegation_chain(&witnessed_delegate, &[&bare_delegator]);
    let bare_delegate_refused =
        strict.verify_delegation_chain(&bare_delegate, &[&witnessed_delegator]);

    assert_eq!(
        lax_chain.authority_chain_saids(),
        [bare_ixn.said().clone()].as_slice()
    );
    assert!(
        matches!(
            bare_delegator_refused,
            Err(VerifyError::InsufficientWitnessPolicy)
        ),
        "an unwitnessed delegator answered {bare_delegator_refused:?}"
    );
    assert!(
        matches!(
            bare_delegate_refused,
            Err(VerifyError::InsufficientWitnessPolicy)
        ),
        "an unwitnessed delegate answered {bare_delegate_refused:?}"
    );
    Ok(())
}
