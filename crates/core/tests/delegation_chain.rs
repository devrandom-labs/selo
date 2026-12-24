//! A verified delegation chain branded with the roles its identifiers play in Selo.

use selo_core::{
    ControllerAid, InceptionConfig, KeyAlgorithm, SecretSeed, SequenceNo, SoftwareCustody,
    VerifiedDelegationChain, delegate_incept, incept, interact,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn custody(tag: u8) -> Result<SoftwareCustody, Box<dyn core::error::Error>> {
    let mut raw = [tag; 32];
    Ok(SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut raw)?,
    )?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_of_a_controller_and_its_device_is_branded_with_both_roles() -> TestOutcome {
    let root_custody = custody(0x61)?;
    let mut root = incept(
        &root_custody,
        &InceptionConfig::from_custody(&root_custody)?,
    )?;
    let root_at_inception = verifier().verify_kel_stream(root.inception_frame.as_bytes())?;
    let device_custody = custody(0x62)?;
    let device = delegate_incept(
        root.aid.clone(),
        &device_custody,
        &InceptionConfig::from_custody(&device_custody)?,
    )?;
    let anchor = interact(
        &mut root.controller,
        &root_custody,
        &root_at_inception,
        vec![device.anchor_seal.clone()],
    )?;
    let root_log = verifier().verify_kel_stream(
        &[
            root.inception_frame.as_bytes(),
            anchor.interaction_frame.as_bytes(),
        ]
        .concat(),
    )?;
    let device_log =
        verifier().verify_delegated_kel_stream(device.inception_frame.as_bytes(), &root_log)?;
    let verified = verifier().verify_delegation_chain(&device_log, &[&root_log])?;

    let chain = VerifiedDelegationChain::try_from(&verified)?;

    assert_eq!(chain.delegator(), &root.aid);
    assert_eq!(chain.delegatee(), &device.aid);
    assert_eq!(
        chain.authority_chain_saids(),
        [anchor.interaction_said].as_slice()
    );
    assert_eq!(chain.anchoring_kel_sn(), SequenceNo::new(1));
    assert_eq!(chain.min_expires_at(), None);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn chain_through_a_delegated_controller_lists_its_anchor_before_the_roots() -> TestOutcome {
    let root_custody = custody(0x71)?;
    let mut root = incept(
        &root_custody,
        &InceptionConfig::from_custody(&root_custody)?,
    )?;
    let root_at_inception = verifier().verify_kel_stream(root.inception_frame.as_bytes())?;
    let mid_custody = custody(0x72)?;
    let mut mid = delegate_incept(
        root.aid.clone(),
        &mid_custody,
        &InceptionConfig::from_custody(&mid_custody)?,
    )?;
    let root_anchor = interact(
        &mut root.controller,
        &root_custody,
        &root_at_inception,
        vec![mid.anchor_seal.clone()],
    )?;
    let root_log = verifier().verify_kel_stream(
        &[
            root.inception_frame.as_bytes(),
            root_anchor.interaction_frame.as_bytes(),
        ]
        .concat(),
    )?;
    let mid_at_inception =
        verifier().verify_delegated_kel_stream(mid.inception_frame.as_bytes(), &root_log)?;
    let mid_as_controller = ControllerAid::new(mid.aid.as_identifier().clone())?;
    let device_custody = custody(0x73)?;
    let device = delegate_incept(
        mid_as_controller.clone(),
        &device_custody,
        &InceptionConfig::from_custody(&device_custody)?,
    )?;
    // The middle controller idles for one event, so its anchor and the root's sit at
    // different sequence numbers.
    let mid_idle = interact(&mut mid.controller, &mid_custody, &mid_at_inception, vec![])?;
    let mid_idled = verifier().verify_delegated_kel_stream(
        &[
            mid.inception_frame.as_bytes(),
            mid_idle.interaction_frame.as_bytes(),
        ]
        .concat(),
        &root_log,
    )?;
    let mut mid_controller = mid.controller;
    mid_controller.observe_kel(&mid_idled)?;
    let mid_anchor = interact(
        &mut mid_controller,
        &mid_custody,
        &mid_idled,
        vec![device.anchor_seal.clone()],
    )?;
    let mid_log = verifier().verify_delegated_kel_stream(
        &[
            mid.inception_frame.as_bytes(),
            mid_idle.interaction_frame.as_bytes(),
            mid_anchor.interaction_frame.as_bytes(),
        ]
        .concat(),
        &root_log,
    )?;
    let device_log =
        verifier().verify_delegated_kel_stream(device.inception_frame.as_bytes(), &mid_log)?;
    let verified = verifier().verify_delegation_chain(&device_log, &[&mid_log, &root_log])?;

    let chain = VerifiedDelegationChain::try_from(&verified)?;

    assert_eq!(chain.delegator(), &mid_as_controller);
    assert_eq!(chain.delegatee(), &device.aid);
    assert_eq!(
        chain.authority_chain_saids(),
        [mid_anchor.interaction_said, root_anchor.interaction_said].as_slice()
    );
    assert_eq!(chain.anchoring_kel_sn(), SequenceNo::new(2));
    assert_eq!(chain.min_expires_at(), None);
    Ok(())
}
