//! The controller lifecycle hands back its coordinates under role-branded types: who
//! controls a key event log, which device it delegated to, which event, and at which
//! sequence number.

use cesr::core::primitives::Number;
use cesr::core::version::CesrVersion;
use keri_codec::EventMessage;
use keri_events::{Identifier, Seal};
use selo_core::{
    ControllerAid, ControllerLedger, CustodyError, CustodyPhase, DeviceNodeAid, EventSaid,
    InceptionConfig, KeyAlgorithm, LastPromotedRotation, PendingRotation, PromotionReceipt,
    RotationCommandId, RotationPhase, RotationPlan, RotationTransitionError, SecretSeed,
    SequenceNo, SoftwareCustody, delegate_incept, finalize_rotation, incept, interact,
    prepare_rotation,
};
use selo_verify::{DEFAULT_CESR_FRAME_LIMITS, VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

fn seed_from_byte(tag: u8) -> Result<SecretSeed, CustodyError> {
    let mut raw = [tag; 32];
    raw[0] = tag.wrapping_add(1);
    raw[31] = tag.wrapping_mul(3).wrapping_add(7);
    SecretSeed::from_bytes(&mut raw)
}

fn command(tag: u8) -> Result<RotationCommandId, RotationTransitionError> {
    let mut raw = [0u8; 16];
    raw[0] = tag;
    RotationCommandId::new(raw)
}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

#[test]
fn an_incepted_identity_is_a_controller_named_by_its_inception() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(61)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let kel = verifier().verify_kel_stream(incepted.inception_frame.as_bytes())?;

    assert_eq!(
        incepted.aid,
        ControllerAid::incepted_by(&incepted.inception_said)
    );
    assert_eq!(
        incepted.aid.as_identifier(),
        &Identifier::SelfAddressing(incepted.inception_said.as_said().clone())
    );
    assert_eq!(incepted.aid.as_identifier(), kel.state().prefix());
    assert_eq!(incepted.inception_said.as_said(), kel.state().latest_said());

    let ledger: &ControllerLedger = &incepted.controller;
    assert_eq!(ledger.aid(), &incepted.aid);
    assert_eq!(ledger.delegator(), None);
    assert_eq!(ledger.latest_said(), &incepted.inception_said);
    assert_eq!(ledger.committed_sn(), SequenceNo::ZERO);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_delegated_inception_names_a_device_and_the_controller_that_delegates() -> TestOutcome {
    let root_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(62)?)?;
    let root = incept(
        &root_custody,
        &InceptionConfig::from_custody(&root_custody)?,
    )?;
    let device_custody = SoftwareCustody::from_seed(KeyAlgorithm::Secp256r1, seed_from_byte(63)?)?;

    let delegated = delegate_incept(
        root.aid.clone(),
        &device_custody,
        &InceptionConfig::from_custody(&device_custody)?,
    )?;

    assert_eq!(
        delegated.aid,
        DeviceNodeAid::incepted_by(&delegated.inception_said)
    );
    assert_eq!(delegated.delegator, root.aid);
    assert_ne!(delegated.aid.as_identifier(), root.aid.as_identifier());
    assert_eq!(delegated.controller.delegator(), Some(&root.aid));
    assert_eq!(
        delegated.controller.aid(),
        &ControllerAid::incepted_by(&delegated.inception_said)
    );
    assert_eq!(
        delegated.controller.latest_said(),
        &delegated.inception_said
    );
    assert_eq!(
        delegated.anchor_seal,
        Seal::Event {
            i: delegated.aid.as_identifier().clone(),
            s: Number::new(0),
            d: delegated.inception_said.as_said().clone(),
        }
    );
    Ok(())
}

struct PreparedRotation {
    custody: SoftwareCustody,
    ledger: ControllerLedger,
    stream: Vec<u8>,
    aid: ControllerAid,
    inception_said: EventSaid,
    command_id: RotationCommandId,
    pending: PendingRotation,
}

fn prepared_rotation(seed: u8) -> Result<PreparedRotation, Box<dyn core::error::Error>> {
    let mut custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(seed)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut ledger = incepted.controller;
    let stream = incepted.inception_frame.as_bytes().to_vec();
    let kel = verifier().verify_kel_stream(&stream)?;
    let command_id = command(1)?;
    let pending = prepare_rotation(
        &mut ledger,
        &mut custody,
        &kel,
        &RotationPlan::new(command_id, KeyAlgorithm::Ed25519),
    )?;
    Ok(PreparedRotation {
        custody,
        ledger,
        stream,
        aid: incepted.aid,
        inception_said: incepted.inception_said,
        command_id,
        pending,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_prepared_rotation_carries_branded_coordinates_through_custody_and_the_ledger() -> TestOutcome {
    let PreparedRotation {
        custody,
        ledger,
        aid,
        inception_said,
        command_id,
        pending,
        ..
    } = prepared_rotation(64)?;
    let first = SequenceNo::new(1);

    assert_eq!(pending.aid(), &aid);
    assert_eq!(pending.prior_said(), &inception_said);
    assert_ne!(pending.rotation_said(), &inception_said);
    assert_eq!(pending.next_sn(), first);
    assert_eq!(
        pending.anchor_seal(),
        Seal::Event {
            i: aid.as_identifier().clone(),
            s: Number::new(1),
            d: pending.rotation_said().as_said().clone(),
        }
    );
    assert_eq!(
        custody.phase(),
        CustodyPhase::Staged {
            command_id,
            next_sn: first,
        }
    );
    assert_eq!(
        ledger.rotation_phase(),
        RotationPhase::Prepared {
            active_generation: 0,
            committed_sn: SequenceNo::ZERO,
            command_id,
            next_sn: first,
        }
    );
    let Some(target) = custody.staged_abandon_target() else {
        return Err("a staged rotation has an abandon target".into());
    };
    assert_eq!(target.aid(), &aid);
    assert_eq!(target.prior_said(), &inception_said);
    assert_eq!(target.next_sn(), first);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_finalized_rotation_reports_the_coordinate_the_log_committed() -> TestOutcome {
    let PreparedRotation {
        mut custody,
        mut ledger,
        mut stream,
        aid,
        command_id,
        pending,
        ..
    } = prepared_rotation(67)?;
    let first = SequenceNo::new(1);
    stream.extend_from_slice(pending.rotation_frame().as_bytes());
    let rotated = verifier().verify_kel_stream(&stream)?;

    let finalized = finalize_rotation(&mut ledger, &mut custody, &rotated, command_id)?;

    assert_eq!(finalized.aid, aid);
    assert_eq!(&finalized.rotation_said, pending.rotation_said());
    assert_eq!(finalized.committed_sn, first);
    assert_eq!(finalized.receipt, PromotionReceipt::Promoted);
    assert_eq!(ledger.committed_sn(), first);
    assert_eq!(ledger.latest_said(), pending.rotation_said());
    assert_eq!(
        ledger.last_promoted(),
        Some(&LastPromotedRotation::new(
            command_id,
            1,
            first,
            pending.rotation_said().clone(),
        ))
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn an_interaction_reports_the_coordinate_of_the_event_it_signed() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(65)?)?;
    let mut incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let kel = verifier().verify_kel_stream(incepted.inception_frame.as_bytes())?;

    let anchored = interact(&mut incepted.controller, &custody, &kel, Vec::new())?;

    let (message, rest) = EventMessage::parse_with_genus(
        anchored.interaction_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    assert_eq!(rest.len(), 0);
    assert_eq!(anchored.aid, incepted.aid);
    assert_eq!(anchored.sn, SequenceNo::new(1));
    assert_eq!(
        anchored.interaction_said,
        EventSaid::new(message.event().said().clone().into_static())
    );
    Ok(())
}

#[test]
fn a_promotion_record_keeps_its_stored_form() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed_from_byte(66)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let largest = SequenceNo::new(u128::MAX);
    let record =
        LastPromotedRotation::new(command(9)?, 1, largest, incepted.inception_said.clone());

    let stored = serde_json::to_string(&record)?;

    assert_eq!(
        stored,
        format!(
            "{{\"command_id\":[9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],\"promoted_generation\":1,\
             \"committed_sn\":340282366920938463463374607431768211455,\"rotation_said\":\"{}\"}}",
            incepted.inception_said.to_qb64()
        )
    );
    let reread: LastPromotedRotation = serde_json::from_str(&stored)?;
    assert_eq!(reread, record);
    assert_eq!(reread.committed_sn(), largest);
    assert_eq!(reread.rotation_said(), &incepted.inception_said);
    Ok(())
}
