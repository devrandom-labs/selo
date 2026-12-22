//! Single-frame authentication against an accepted prior key state, and
//! verified-signature discrimination between controller duplicity and a witness
//! serving an invalid frame.

mod kel_fixtures;

use cesr::crypto::{MlDsaParameterSet, SignatureAlgorithm};
use kel_fixtures::{
    ControllerKey, FixtureError, controller_key, digest_seal, ed25519_key, inception, interaction,
    parse_frame, rotation, sign_frame, stream,
};
use keri::{KeyStateSnapshot, Rejection, StructuralError};
use keri_codec::{ParsedFrameError, SerializedEvent};
use keri_events::{Identifier, MessageType, Said};
use selo_verify::{SameSnFrameVerdict, ServedFrameSlot, VerificationPolicy, Verifier, VerifyError};

type TestOutcome = Result<(), FixtureError>;

/// A verified single-key KEL head: the accepted state new frames must follow.
struct AcceptedHead {
    aid: Identifier<'static>,
    head_said: Said<'static>,
    snapshot: KeyStateSnapshot,
    current: ControllerKey,
    next: ControllerKey,
}

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn accepted_inception(algorithm: SignatureAlgorithm) -> Result<AcceptedHead, FixtureError> {
    let current = controller_key(algorithm, 0x11)?;
    let next = controller_key(algorithm, 0x22)?;
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let kel = verifier().verify_kel_stream(&sign_frame(&icp, &current)?)?;
    Ok(AcceptedHead {
        aid,
        head_said: icp.said().clone(),
        snapshot: kel.snapshot().clone(),
        current,
        next,
    })
}

fn anchored_interaction(
    head: &AcceptedHead,
    payload: &[u8],
) -> Result<SerializedEvent, FixtureError> {
    interaction(&head.aid, &head.head_said, 1, vec![digest_seal(payload)?])
}

#[test]
fn interaction_signed_by_current_key_authenticates_against_prior_state() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let ixn = anchored_interaction(&head, b"payload-a")?;
    let frame = parse_frame(&sign_frame(&ixn, &head.current)?)?;

    let authenticated = verifier().verify_against_prior_key_state(&head.snapshot, &frame)?;

    assert_eq!(authenticated.coordinate().aid(), &head.aid);
    assert_eq!(authenticated.coordinate().sn().value(), 1);
    assert_eq!(authenticated.coordinate().said(), ixn.said());
    assert_eq!(authenticated.frame().body(), ixn.as_bytes());
    Ok(())
}

#[test]
fn rotation_opening_the_prior_commitment_authenticates_against_prior_state() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let after = ed25519_key(0x33)?;
    let rot = rotation(&head.aid, &head.head_said, 1, &head.next, &after)?;
    let frame = parse_frame(&sign_frame(&rot, &head.next)?)?;

    let authenticated = verifier().verify_against_prior_key_state(&head.snapshot, &frame)?;

    assert_eq!(authenticated.coordinate().said(), rot.said());
    assert_eq!(
        authenticated.frame().event().message_type(),
        MessageType::Rot
    );
    Ok(())
}

#[test]
fn interaction_signed_by_a_foreign_key_is_rejected_as_unsigned() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let impostor = ed25519_key(0x99)?;
    let ixn = anchored_interaction(&head, b"payload-a")?;
    let frame = parse_frame(&sign_frame(&ixn, &impostor)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn rotation_revealing_an_uncommitted_key_is_rejected() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let uncommitted = ed25519_key(0x77)?;
    let after = ed25519_key(0x33)?;
    let rot = rotation(&head.aid, &head.head_said, 1, &uncommitted, &after)?;
    let frame = parse_frame(&sign_frame(&rot, &uncommitted)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(
                Rejection::PriorNextThresholdUnsatisfied { exposed: 0 }
            ))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn frame_of_another_identifier_is_rejected_as_an_identifier_mismatch() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let other_current = ed25519_key(0x55)?;
    let other_next = ed25519_key(0x66)?;
    let other_icp = inception(&other_current, &other_next)?;
    let other_aid = other_icp.identifier().ok_or("other aid")?;
    let ixn = interaction(&other_aid, other_icp.said(), 1, vec![])?;
    let frame = parse_frame(&sign_frame(&ixn, &other_current)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::Structural(
                StructuralError::IdentifierMismatch
            )))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn frame_skipping_a_sequence_number_is_rejected_as_out_of_order() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let ixn = interaction(&head.aid, &head.head_said, 2, vec![])?;
    let frame = parse_frame(&sign_frame(&ixn, &head.current)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::OutOfOrder {
                expected: 1,
                actual: 2
            }))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn frame_chained_onto_another_prior_event_is_rejected_as_a_prior_digest_mismatch() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let unrelated = inception(&ed25519_key(0x55)?, &ed25519_key(0x66)?)?;
    let ixn = interaction(&head.aid, unrelated.said(), 1, vec![])?;
    let frame = parse_frame(&sign_frame(&ixn, &head.current)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::PriorDigestMismatch))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn inception_cannot_follow_an_accepted_prior_state() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let icp = inception(&head.current, &head.next)?;
    let frame = parse_frame(&sign_frame(&icp, &head.current)?)?;

    let outcome = verifier().verify_against_prior_key_state(&head.snapshot, &frame);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::Structural(
                StructuralError::DuplicateInception
            )))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn two_validly_signed_distinct_frames_at_one_sn_are_proven_duplicity() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let ixn_a = anchored_interaction(&head, b"payload-a")?;
    let ixn_b = anchored_interaction(&head, b"payload-b")?;
    let frame_a = parse_frame(&sign_frame(&ixn_a, &head.current)?)?;
    let frame_b = parse_frame(&sign_frame(&ixn_b, &head.current)?)?;

    let verdict = verifier().discriminate_same_sn_frames(&head.snapshot, &frame_a, &frame_b)?;

    assert!(
        matches!(
            &verdict,
            SameSnFrameVerdict::Duplicitous { first, second }
                if first == ixn_a.said() && second == ixn_b.said()
        ),
        "{verdict:?}"
    );
    Ok(())
}

#[test]
fn a_forged_conflicting_frame_is_a_witness_fault_not_controller_duplicity() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let impostor = ed25519_key(0x99)?;
    let ixn_valid = anchored_interaction(&head, b"payload-a")?;
    let ixn_forged = anchored_interaction(&head, b"payload-forged")?;
    let valid = parse_frame(&sign_frame(&ixn_valid, &head.current)?)?;
    let forged = parse_frame(&sign_frame(&ixn_forged, &impostor)?)?;

    let second_faulty = verifier().discriminate_same_sn_frames(&head.snapshot, &valid, &forged)?;
    let first_faulty = verifier().discriminate_same_sn_frames(&head.snapshot, &forged, &valid)?;

    assert!(
        matches!(
            &second_faulty,
            SameSnFrameVerdict::InvalidFrameServed {
                faulty: ServedFrameSlot::Second,
                cause: Rejection::MissingSignatures { verified: 0 },
            }
        ),
        "{second_faulty:?}"
    );
    assert!(
        matches!(
            &first_faulty,
            SameSnFrameVerdict::InvalidFrameServed {
                faulty: ServedFrameSlot::First,
                cause: Rejection::MissingSignatures { verified: 0 },
            }
        ),
        "{first_faulty:?}"
    );
    Ok(())
}

#[test]
fn two_forged_frames_convict_nobody_of_duplicity() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let impostor = ed25519_key(0x99)?;
    let forged_a = parse_frame(&sign_frame(&anchored_interaction(&head, b"a")?, &impostor)?)?;
    let forged_b = parse_frame(&sign_frame(&anchored_interaction(&head, b"b")?, &impostor)?)?;

    let verdict = verifier().discriminate_same_sn_frames(&head.snapshot, &forged_a, &forged_b)?;

    assert!(
        matches!(
            &verdict,
            SameSnFrameVerdict::BothFramesInvalid {
                first: Rejection::MissingSignatures { verified: 0 },
                second: Rejection::MissingSignatures { verified: 0 },
            }
        ),
        "{verdict:?}"
    );
    Ok(())
}

#[test]
fn the_same_authenticated_event_served_twice_is_consistent() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let ixn = anchored_interaction(&head, b"payload-a")?;
    let raw = sign_frame(&ixn, &head.current)?;
    let (first, second) = (parse_frame(&raw)?, parse_frame(&raw)?);

    let verdict = verifier().discriminate_same_sn_frames(&head.snapshot, &first, &second)?;

    assert!(
        matches!(verdict, SameSnFrameVerdict::Consistent),
        "{verdict:?}"
    );
    Ok(())
}

#[test]
fn a_recovery_rotation_supersedes_an_interaction_instead_of_proving_duplicity() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let after = ed25519_key(0x33)?;
    let ixn = anchored_interaction(&head, b"payload-a")?;
    let rot = rotation(&head.aid, &head.head_said, 1, &head.next, &after)?;
    let ixn_frame = parse_frame(&sign_frame(&ixn, &head.current)?)?;
    let rot_frame = parse_frame(&sign_frame(&rot, &head.next)?)?;

    let rot_second =
        verifier().discriminate_same_sn_frames(&head.snapshot, &ixn_frame, &rot_frame)?;
    let rot_first =
        verifier().discriminate_same_sn_frames(&head.snapshot, &rot_frame, &ixn_frame)?;

    assert!(
        matches!(
            rot_second,
            SameSnFrameVerdict::Supersedes {
                superseding: ServedFrameSlot::Second
            }
        ),
        "{rot_second:?}"
    );
    assert!(
        matches!(
            rot_first,
            SameSnFrameVerdict::Supersedes {
                superseding: ServedFrameSlot::First
            }
        ),
        "{rot_first:?}"
    );
    Ok(())
}

#[test]
fn two_distinct_rotations_at_one_sn_are_proven_duplicity() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let rot_a = rotation(
        &head.aid,
        &head.head_said,
        1,
        &head.next,
        &ed25519_key(0x33)?,
    )?;
    let rot_b = rotation(
        &head.aid,
        &head.head_said,
        1,
        &head.next,
        &ed25519_key(0x44)?,
    )?;
    let frame_a = parse_frame(&sign_frame(&rot_a, &head.next)?)?;
    let frame_b = parse_frame(&sign_frame(&rot_b, &head.next)?)?;

    let verdict = verifier().discriminate_same_sn_frames(&head.snapshot, &frame_a, &frame_b)?;

    assert!(
        matches!(
            &verdict,
            SameSnFrameVerdict::Duplicitous { first, second }
                if first == rot_a.said() && second == rot_b.said()
        ),
        "{verdict:?}"
    );
    Ok(())
}

#[test]
fn ml_dsa_65_duplicity_is_discriminated_from_a_forged_ml_dsa_65_frame() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65))?;
    let impostor = controller_key(SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65), 0x99)?;
    let ixn_a = anchored_interaction(&head, b"payload-a")?;
    let ixn_b = anchored_interaction(&head, b"payload-b")?;
    let frame_a = parse_frame(&sign_frame(&ixn_a, &head.current)?)?;
    let frame_b = parse_frame(&sign_frame(&ixn_b, &head.current)?)?;
    let forged = parse_frame(&sign_frame(&ixn_b, &impostor)?)?;

    let duplicity = verifier().discriminate_same_sn_frames(&head.snapshot, &frame_a, &frame_b)?;
    let fault = verifier().discriminate_same_sn_frames(&head.snapshot, &frame_a, &forged)?;

    assert!(
        matches!(
            &duplicity,
            SameSnFrameVerdict::Duplicitous { first, second }
                if first == ixn_a.said() && second == ixn_b.said()
        ),
        "{duplicity:?}"
    );
    assert!(
        matches!(
            &fault,
            SameSnFrameVerdict::InvalidFrameServed {
                faulty: ServedFrameSlot::Second,
                cause: Rejection::MissingSignatures { verified: 0 },
            }
        ),
        "{fault:?}"
    );
    Ok(())
}

#[test]
fn concatenated_frames_are_rejected_by_single_frame_parsing() -> TestOutcome {
    let head = accepted_inception(SignatureAlgorithm::Ed25519)?;
    let raw = sign_frame(&anchored_interaction(&head, b"payload-a")?, &head.current)?;
    let doubled = stream(&[&raw, &raw]);

    let outcome = verifier().parse_event_frame(doubled.clone().into());

    let Err(VerifyError::Frame(cause)) = outcome else {
        return Err("two concatenated frames parsed as one".into());
    };
    assert!(
        matches!(
            *cause,
            ParsedFrameError::TrailingBytes {
                frame_len,
                trailing,
            } if frame_len == raw.len() && trailing == raw.len()
        ),
        "{cause:?}"
    );
    Ok(())
}
