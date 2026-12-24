//! KERI 2.00 key event logs and post-quantum controller signatures through the
//! stream verifier, in CESR genus 1.00 and genus 2.00 framing.
//!
//! `corpus/keri20/keripy_keri20_kel_signed.cesr` is keripy's own KERI 2.00
//! `icp -> rot -> ixn` log framed with genus 2.00 counters. Its rotation
//! declares `EO`, a trait the KERI specification reserves for inceptions.

mod kel_fixtures;

use cesr::core::matter::MatterPart;
use cesr::core::matter::error::ParsingError;
use cesr::core::version::CesrVersion;
use cesr::crypto::{MlDsaParameterSet, SignatureAlgorithm, SlhDsaParameterSet};
use cesr_stream::error::{LimitKind, ParseError};
use cesr_stream::scanner::FrameRejectReason;
use keri::{Rejection, StructuralError};
use keri_codec::{
    InceptionBuilder, InteractionBuilder, MessageError, RotationBuilder, SerializedEvent,
};
use keri_events::{ConfigTrait, ProtocolGenusVersion, RotationRevision, Said, SigningThreshold};
use selo_verify::{VerificationPolicy, Verifier, VerifyError};

use kel_fixtures::{
    ControllerKey, FixtureError, controller_key, digest_seal, sign_frame, sign_genus_2_frame,
    stream,
};

type TestOutcome = Result<(), FixtureError>;

const KERIPY_KERI20_KEL: &[u8] = include_bytes!("corpus/keri20/keripy_keri20_kel_signed.cesr");

/// keripy's inception frame: a 301-byte body (`KERICAACAAJSONAAEt.`), the `-CAX`
/// attachment counter, and the 23 quadlets it counts.
const KERIPY_INCEPTION_FRAME_BYTES: usize = 301 + 4 + 23 * 4;

const KERIPY_PREFIX: &str = "EKS1NRGvngbzFNl82l39yAQmb8mqMX7AycpIyJkQHLe9";

/// One protocol version together with the rotation revision that serializes under it.
struct ProtocolRevision {
    protocol: ProtocolGenusVersion,
    rotation: fn() -> RotationRevision,
}

const KERI_1_0: ProtocolRevision = ProtocolRevision {
    protocol: ProtocolGenusVersion::Keri10,
    rotation: || RotationRevision::Keri10,
};

const KERI_2_00: ProtocolRevision = ProtocolRevision {
    protocol: ProtocolGenusVersion::Keri20,
    rotation: || RotationRevision::Keri20 { config: Vec::new() },
};

/// A signed `icp -> ixn -> rot -> ixn` log and the SAID of each event by sequence number.
struct SignedKel {
    frames: Vec<Vec<u8>>,
    saids: Vec<Said<'static>>,
}

impl SignedKel {
    fn wire(&self) -> Vec<u8> {
        stream(&self.frames.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }
}

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn genus_2_verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard().with_genus(CesrVersion::V2))
}

/// Frames one event with its controller's signature at key index `0`.
type FrameSigner = fn(&SerializedEvent, &ControllerKey) -> Result<Vec<u8>, FixtureError>;

/// Frame `event` under CESR genus 2.00 counters.
fn sign_genus_2(event: &SerializedEvent, signer: &ControllerKey) -> Result<Vec<u8>, FixtureError> {
    sign_genus_2_frame(event.as_bytes(), &[(signer, 0)])
}

/// One CESR genus: how a frame is signed under it, and the policy genus that reads it.
struct Framing {
    sign: FrameSigner,
    genus: CesrVersion,
}

const GENUS_1_FRAMING: Framing = Framing {
    sign: sign_frame,
    genus: CesrVersion::V1,
};

const GENUS_2_FRAMING: Framing = Framing {
    sign: sign_genus_2,
    genus: CesrVersion::V2,
};

const POST_QUANTUM_ALGORITHMS: [SignatureAlgorithm; 3] = [
    SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
    SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
    SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
];

const BASE64_URL_DIGITS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `frame` with exactly one bit of the base64 digit `from_end` bytes before its end flipped.
fn with_one_flipped_bit(frame: &[u8], from_end: usize) -> Result<Vec<u8>, FixtureError> {
    let position = frame
        .len()
        .checked_sub(from_end)
        .ok_or("frame is shorter than the offset")?;
    let digit = *frame.get(position).ok_or("offset is outside the frame")?;
    let value = BASE64_URL_DIGITS
        .iter()
        .position(|candidate| *candidate == digit)
        .ok_or("offset is not a base64 digit")?;
    let flipped = *BASE64_URL_DIGITS
        .get(value ^ 1)
        .ok_or("flipped digit is out of range")?;
    let mut altered = frame.to_vec();
    *altered
        .get_mut(position)
        .ok_or("offset is outside the frame")? = flipped;
    Ok(altered)
}

fn four_event_kel(
    algorithm: SignatureAlgorithm,
    revision: &ProtocolRevision,
    sign: FrameSigner,
) -> Result<SignedKel, FixtureError> {
    let first = controller_key(algorithm, 0x11)?;
    let second = controller_key(algorithm, 0x22)?;
    let third = controller_key(algorithm, 0x33)?;

    let icp = InceptionBuilder::new()
        .keys(vec![first.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![second.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .protocol(revision.protocol)
        .build()?;
    let prefix = icp.identifier().ok_or("inception has no identifier")?;
    let ixn_1 = InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(icp.said().clone())
        .sn(1)
        .anchors(vec![digest_seal(b"first-anchor")?])
        .protocol(revision.protocol)
        .build()?;
    let rot = RotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(ixn_1.said().clone())
        .keys(vec![second.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(2)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![third.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .revision((revision.rotation)())
        .build()?;
    let ixn_3 = InteractionBuilder::new()
        .prefix(prefix)
        .prior_event_said(rot.said().clone())
        .sn(3)
        .anchors(vec![digest_seal(b"second-anchor")?])
        .protocol(revision.protocol)
        .build()?;

    Ok(SignedKel {
        frames: vec![
            sign(&icp, &first)?,
            sign(&ixn_1, &first)?,
            sign(&rot, &second)?,
            sign(&ixn_3, &second)?,
        ],
        saids: vec![
            icp.said().clone(),
            ixn_1.said().clone(),
            rot.said().clone(),
            ixn_3.said().clone(),
        ],
    })
}

fn assert_verifies_to_its_terminal_event(reader: &Verifier, kel: &SignedKel) -> TestOutcome {
    let accepted = reader.verify_kel_stream(&kel.wire())?;

    assert_eq!(accepted.event_count(), 4);
    let folded: Vec<Said<'static>> = accepted
        .events()
        .iter()
        .map(|event| event.coordinate().said().clone())
        .collect();
    assert_eq!(folded, kel.saids);
    assert_eq!(accepted.state().sn().value(), 3);
    assert_eq!(accepted.state().latest_said(), &kel.saids[3]);
    Ok(())
}

#[test]
fn keri20_kel_in_genus_1_frames_verifies_to_its_terminal_event() -> TestOutcome {
    let kel = four_event_kel(SignatureAlgorithm::Ed25519, &KERI_2_00, sign_frame)?;

    assert_eq!(
        kel.frames[0].get(..20),
        Some(b"{\"v\":\"KERICAACAAJSON".as_slice())
    );
    assert_verifies_to_its_terminal_event(&verifier(), &kel)
}

#[test]
fn keri20_and_keri10_logs_of_the_same_keys_are_different_identifiers() -> TestOutcome {
    let keri20 = four_event_kel(SignatureAlgorithm::Ed25519, &KERI_2_00, sign_frame)?;
    let keri10 = four_event_kel(SignatureAlgorithm::Ed25519, &KERI_1_0, sign_frame)?;

    assert_verifies_to_its_terminal_event(&verifier(), &keri10)?;
    assert_ne!(keri20.saids[0], keri10.saids[0]);
    Ok(())
}

#[test]
fn keri20_event_spliced_into_a_keri10_log_is_rejected() -> TestOutcome {
    let keri10 = four_event_kel(SignatureAlgorithm::Ed25519, &KERI_1_0, sign_frame)?;
    let keri20 = four_event_kel(SignatureAlgorithm::Ed25519, &KERI_2_00, sign_frame)?;
    let spliced = stream(&[&keri10.frames[0], &keri20.frames[1]]);

    let outcome = verifier().verify_kel_stream(&spliced);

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
fn keripy_keri20_genus_2_inception_verifies_under_the_genus_2_policy() -> TestOutcome {
    let inception = KERIPY_KERI20_KEL
        .get(..KERIPY_INCEPTION_FRAME_BYTES)
        .ok_or("keripy fixture is shorter than its inception frame")?;

    let verified = genus_2_verifier().verify_kel_stream(inception)?;

    assert_eq!(verified.event_count(), 1);
    assert_eq!(
        verified
            .state()
            .prefix()
            .as_saider()
            .map(|said| said.to_qb64()),
        Some(KERIPY_PREFIX.to_owned())
    );
    assert_eq!(verified.state().sn().value(), 0);
    Ok(())
}

#[test]
fn keripy_keri20_genus_2_frame_fails_closed_under_the_genus_1_policy() -> TestOutcome {
    let inception = KERIPY_KERI20_KEL
        .get(..KERIPY_INCEPTION_FRAME_BYTES)
        .ok_or("keripy fixture is shorter than its inception frame")?;

    let outcome = verifier().verify_kel_stream(inception);

    // Genus 1.00 reads `-C` as receipt couples, so the first couple's prefix
    // lands on the lead byte of the genus 2.00 `-K` signature counter.
    assert!(
        matches!(
            &outcome,
            Err(VerifyError::Message(MessageError::Scan(
                FrameRejectReason::Malformed(ParseError::Matter(ParsingError::MalformedCode {
                    part: MatterPart::Head,
                    found,
                }))
            ))) if found == "45"
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn keripy_keri20_rotation_declaring_an_inception_only_trait_is_rejected() {
    let outcome = genus_2_verifier().verify_kel_stream(KERIPY_KERI20_KEL);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Rejected(Rejection::Structural(
                StructuralError::InceptionOnlyTraitInRotation {
                    declared: ConfigTrait::EstOnly
                }
            )))
        ),
        "{outcome:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn post_quantum_controllers_verify_under_both_protocol_versions() -> TestOutcome {
    for algorithm in POST_QUANTUM_ALGORITHMS {
        for revision in [&KERI_1_0, &KERI_2_00] {
            assert_verifies_to_its_terminal_event(
                &verifier(),
                &four_event_kel(algorithm, revision, sign_frame)?,
            )?;
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn post_quantum_event_signed_by_an_impostor_key_is_rejected() -> TestOutcome {
    for algorithm in POST_QUANTUM_ALGORITHMS {
        let honest = four_event_kel(algorithm, &KERI_2_00, sign_frame)?;
        let impostor = controller_key(algorithm, 0x99)?;
        let prefix = verifier()
            .verify_kel_stream(&honest.frames[0])?
            .state()
            .prefix()
            .clone()
            .into_static();
        let forged = InteractionBuilder::new()
            .prefix(prefix)
            .prior_event_said(honest.saids[0].clone())
            .sn(1)
            .anchors(vec![digest_seal(b"forged-anchor")?])
            .protocol(ProtocolGenusVersion::Keri20)
            .build()?;
        let wire = stream(&[&honest.frames[0], &sign_frame(&forged, &impostor)?]);

        let outcome = verifier().verify_kel_stream(&wire);

        assert!(
            matches!(
                outcome,
                Err(VerifyError::Rejected(Rejection::MissingSignatures {
                    verified: 0
                }))
            ),
            "{algorithm:?}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn largest_slh_dsa_signature_fits_one_inception_frame() -> TestOutcome {
    let algorithm = SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s);
    let current = controller_key(algorithm, 0x11)?;
    let next = controller_key(algorithm, 0x22)?;
    let icp = InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    let frame = sign_frame(&icp, &current)?;

    let verified = verifier().verify_kel_stream(&frame)?;

    assert_eq!(verified.event_count(), 1);
    assert_eq!(verified.state().latest_said(), icp.said());
    assert!(frame.len() > 39_000, "frame is {} bytes", frame.len());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multi_event_logs_in_genus_2_frames_verify_under_the_genus_2_policy() -> TestOutcome {
    let algorithms = [SignatureAlgorithm::Ed25519]
        .into_iter()
        .chain(POST_QUANTUM_ALGORITHMS);
    for algorithm in algorithms {
        for revision in [&KERI_1_0, &KERI_2_00] {
            let kel = four_event_kel(algorithm, revision, sign_genus_2)?;

            assert_verifies_to_its_terminal_event(&genus_2_verifier(), &kel)?;
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn post_quantum_genus_2_frames_fail_closed_under_the_genus_1_policy() -> TestOutcome {
    for algorithm in POST_QUANTUM_ALGORITHMS {
        let kel = four_event_kel(algorithm, &KERI_2_00, sign_genus_2)?;

        let outcome = verifier().verify_kel_stream(&kel.wire());

        // Genus 1.00 reads the `-C` attachment group's quadlet count as a count
        // of receipt couples, far above the per-frame signature bound.
        assert!(
            matches!(
                outcome,
                Err(VerifyError::Message(MessageError::Scan(
                    FrameRejectReason::LimitExceeded {
                        kind: LimitKind::Signatures,
                        limit: 128,
                        actual,
                    }
                ))) if actual > 128
            ),
            "{algorithm:?}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn post_quantum_signature_with_one_flipped_bit_is_rejected() -> TestOutcome {
    for algorithm in POST_QUANTUM_ALGORITHMS {
        for framing in [GENUS_1_FRAMING, GENUS_2_FRAMING] {
            let honest = four_event_kel(algorithm, &KERI_2_00, framing.sign)?;
            let altered = with_one_flipped_bit(&honest.frames[0], 64)?;

            let outcome = Verifier::new(VerificationPolicy::standard().with_genus(framing.genus))
                .verify_kel_stream(&altered);

            assert!(
                matches!(
                    outcome,
                    Err(VerifyError::Rejected(Rejection::MissingSignatures {
                        verified: 0
                    }))
                ),
                "{algorithm:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn post_quantum_rotation_exposing_an_uncommitted_key_is_rejected() -> TestOutcome {
    for algorithm in POST_QUANTUM_ALGORITHMS {
        for framing in [GENUS_1_FRAMING, GENUS_2_FRAMING] {
            let honest = four_event_kel(algorithm, &KERI_2_00, framing.sign)?;
            let uncommitted = controller_key(algorithm, 0x99)?;
            let verifier = Verifier::new(VerificationPolicy::standard().with_genus(framing.genus));
            let prefix = verifier
                .verify_kel_stream(&honest.frames[0])?
                .state()
                .prefix()
                .clone()
                .into_static();
            let rot = RotationBuilder::new()
                .prefix(prefix)
                .prior_event_said(honest.saids[1].clone())
                .keys(vec![uncommitted.verifying.clone()])
                .prior_witnesses(vec![])
                .sn(2)
                .threshold(SigningThreshold::Simple(1))
                .next_keys(vec![controller_key(algorithm, 0x33)?.commitment])
                .next_threshold(SigningThreshold::Simple(1))
                .revision(RotationRevision::Keri20 { config: Vec::new() })
                .build()?;
            let wire = stream(&[
                &honest.frames[0],
                &honest.frames[1],
                &(framing.sign)(&rot, &uncommitted)?,
            ]);

            let outcome = verifier.verify_kel_stream(&wire);

            assert!(
                matches!(
                    outcome,
                    Err(VerifyError::Rejected(
                        Rejection::PriorNextThresholdUnsatisfied { exposed: 0 }
                    ))
                ),
                "{algorithm:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}
