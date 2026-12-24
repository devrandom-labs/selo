//! A pending rotation reads its signed rotation frame in CESR genus 1.00 or 2.00, and names
//! both readings when the frame is a key event message in neither.

use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV2;
use cesr::core::version::CesrVersion;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::version::{CesrEncode, V2};
use keri_codec::EventMessage;
use selo_core::{
    CesrFrame, FrameValidationError, InceptionConfig, KeyAlgorithm, PendingRotation,
    RotationCommandId, RotationKind, RotationPlan, SecretSeed, SoftwareCustody, incept,
    prepare_rotation,
};
use selo_verify::{DEFAULT_CESR_FRAME_LIMITS, VerificationPolicy, Verifier};

type Fallible<T> = Result<T, Box<dyn core::error::Error>>;
type TestOutcome = Fallible<()>;

/// An inception and the rotation prepared after it, each as the genus 1.00 frame the
/// controller wrote.
struct PreparedRotation {
    inception_frame: CesrFrame,
    pending: PendingRotation,
}

fn prepared_rotation() -> Fallible<PreparedRotation> {
    let mut seed = [0x47_u8; 32];
    let mut custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let mut controller = incepted.controller;
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(incepted.inception_frame.as_bytes())?;
    let mut command = [0_u8; 16];
    command[0] = 0x47;
    let pending = prepare_rotation(
        &mut controller,
        &mut custody,
        &kel,
        &RotationPlan::new(RotationCommandId::new(command)?, KeyAlgorithm::Ed25519),
    )?;
    Ok(PreparedRotation {
        inception_frame: incepted.inception_frame,
        pending,
    })
}

/// The body and controller signatures of `genus_1`, with the signatures counted under the
/// genus 2.00 code table.
fn reframed_in_genus_2(genus_1: &CesrFrame) -> Fallible<CesrFrame> {
    let (message, _rest) = EventMessage::parse_with_genus(
        genus_1.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        CesrVersion::V1,
    )?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(message.sigs())?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&sigs, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = message.body().to_vec();
    wire.extend_from_slice(&CounterCodeV2::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(CesrFrame::new(Bytes::from(wire))?)
}

#[test]
fn a_pending_rotation_reads_its_rotation_frame_in_genus_2() -> TestOutcome {
    let prepared = prepared_rotation()?;
    let genus_1 = &prepared.pending;
    let genus_2_frame = reframed_in_genus_2(genus_1.rotation_frame())?;
    assert_ne!(&genus_2_frame, genus_1.rotation_frame());

    // The reframed log is genus 2.00 to the verifier, and is no log at all in genus 1.00.
    let genus_2_log = [
        reframed_in_genus_2(&prepared.inception_frame)?.as_bytes(),
        genus_2_frame.as_bytes(),
    ]
    .concat();
    let verified = Verifier::new(VerificationPolicy::standard().with_genus(CesrVersion::V2))
        .verify_kel_stream(&genus_2_log)?;
    assert_eq!(verified.event_count(), 2);
    assert_eq!(verified.state().sn().value(), 1);
    assert!(
        Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(&genus_2_log)
            .is_err()
    );

    let genus_2 = PendingRotation::new(
        genus_1.command_id(),
        genus_2_frame.clone(),
        genus_1.promotion_ticket().clone(),
    )?;
    assert_eq!(genus_2.aid(), genus_1.aid());
    assert_eq!(genus_2.rotation_said(), genus_1.rotation_said());
    assert_eq!(genus_2.prior_said(), genus_1.prior_said());
    assert_eq!(genus_2.next_sn(), genus_1.next_sn());
    assert_eq!(genus_2.kind(), RotationKind::Direct);
    assert_eq!(genus_2.rotation_frame(), &genus_2_frame);

    let stored = serde_json::to_vec(&genus_2)?;
    assert_eq!(serde_json::from_slice::<PendingRotation>(&stored)?, genus_2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_genus_2_rotation_frame_with_a_corrupted_signature_is_refused() -> TestOutcome {
    let prepared = prepared_rotation()?;
    let genus_2_frame = reframed_in_genus_2(prepared.pending.rotation_frame())?;
    let mut corrupted = genus_2_frame.as_bytes().to_vec();
    let last = corrupted
        .last_mut()
        .ok_or("a signed frame is never empty")?;
    *last = if *last == b'A' { b'B' } else { b'A' };

    let outcome = PendingRotation::new(
        prepared.pending.command_id(),
        CesrFrame::new(Bytes::from(corrupted))?,
        prepared.pending.promotion_ticket().clone(),
    );

    assert!(
        matches!(
            outcome,
            Err(FrameValidationError::UnauthenticatedRotation { .. })
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_frame_that_is_a_key_event_in_neither_genus_names_both_readings() -> TestOutcome {
    let prepared = prepared_rotation()?;
    let genus_2_frame = reframed_in_genus_2(prepared.pending.rotation_frame())?;
    // One quadlet short of the signature its genus 2.00 group counts.
    let whole = genus_2_frame.as_bytes();
    let short = whole
        .len()
        .checked_sub(4)
        .and_then(|len| whole.get(..len))
        .ok_or("a signed frame is longer than one quadlet")?;
    let read_in = |genus| {
        EventMessage::parse_with_genus(short, DEFAULT_CESR_FRAME_LIMITS, genus)
            .map(|_parsed| ())
            .err()
    };
    let genus_1 = read_in(CesrVersion::V1).ok_or("the frame reads in genus 1.00")?;
    let genus_2 = read_in(CesrVersion::V2).ok_or("the frame reads in genus 2.00")?;

    let outcome = PendingRotation::new(
        prepared.pending.command_id(),
        CesrFrame::new(Bytes::copy_from_slice(short))?,
        prepared.pending.promotion_ticket().clone(),
    );

    let Err(refusal) = outcome else {
        return Err("a truncated rotation frame was admitted".into());
    };
    assert_eq!(
        refusal.to_string(),
        format!(
            "frame is not one key event message in CESR genus 1.00 ({genus_1}) or 2.00 ({genus_2})"
        )
    );
    assert!(matches!(refusal, FrameValidationError::Wire { .. }));
    Ok(())
}
