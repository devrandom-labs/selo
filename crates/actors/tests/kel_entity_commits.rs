//! What a witness's KEL aggregate commits, holds and refuses for non-delegated events, and how
//! its state replays.

mod kel_fixtures;

use std::error::Error;
use std::num::NonZeroU32;

use bytes::Bytes;
use cesr_stream::FrameRejectReason;
use kel_fixtures::{
    ControllerKey, RotationSpec, WitnessKey, WitnessSet, WitnessedLog, committed_record,
    controller_key, digest_seal, inception, interaction, jointly_held_inception, rotation,
    signed_frame, subject_of, witness_key,
};
use keri::{KeyState, KeyStateSnapshot, Rejection};
use keri_codec::{ParsedFrameError, SerializedEvent};
use selo_actors::{
    KelAggregateId, KelEventLimit, KelLedgerEvent, KelLogHealth, KelRejection,
    WitnessAdmissionPolicy,
};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, SequenceNo};
use selo_verify::VerifyError;

type TestOutcome = Result<(), Box<dyn Error>>;

const TWO_EVENTS: NonZeroU32 = match NonZeroU32::new(2) {
    Some(events) => events,
    None => NonZeroU32::MIN,
};

#[test]
fn inception_naming_this_witness_commits_at_sequence_zero() -> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let frame = signed_frame(&icp, &current, &[])?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    let decided = log.submit(&frame)?;

    let record = committed_record(&icp, 0, &frame);
    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(record.clone())]
    );
    assert_eq!(log.state.len(), 1);
    assert_eq!(log.state.record_at(SequenceNo::ZERO), Some(&record));
    assert_eq!(
        log.state.key_state().map(|state| state.view().sn().value()),
        Some(0)
    );
    Ok(())
}

#[test]
fn interaction_and_rotation_commit_in_sequence_and_move_the_key_state() -> TestOutcome {
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let witness = witness_key(40)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: ixn.said(),
        sn: 2,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let ixn_frame = signed_frame(&ixn, &first, &[])?;
    let rot_frame = signed_frame(&rot, &second, &[])?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &first, &[])?)?;

    let interacted = log.submit(&ixn_frame)?;
    let rotated = log.submit(&rot_frame)?;

    assert_eq!(
        interacted,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &ixn, 1, &ixn_frame
        ))]
    );
    assert_eq!(
        rotated,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &rot, 2, &rot_frame
        ))]
    );
    let key_state = log.state.key_state().map(KeyStateSnapshot::view);
    assert_eq!(key_state.as_ref().map(|state| state.sn().value()), Some(2));
    assert_eq!(
        key_state.as_ref().map(KeyState::keys),
        Some([second.verifying].as_slice())
    );
    assert_eq!(
        key_state.as_ref().map(KeyState::latest_said),
        Some(rot.said())
    );
    Ok(())
}

#[test]
fn designated_only_admission_refuses_an_event_that_names_other_witnesses() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let (this_witness, other_witness) = (witness_key(40)?, witness_key(41)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&other_witness], 1))?;
    let receipt = other_witness.receipt(&icp, 0)?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &this_witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    let refused = log.submit(&signed_frame(&icp, &current, &[receipt])?);

    assert!(
        matches!(refused, Err(KelRejection::NotDesignated)),
        "a fully receipted event of other witnesses is still not this witness's, and the log \
         answered {refused:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn any_valid_event_admission_commits_an_event_its_own_witnesses_fully_receipted() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let (this_witness, other_witness) = (witness_key(40)?, witness_key(41)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&other_witness], 1))?;
    let frame = signed_frame(&icp, &current, &[other_witness.receipt(&icp, 0)?])?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &this_witness,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    );

    let decided = log.submit(&frame)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &icp, 0, &frame
        ))]
    );
    Ok(())
}

#[test]
fn any_valid_event_admission_holds_an_event_its_own_witnesses_have_not_receipted() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let (this_witness, other_witness) = (witness_key(40)?, witness_key(41)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&other_witness], 1))?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &this_witness,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    );

    let held = log.submit(&signed_frame(&icp, &current, &[])?);

    assert!(
        matches!(
            held,
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::PartialSignatures,
                awaited: Rejection::InsufficientWitnessReceipts {
                    valid: 0,
                    required: 1
                },
            })
        ),
        "only a witness the event names may commit it below its receipt threshold, and the log \
         answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn event_past_the_next_sequence_number_is_held_as_out_of_order() -> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let skipped = interaction(&icp, &subject, 1, vec![])?;
    let early = interaction(&skipped, &subject, 2, vec![])?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &current, &[])?)?;

    let held = log.submit(&signed_frame(&early, &current, &[])?);

    assert!(
        matches!(
            held,
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::OutOfOrder,
                awaited: Rejection::OutOfOrder {
                    expected: 1,
                    actual: 2
                },
            })
        ),
        "sequence number 2 cannot follow 0, and the log answered {held:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn event_signed_by_a_key_the_log_does_not_hold_is_refused() -> TestOutcome {
    let (current, next, stranger) = (controller_key(1)?, controller_key(2)?, controller_key(9)?);
    let witness = witness_key(40)?;
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &current, &[])?)?;

    let refused = log.submit(&signed_frame(&ixn, &stranger, &[])?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Refused(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "no signature by the current key verified, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn event_signed_by_too_few_of_its_holders_is_held_for_the_missing_signatures() -> TestOutcome {
    let (first, second, next) = (controller_key(1)?, controller_key(5)?, controller_key(2)?);
    let witness = witness_key(40)?;
    let icp = jointly_held_inception([&first, &second], &next, WitnessSet::of(&[&witness], 1))?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    let held = log.submit(&signed_frame(&icp, &first, &[])?);

    assert!(
        matches!(
            held,
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::PartialSignatures,
                awaited: Rejection::MissingSignatures { verified: 1 },
            })
        ),
        "one of the two required signatures verified, and the log answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn event_of_another_identifier_is_refused_and_names_that_identifier() -> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let witnesses = WitnessSet::of(&[&witness], 1);
    let icp = inception(&current, &next, witnesses.clone())?;
    let foreign_icp = inception(&next, &current, witnesses)?;
    let foreign_subject = subject_of(&foreign_icp);
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    let refused = log.submit(&signed_frame(&foreign_icp, &next, &[])?);

    assert!(
        matches!(&refused, Err(KelRejection::OtherSubject { named }) if *named == foreign_subject),
        "the event names another identifier, and the log answered {refused:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn bytes_that_are_not_a_key_event_are_refused_as_a_frame_fault() -> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let mut log = WitnessedLog::new(
        subject_of(&icp),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    let refused = log.submit(&CesrFrame::new(Bytes::from_static(b"not a key event"))?);

    assert!(
        matches!(
            &refused,
            Err(KelRejection::Frame(VerifyError::Frame(fault)))
                if matches!(
                    **fault,
                    ParsedFrameError::Scan(FrameRejectReason::InvalidColdStart { byte: b'n' })
                )
        ),
        "the first byte opens no frame, and the log answered {refused:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn log_at_its_event_limit_refuses_the_next_event() -> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let first = interaction(&icp, &subject, 1, vec![])?;
    let second = interaction(&first, &subject, 2, vec![])?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    )
    .keeping_at_most(TWO_EVENTS);
    log.submit(&signed_frame(&icp, &current, &[])?)?;
    log.submit(&signed_frame(&first, &current, &[])?)?;

    let refused = log.submit(&signed_frame(&second, &current, &[])?);

    assert!(
        matches!(
            &refused,
            Err(KelRejection::EventLimitReached { limit })
                if *limit == KelEventLimit::new(TWO_EVENTS)
        ),
        "the log is full at two events, and it answered {refused:?}"
    );
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn witness_index_follows_the_witness_set_governing_each_sequence_number() -> TestOutcome {
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let (leaving, staying) = (witness_key(40)?, witness_key(41)?);
    let witnesses = WitnessSet::of(&[&leaving, &staying], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![leaving.prefix()],
        witness_threshold: 1,
    })?;
    let ixn = interaction(&rot, &subject, 2, vec![digest_seal(b"after the cut")?])?;
    let mut log = WitnessedLog::new(
        subject,
        &staying,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &first, &[])?)?;
    log.submit(&signed_frame(&rot, &second, &[])?)?;
    log.submit(&signed_frame(&ixn, &second, &[])?)?;

    let index_of = |sn: u128, witness: &WitnessKey| {
        log.state
            .witness_index_at(SequenceNo::new(sn), &witness.aid)
    };

    assert_eq!(index_of(0, &leaving), Some(0));
    assert_eq!(index_of(0, &staying), Some(1));
    assert_eq!(index_of(1, &leaving), None);
    assert_eq!(index_of(1, &staying), Some(0));
    assert_eq!(index_of(2, &staying), Some(0));
    assert_eq!(index_of(3, &staying), None);
    Ok(())
}

#[test]
fn replaying_the_decided_events_rebuilds_the_same_log() -> TestOutcome {
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let witness = witness_key(40)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: ixn.said(),
        sn: 2,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let mut live = WitnessedLog::new(
        subject.clone(),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    let mut decided = live.submit(&signed_frame(&icp, &first, &[])?)?;
    decided.extend(live.submit(&signed_frame(&ixn, &first, &[])?)?);
    decided.extend(live.submit(&signed_frame(&rot, &second, &[])?)?);

    let mut reopened = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    reopened.replay(&decided);

    assert_eq!(reopened.state.health(), KelLogHealth::Sound);
    assert_eq!(reopened.state.key_state(), live.state.key_state());
    assert_eq!(reopened.state.records(), live.state.records());
    assert_eq!(
        reopened
            .state
            .witness_index_at(SequenceNo::new(2), &witness.aid),
        Some(0)
    );
    Ok(())
}

#[test]
fn replaying_a_record_out_of_sequence_corrupts_the_log_and_it_refuses_every_submission()
-> TestOutcome {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let icp_frame = signed_frame(&icp, &current, &[])?;
    let ixn_frame = signed_frame(&ixn, &current, &[])?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &ixn, 1, &ixn_frame,
    ))]);
    let refused = log.submit(&icp_frame);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert!(
        matches!(refused, Err(KelRejection::LogCorrupted)),
        "a log that failed to replay decides nothing, and it answered {refused:?}"
    );
    Ok(())
}

/// A sound one-event log of an identifier this witness is named by, with the keys and events
/// a replay test extends it with.
struct InceptedLog {
    log: WitnessedLog,
    subject: ControllerAid,
    current: ControllerKey,
    icp: SerializedEvent,
}

fn incepted_log() -> Result<InceptedLog, Box<dyn Error>> {
    let (current, next, witness) = (controller_key(1)?, controller_key(2)?, witness_key(40)?);
    let icp = inception(&current, &next, WitnessSet::of(&[&witness], 1))?;
    let subject = subject_of(&icp);
    let mut log = WitnessedLog::new(
        subject.clone(),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &current, &[])?)?;
    Ok(InceptedLog {
        log,
        subject,
        current,
        icp,
    })
}

fn assert_corrupted_at_one_event(log: &WitnessedLog) {
    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert_eq!(log.state.len(), 1);
}

#[test]
fn replaying_a_record_under_another_events_said_corrupts_the_log() -> TestOutcome {
    let InceptedLog {
        mut log,
        subject,
        current,
        icp,
    } = incepted_log()?;
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let other = interaction(&icp, &subject, 1, vec![digest_seal(b"another event")?])?;
    let ixn_frame = signed_frame(&ixn, &current, &[])?;

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &other, 1, &ixn_frame,
    ))]);

    assert_corrupted_at_one_event(&log);
    Ok(())
}

#[test]
fn corrupted_log_folds_no_further_record_even_one_that_would_extend_it() -> TestOutcome {
    let InceptedLog {
        mut log,
        subject,
        current,
        icp,
    } = incepted_log()?;
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let other = interaction(&icp, &subject, 1, vec![digest_seal(b"another event")?])?;
    let ixn_frame = signed_frame(&ixn, &current, &[])?;
    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &other, 1, &ixn_frame,
    ))]);

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &ixn, 1, &ixn_frame,
    ))]);

    assert_corrupted_at_one_event(&log);
    Ok(())
}

#[test]
fn replaying_a_record_that_skips_a_sequence_number_corrupts_the_log() -> TestOutcome {
    let InceptedLog {
        mut log,
        subject,
        current,
        icp,
    } = incepted_log()?;
    let skipped = interaction(&icp, &subject, 1, vec![])?;
    let early = interaction(&skipped, &subject, 2, vec![])?;
    let early_frame = signed_frame(&early, &current, &[])?;

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &early,
        2,
        &early_frame,
    ))]);

    assert_corrupted_at_one_event(&log);
    Ok(())
}

#[test]
fn replaying_a_record_labelled_with_another_sequence_number_corrupts_the_log() -> TestOutcome {
    let InceptedLog {
        mut log,
        subject,
        current,
        icp,
    } = incepted_log()?;
    let skipped = interaction(&icp, &subject, 1, vec![])?;
    let early = interaction(&skipped, &subject, 2, vec![])?;
    let early_frame = signed_frame(&early, &current, &[])?;

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &early,
        1,
        &early_frame,
    ))]);

    assert_corrupted_at_one_event(&log);
    Ok(())
}

#[test]
fn replaying_another_identifiers_event_corrupts_the_log() -> TestOutcome {
    let InceptedLog {
        mut log, current, ..
    } = incepted_log()?;
    let foreign_icp = inception(&controller_key(7)?, &controller_key(8)?, WitnessSet::none())?;
    let foreign = interaction(&foreign_icp, &subject_of(&foreign_icp), 1, vec![])?;
    let foreign_frame = signed_frame(&foreign, &current, &[])?;

    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &foreign,
        1,
        &foreign_frame,
    ))]);

    assert_corrupted_at_one_event(&log);
    Ok(())
}

#[test]
fn identifier_without_witnesses_commits_in_sequence_under_any_valid_event_admission() -> TestOutcome
{
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let witness = witness_key(40)?;
    let icp = inception(&first, &second, WitnessSet::none())?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![])?;
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: ixn.said(),
        sn: 2,
        revealed: &second,
        next: &third,
        prior_witnesses: vec![],
        removed_witnesses: vec![],
        witness_threshold: 0,
    })?;
    let frames = [
        signed_frame(&icp, &first, &[])?,
        signed_frame(&ixn, &first, &[])?,
        signed_frame(&rot, &second, &[])?,
    ];
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    );

    let decided = frames
        .iter()
        .map(|frame| log.submit(frame))
        .collect::<Result<Vec<_>, _>>()?
        .concat();

    assert_eq!(
        decided,
        vec![
            KelLedgerEvent::EventCommitted(committed_record(&icp, 0, &frames[0])),
            KelLedgerEvent::EventCommitted(committed_record(&ixn, 1, &frames[1])),
            KelLedgerEvent::EventCommitted(committed_record(&rot, 2, &frames[2])),
        ]
    );
    Ok(())
}

#[test]
fn designated_only_admission_refuses_a_successor_of_an_identifier_that_cut_this_witness()
-> TestOutcome {
    let (first, second, third) = (controller_key(1)?, controller_key(2)?, controller_key(3)?);
    let (leaving, staying) = (witness_key(40)?, witness_key(41)?);
    let witnesses = WitnessSet::of(&[&leaving, &staying], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![leaving.prefix()],
        witness_threshold: 1,
    })?;
    let receipt = staying.receipt(&rot, 0)?;
    let mut log = WitnessedLog::new(
        subject,
        &leaving,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &first, &[])?)?;

    let refused = log.submit(&signed_frame(&rot, &second, &[receipt])?);

    assert!(
        matches!(refused, Err(KelRejection::NotDesignated)),
        "the rotation's own witness set no longer names this witness, and the log answered \
         {refused:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn aggregate_id_is_the_identifiers_canonical_text() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let subject = subject_of(&inception(&current, &next, WitnessSet::none())?);

    let id = KelAggregateId::from(subject.clone());

    assert_eq!(id.to_string(), subject.to_qb64());
    assert_eq!(AsRef::<[u8]>::as_ref(&id), subject.to_qb64().as_bytes());
    assert_eq!(id.subject(), &subject);
    Ok(())
}
