//! What a witness's KEL aggregate decides when a submitted event contests a sequence number
//! the log already holds: an idempotent duplicate, controller duplicity, or a recovery
//! rotation that supersedes the committed tail.

mod kel_fixtures;

use std::error::Error;
use std::num::NonZeroU32;

use kel_fixtures::{
    ControllerKey, RotationSpec, WitnessKey, WitnessSet, WitnessedLog, committed_record,
    controller_key, digest_seal, inception, interaction, rotation, signed_frame, subject_of,
    witness_key,
};
use keri::{KeyState, KeyStateSnapshot, Rejection};
use keri_codec::SerializedEvent;
use selo_actors::{
    KelLedgerEvent, KelLogHealth, KelRejection, SupersededKelTransition, WitnessAdmissionPolicy,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::VerifyError;

type TestOutcome = Result<(), Box<dyn Error>>;

const THREE_EVENTS: NonZeroU32 = match NonZeroU32::new(3) {
    Some(events) => events,
    None => NonZeroU32::MIN,
};

/// An identifier named by two witnesses whose log, as `staying` keeps it, holds an inception
/// and two interactions.
struct InteractedLog {
    log: WitnessedLog,
    subject: ControllerAid,
    keys: [ControllerKey; 4],
    leaving: WitnessKey,
    staying: WitnessKey,
    witnesses: WitnessSet,
    icp: SerializedEvent,
    first: SerializedEvent,
    second: SerializedEvent,
}

fn interacted_log() -> Result<InteractedLog, Box<dyn Error>> {
    let keys = [
        controller_key(1)?,
        controller_key(2)?,
        controller_key(3)?,
        controller_key(4)?,
    ];
    let (leaving, staying) = (witness_key(40)?, witness_key(41)?);
    let witnesses = WitnessSet::of(&[&leaving, &staying], 1);
    let icp = inception(&keys[0], &keys[1], witnesses.clone())?;
    let subject = subject_of(&icp);
    let first = interaction(&icp, &subject, 1, vec![])?;
    let second = interaction(&first, &subject, 2, vec![])?;
    let mut log = WitnessedLog::new(
        subject.clone(),
        &staying,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &keys[0], &[])?)?;
    log.submit(&signed_frame(&first, &keys[0], &[])?)?;
    log.submit(&signed_frame(&second, &keys[0], &[])?)?;
    Ok(InteractedLog {
        log,
        subject,
        keys,
        leaving,
        staying,
        witnesses,
        icp,
        first,
        second,
    })
}

impl InteractedLog {
    /// A rotation at sequence number 1 revealing the key the inception committed to,
    /// committing to `next` and cutting `removed_witnesses`.
    fn recovery_rotation(
        &self,
        next: &ControllerKey,
        removed_witnesses: &[&WitnessKey],
    ) -> Result<SerializedEvent, Box<dyn Error>> {
        rotation(RotationSpec {
            subject: &self.subject,
            prior: self.icp.said(),
            sn: 1,
            revealed: &self.keys[1],
            next,
            prior_witnesses: self.witnesses.witnesses.clone(),
            removed_witnesses: removed_witnesses
                .iter()
                .map(|witness| witness.prefix())
                .collect(),
            witness_threshold: 1,
        })
    }
}

fn said_of(event: &SerializedEvent) -> EventSaid {
    EventSaid::new(event.said().clone())
}

fn superseding(event: &SerializedEvent, sn: u128, frame: &CesrFrame) -> KelLedgerEvent {
    KelLedgerEvent::EventSuperseded(SupersededKelTransition {
        from_sn: SequenceNo::new(sn),
        replacement: committed_record(event, sn, frame),
    })
}

#[test]
fn resubmitting_a_committed_event_decides_nothing() -> TestOutcome {
    let InteractedLog {
        mut log,
        keys,
        icp,
        first,
        ..
    } = interacted_log()?;

    let inception_again = log.submit(&signed_frame(&icp, &keys[0], &[])?)?;
    let interaction_again = log.submit(&signed_frame(&first, &keys[0], &[])?)?;

    assert_eq!(inception_again, vec![]);
    assert_eq!(interaction_again, vec![]);
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn resubmitting_a_committed_event_to_a_full_log_still_decides_nothing() -> TestOutcome {
    let InteractedLog {
        log, keys, second, ..
    } = interacted_log()?;
    let mut log = log.keeping_at_most(THREE_EVENTS);

    let again = log.submit(&signed_frame(&second, &keys[0], &[])?)?;

    assert_eq!(again, vec![]);
    Ok(())
}

#[test]
fn second_signed_interaction_at_a_committed_sequence_number_is_duplicity() -> TestOutcome {
    let InteractedLog {
        mut log,
        subject,
        keys,
        icp,
        first,
        ..
    } = interacted_log()?;
    let fork = interaction(&icp, &subject, 1, vec![digest_seal(b"a second history")?])?;

    let refused = log.submit(&signed_frame(&fork, &keys[0], &[])?);

    assert!(
        matches!(
            &refused,
            Err(KelRejection::Duplicity { sn, recorded })
                if *sn == SequenceNo::new(1) && *recorded == said_of(&first)
        ),
        "the controller signed two events at sequence number 1, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn conflicting_event_the_controller_did_not_sign_is_not_duplicity() -> TestOutcome {
    let InteractedLog {
        mut log,
        subject,
        icp,
        ..
    } = interacted_log()?;
    let stranger = controller_key(9)?;
    let forged = interaction(&icp, &subject, 1, vec![digest_seal(b"a forged history")?])?;

    let refused = log.submit(&signed_frame(&forged, &stranger, &[])?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Unauthenticated(VerifyError::Rejected(
                Rejection::MissingSignatures { verified: 0 }
            )))
        ),
        "an unsigned conflict convicts nobody, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn recovery_rotation_supersedes_the_interactions_from_its_sequence_number_on() -> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[&fixture.leaving])?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[])?;
    let InteractedLog {
        mut log,
        keys,
        leaving,
        staying,
        ..
    } = fixture;

    let decided = log.submit(&rot_frame)?;

    assert_eq!(decided, vec![superseding(&rot, 1, &rot_frame)]);
    assert_eq!(log.state.len(), 2);
    assert_eq!(
        log.state.record_at(SequenceNo::new(1)),
        Some(&committed_record(&rot, 1, &rot_frame))
    );
    assert_eq!(log.state.record_at(SequenceNo::new(2)), None);
    let key_state = log.state.key_state().map(KeyStateSnapshot::view);
    assert_eq!(key_state.as_ref().map(|state| state.sn().value()), Some(1));
    assert_eq!(
        key_state.as_ref().map(KeyState::keys),
        Some([keys[1].verifying.clone()].as_slice())
    );
    let index_at_one =
        |witness: &WitnessKey| log.state.witness_index_at(SequenceNo::new(1), &witness.aid);
    assert_eq!(index_at_one(&leaving), None);
    assert_eq!(index_at_one(&staying), Some(0));
    Ok(())
}

#[test]
fn recovery_rotation_supersedes_in_a_log_at_its_event_limit() -> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[])?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[])?;
    let mut log = fixture.log.keeping_at_most(THREE_EVENTS);

    let decided = log.submit(&rot_frame)?;

    assert_eq!(decided, vec![superseding(&rot, 1, &rot_frame)]);
    Ok(())
}

#[test]
fn rotation_behind_a_later_rotation_is_duplicity_and_rewrites_nothing() -> TestOutcome {
    let fixture = interacted_log()?;
    let later = rotation(RotationSpec {
        subject: &fixture.subject,
        prior: fixture.second.said(),
        sn: 3,
        revealed: &fixture.keys[1],
        next: &fixture.keys[2],
        prior_witnesses: fixture.witnesses.witnesses.clone(),
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let rewrite = fixture.recovery_rotation(&fixture.keys[3], &[])?;
    let rewrite_frame = signed_frame(&rewrite, &fixture.keys[1], &[])?;
    let InteractedLog {
        mut log,
        keys,
        first,
        ..
    } = fixture;
    log.submit(&signed_frame(&later, &keys[1], &[])?)?;

    let refused = log.submit(&rewrite_frame);

    assert!(
        matches!(
            &refused,
            Err(KelRejection::Duplicity { sn, recorded })
                if *sn == SequenceNo::new(1) && *recorded == said_of(&first)
        ),
        "a rotation cannot supersede behind the latest establishment event, and the log \
         answered {refused:?}"
    );
    assert_eq!(log.state.len(), 4);
    Ok(())
}

#[test]
fn rotation_contesting_a_committed_rotation_is_duplicity() -> TestOutcome {
    let fixture = interacted_log()?;
    let committed = fixture.recovery_rotation(&fixture.keys[2], &[])?;
    let rival = fixture.recovery_rotation(&fixture.keys[3], &[])?;
    let rival_frame = signed_frame(&rival, &fixture.keys[1], &[])?;
    let InteractedLog { mut log, keys, .. } = fixture;
    log.submit(&signed_frame(&committed, &keys[1], &[])?)?;

    let refused = log.submit(&rival_frame);

    assert!(
        matches!(
            &refused,
            Err(KelRejection::Duplicity { sn, recorded })
                if *sn == SequenceNo::new(1) && *recorded == said_of(&committed)
        ),
        "a rotation never supersedes a rotation, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn recovery_rotation_that_cuts_this_witness_is_refused_under_designated_only_admission()
-> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[&fixture.staying])?;
    let receipt = fixture.leaving.receipt(&rot, 0)?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[receipt])?;
    let mut log = fixture.log;

    let refused = log.submit(&rot_frame);

    assert!(
        matches!(refused, Err(KelRejection::NotDesignated)),
        "the superseding rotation no longer names this witness, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn recovery_rotation_the_controller_did_not_sign_supersedes_nothing() -> TestOutcome {
    let fixture = interacted_log()?;
    let stranger = controller_key(9)?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[])?;
    let mut log = fixture.log;

    let refused = log.submit(&signed_frame(&rot, &stranger, &[])?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Refused(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "the rotation opens the commitment with no valid signature, and the log answered \
         {refused:?}"
    );
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn replaying_a_supersession_rebuilds_the_superseded_log() -> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[&fixture.leaving])?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[])?;
    let InteractedLog {
        mut log,
        subject,
        keys,
        staying,
        icp,
        first,
        second,
        ..
    } = fixture;
    log.submit(&rot_frame)?;
    let frames = [
        signed_frame(&icp, &keys[0], &[])?,
        signed_frame(&first, &keys[0], &[])?,
        signed_frame(&second, &keys[0], &[])?,
    ];

    let mut reopened = WitnessedLog::new(
        subject,
        &staying,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    reopened.replay(&[
        KelLedgerEvent::EventCommitted(committed_record(&icp, 0, &frames[0])),
        KelLedgerEvent::EventCommitted(committed_record(&first, 1, &frames[1])),
        KelLedgerEvent::EventCommitted(committed_record(&second, 2, &frames[2])),
        superseding(&rot, 1, &rot_frame),
    ]);

    assert_eq!(reopened.state.health(), KelLogHealth::Sound);
    assert_eq!(reopened.state.records(), log.state.records());
    assert_eq!(reopened.state.key_state(), log.state.key_state());
    assert_eq!(
        reopened
            .state
            .witness_index_at(SequenceNo::new(1), &staying.aid),
        Some(0)
    );
    Ok(())
}

#[test]
fn replaying_a_supersession_of_a_rotation_replaces_the_key_state_and_witness_set_it_established()
-> TestOutcome {
    let fixture = interacted_log()?;
    let superseded = fixture.recovery_rotation(&fixture.keys[2], &[&fixture.leaving])?;
    let replacement = fixture.recovery_rotation(&fixture.keys[3], &[])?;
    let frames = [
        signed_frame(&fixture.icp, &fixture.keys[0], &[])?,
        signed_frame(&superseded, &fixture.keys[1], &[])?,
        signed_frame(&replacement, &fixture.keys[1], &[])?,
    ];
    let InteractedLog {
        subject,
        leaving,
        staying,
        icp,
        ..
    } = fixture;
    let new_log = || {
        WitnessedLog::new(
            subject.clone(),
            &staying,
            WitnessAdmissionPolicy::DesignatedWitnessOnly,
        )
    };
    let mut direct = new_log();
    direct.replay(&[
        KelLedgerEvent::EventCommitted(committed_record(&icp, 0, &frames[0])),
        KelLedgerEvent::EventCommitted(committed_record(&replacement, 1, &frames[2])),
    ]);

    let mut superseding_log = new_log();
    superseding_log.replay(&[
        KelLedgerEvent::EventCommitted(committed_record(&icp, 0, &frames[0])),
        KelLedgerEvent::EventCommitted(committed_record(&superseded, 1, &frames[1])),
        superseding(&replacement, 1, &frames[2]),
    ]);

    assert_eq!(superseding_log.state.health(), KelLogHealth::Sound);
    assert_eq!(superseding_log.state.records(), direct.state.records());
    assert_eq!(superseding_log.state.key_state(), direct.state.key_state());
    assert_eq!(
        superseding_log
            .state
            .witness_index_at(SequenceNo::new(1), &leaving.aid),
        Some(0)
    );
    assert_eq!(
        superseding_log
            .state
            .witness_index_at(SequenceNo::new(1), &staying.aid),
        Some(1)
    );
    Ok(())
}

#[test]
fn replaying_a_supersession_of_a_position_the_log_does_not_hold_corrupts_it() -> TestOutcome {
    let fixture = interacted_log()?;
    let beyond = rotation(RotationSpec {
        subject: &fixture.subject,
        prior: fixture.second.said(),
        sn: 3,
        revealed: &fixture.keys[1],
        next: &fixture.keys[2],
        prior_witnesses: fixture.witnesses.witnesses.clone(),
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let beyond_frame = signed_frame(&beyond, &fixture.keys[1], &[])?;
    let mut log = fixture.log;

    log.replay(&[superseding(&beyond, 3, &beyond_frame)]);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn corrupted_log_applies_no_supersession_even_one_that_would_hold() -> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[])?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[])?;
    let InteractedLog {
        mut log,
        keys,
        icp,
        first,
        ..
    } = fixture;
    let icp_frame = signed_frame(&icp, &keys[0], &[])?;
    let first_frame = signed_frame(&first, &keys[0], &[])?;
    log.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &icp, 0, &icp_frame,
    ))]);

    log.replay(&[superseding(&rot, 1, &rot_frame)]);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert_eq!(log.state.len(), 3);
    assert_eq!(
        log.state.record_at(SequenceNo::new(1)),
        Some(&committed_record(&first, 1, &first_frame))
    );
    Ok(())
}

#[test]
fn replaying_a_supersession_whose_replacement_sits_elsewhere_corrupts_the_log() -> TestOutcome {
    let fixture = interacted_log()?;
    let rot = fixture.recovery_rotation(&fixture.keys[2], &[])?;
    let rot_frame = signed_frame(&rot, &fixture.keys[1], &[])?;
    let mut log = fixture.log;

    log.replay(&[KelLedgerEvent::EventSuperseded(SupersededKelTransition {
        from_sn: SequenceNo::new(2),
        replacement: committed_record(&rot, 1, &rot_frame),
    })]);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert_eq!(log.state.len(), 3);
    Ok(())
}

#[test]
fn replaying_a_supersession_of_the_inception_corrupts_the_log() -> TestOutcome {
    let InteractedLog {
        mut log, keys, icp, ..
    } = interacted_log()?;
    let icp_frame = signed_frame(&icp, &keys[0], &[])?;

    log.replay(&[superseding(&icp, 0, &icp_frame)]);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert_eq!(log.state.len(), 3);
    Ok(())
}
