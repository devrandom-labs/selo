//! The CBOR format of a witness's durable KEL events and of the snapshot a key event log is
//! restored from.

mod kel_fixtures;

use std::error::Error;

use ciborium::{de, ser};
use kel_fixtures::{
    RotationSpec, WitnessKey, WitnessSet, WitnessedLog, committed_record, controller_key,
    digest_seal, inception, interaction, rotation, signed_frame, subject_of, witness_key,
};
use mnesis::AggregateState;
use mnesis_store::{Json, SerdeFormat};
use selo_actors::{
    Cbor, CborFault, CommittedKelRecord, KelAggregateState, KelLedgerEvent, KelLogHealth,
    KelSnapshotFault, SupersededKelTransition, WitnessAdmissionPolicy,
};
use selo_core::SequenceNo;
use serde::Serialize;

type TestOutcome = Result<(), Box<dyn Error>>;

/// A log holding an inception, a rotation that cuts one of its two witnesses, and an
/// interaction, with the witnesses and the record its inception was committed as.
struct RotatedLog {
    log: WitnessedLog,
    leaving: WitnessKey,
    staying: WitnessKey,
    inception_record: CommittedKelRecord,
    interaction_record: CommittedKelRecord,
}

fn rotated_log() -> Result<RotatedLog, Box<dyn Error>> {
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
    let (icp_frame, ixn_frame) = (
        signed_frame(&icp, &first, &[])?,
        signed_frame(&ixn, &second, &[])?,
    );
    log.submit(&icp_frame)?;
    log.submit(&signed_frame(&rot, &second, &[])?)?;
    log.submit(&ixn_frame)?;
    Ok(RotatedLog {
        log,
        leaving,
        staying,
        inception_record: committed_record(&icp, 0, &icp_frame),
        interaction_record: committed_record(&ixn, 2, &ixn_frame),
    })
}

/// The wire shape of a snapshot, for writing snapshots no log would produce.
#[derive(Serialize)]
struct ForgedSnapshot {
    records: Vec<CommittedKelRecord>,
}

#[test]
fn committed_event_is_read_back_as_it_was_written() -> TestOutcome {
    let RotatedLog {
        inception_record, ..
    } = rotated_log()?;
    let committed = KelLedgerEvent::EventCommitted(inception_record);

    let written = Cbor.serialize(&committed)?;
    let read: KelLedgerEvent = Cbor.deserialize(&written)?;

    assert_eq!(read, committed);
    Ok(())
}

#[test]
fn superseded_event_is_read_back_as_it_was_written() -> TestOutcome {
    let RotatedLog {
        interaction_record, ..
    } = rotated_log()?;
    let superseded = KelLedgerEvent::EventSuperseded(SupersededKelTransition {
        from_sn: SequenceNo::new(2),
        replacement: interaction_record,
    });

    let written = Cbor.serialize(&superseded)?;
    let read: KelLedgerEvent = Cbor.deserialize(&written)?;

    assert_eq!(read, superseded);
    Ok(())
}

#[test]
fn written_event_carries_its_frame_once_and_is_under_half_of_its_json() -> TestOutcome {
    let RotatedLog {
        inception_record, ..
    } = rotated_log()?;
    let frame_len = inception_record.frame.as_bytes().len();
    let committed = KelLedgerEvent::EventCommitted(inception_record);

    let cbor_len = Cbor.serialize(&committed)?.len();
    let json_len = Json.serialize(&committed)?.len();

    let envelope_len = cbor_len
        .checked_sub(frame_len)
        .ok_or("the written event is shorter than the frame it carries")?;
    assert!(
        envelope_len <= 96,
        "{envelope_len} bytes surround a frame of {frame_len} bytes"
    );
    assert!(
        cbor_len
            .checked_mul(2)
            .is_some_and(|doubled| doubled < json_len),
        "CBOR took {cbor_len} bytes and JSON {json_len}"
    );
    Ok(())
}

#[test]
fn snapshot_restores_the_log_it_was_taken_of() -> TestOutcome {
    let RotatedLog {
        log,
        leaving,
        staying,
        ..
    } = rotated_log()?;

    let written = Cbor.serialize(&log.state)?;
    let restored: KelAggregateState = Cbor.deserialize(&written)?;

    assert_eq!(restored.health(), KelLogHealth::Sound);
    assert_eq!(restored.records(), log.state.records());
    assert_eq!(restored.key_state(), log.state.key_state());
    assert_eq!(
        restored.witness_index_at(SequenceNo::new(0), &leaving.aid),
        Some(0)
    );
    assert_eq!(
        restored.witness_index_at(SequenceNo::new(1), &leaving.aid),
        None
    );
    assert_eq!(
        restored.witness_index_at(SequenceNo::new(2), &staying.aid),
        Some(0)
    );
    Ok(())
}

#[test]
fn snapshot_of_a_log_without_events_restores_a_log_without_events() -> TestOutcome {
    let written = Cbor.serialize(&KelAggregateState::initial())?;
    let restored: KelAggregateState = Cbor.deserialize(&written)?;

    assert_eq!(restored.health(), KelLogHealth::Sound);
    assert_eq!(restored.records(), &[]);
    assert_eq!(restored.key_state(), None);
    Ok(())
}

#[test]
fn log_that_failed_to_replay_is_not_snapshotted() -> TestOutcome {
    let RotatedLog {
        mut log,
        inception_record,
        ..
    } = rotated_log()?;
    log.replay(&[KelLedgerEvent::EventCommitted(inception_record)]);

    let refused = Cbor.serialize(&log.state);

    assert_eq!(log.state.health(), KelLogHealth::Corrupted);
    assert!(
        matches!(
            &refused,
            Err(CborFault::Encode(ser::Error::Value(reason)))
                if *reason == KelSnapshotFault::CorruptedLog.to_string()
        ),
        "a corrupted log has no state worth restoring, and the format answered {refused:?}"
    );
    Ok(())
}

#[test]
fn snapshot_whose_records_do_not_chain_restores_nothing() -> TestOutcome {
    let RotatedLog {
        inception_record,
        interaction_record,
        ..
    } = rotated_log()?;
    let forged = Cbor.serialize(&ForgedSnapshot {
        records: vec![inception_record, interaction_record],
    })?;

    let refused = Cbor.deserialize::<KelAggregateState>(&forged);

    assert!(
        matches!(
            &refused,
            Err(CborFault::Decode(de::Error::Semantic(None, reason)))
                if *reason == KelSnapshotFault::UnfoldableRecords.to_string()
        ),
        "an interaction cannot follow the inception at sequence number two, and the format \
         answered {refused:?}"
    );
    Ok(())
}

#[test]
fn bytes_after_the_written_value_are_refused() -> TestOutcome {
    let RotatedLog {
        inception_record, ..
    } = rotated_log()?;
    let mut written = Cbor.serialize(&KelLedgerEvent::EventCommitted(inception_record))?;
    written.push(0);

    let refused = Cbor.deserialize::<KelLedgerEvent>(&written);

    assert!(
        matches!(refused, Err(CborFault::TrailingBytes { len: 1 })),
        "one byte follows the event, and the format answered {refused:?}"
    );
    Ok(())
}

#[test]
fn bytes_that_stop_inside_a_value_are_refused() -> TestOutcome {
    let RotatedLog {
        inception_record, ..
    } = rotated_log()?;
    let written = Cbor.serialize(&KelLedgerEvent::EventCommitted(inception_record))?;
    let cut = written
        .get(..written.len() / 2)
        .ok_or("the written event is empty")?;

    let refused = Cbor.deserialize::<KelLedgerEvent>(cut);

    assert!(
        matches!(&refused, Err(CborFault::Decode(de::Error::Io(_)))),
        "the value stops halfway, and the format answered {refused:?}"
    );
    Ok(())
}

#[derive(Serialize)]
struct CorruptedGenerationsSnapshot {
    records: Vec<CommittedKelRecord>,
    branch_generation: u64,
    record_generations: Vec<u64>,
}

#[test]
fn snapshot_preserves_supersession_record_generations_and_rejects_mismatched_generations()
-> TestOutcome {
    let (first, second, third) = (
        controller_key(71)?,
        controller_key(72)?,
        controller_key(73)?,
    );
    let witness = witness_key(74)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let icp = inception(&first, &second, witnesses.clone())?;
    let subject = subject_of(&icp);
    let ixn = interaction(&icp, &subject, 1, vec![digest_seal(b"superseded")?])?;
    let rot = rotation(RotationSpec {
        subject: &subject,
        prior: icp.said(),
        sn: 1,
        revealed: &second,
        next: &third,
        prior_witnesses: witnesses.witnesses,
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;
    let mut log = WitnessedLog::new(
        subject,
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&signed_frame(&icp, &first, &[])?)?;
    log.submit(&signed_frame(&ixn, &first, &[])?)?;
    log.submit(&signed_frame(&rot, &second, &[])?)?;

    let written = Cbor.serialize(&log.state)?;
    let restored: KelAggregateState = Cbor.deserialize(&written)?;
    assert_eq!(restored.branch_generation(), 1);
    assert_eq!(
        restored.record_branch_generation_at(SequenceNo::new(0)),
        Some(0)
    );
    assert_eq!(
        restored.record_branch_generation_at(SequenceNo::new(1)),
        Some(1)
    );

    let mismatched = Cbor.serialize(&CorruptedGenerationsSnapshot {
        records: log.state.records().to_vec(),
        branch_generation: 1,
        record_generations: vec![0],
    })?;
    assert!(Cbor.deserialize::<KelAggregateState>(&mismatched).is_err());

    let non_monotonic = Cbor.serialize(&CorruptedGenerationsSnapshot {
        records: log.state.records().to_vec(),
        branch_generation: 1,
        record_generations: vec![1, 0],
    })?;
    assert!(
        Cbor.deserialize::<KelAggregateState>(&non_monotonic)
            .is_err()
    );

    let exceeds_branch = Cbor.serialize(&CorruptedGenerationsSnapshot {
        records: log.state.records().to_vec(),
        branch_generation: 1,
        record_generations: vec![0, 2],
    })?;
    assert!(
        Cbor.deserialize::<KelAggregateState>(&exceeds_branch)
            .is_err()
    );
    Ok(())
}
