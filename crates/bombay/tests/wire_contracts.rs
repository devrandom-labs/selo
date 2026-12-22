//! Wire-level laws of the Selo mesh contracts: bounds that keep every call and reply inside
//! the high-assurance wire, CBOR byte-string framing of opaque frames, and re-validation of
//! every bounded value on decode.
//!
//! Encoding goes through `ciborium` with the same calls Bombay's `wire = "binary"` makes
//! (`into_writer`, `from_reader_with_recursion_limit(.., 64)`).

use bytes::Bytes;
use selo_bombay::{
    BadaRevisionReceipt, DeviceDirectoryPublication, DuplicityEvidence, DuplicityStanding,
    EnqueueDisposition, EscrowCause, FrameBatch, HIGH_ASSURANCE_MESH_WIRE_LIMITS, HandleClaim,
    HandleClaimReceipt, HandleError, HandleKind, HandleResolution, KelRange, KelRangeLimit,
    KelRangeQuery, MAX_FRAME_BATCH_BYTES, MAX_FRAME_BATCH_ITEMS, MAX_HANDLE_BYTES,
    MAX_KEL_RANGE_EVENTS, MAX_MAILBOX_FETCH_ITEMS, MAX_PROOF_ENVELOPE_BYTES, MailboxBatch,
    MailboxEnqueue, MailboxFetch, MailboxFetchLimit, MailboxSeq, NormalizedHandle,
    RangeCompleteness, RegistrarRefusal, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
    RelayRefusal, RelayWakeSignal, SeloTopic, VerifiedHandleRecord, WatcherRefusal, WireBoundError,
    WitnessAck, WitnessReceipted, WitnessRefusal,
};
use selo_core::{
    BoundedTeaserBytes, CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid,
    EnvelopeSaid, EventSaid, HIGH_ASSURANCE_MAX_FRAME_BYTES, InfraNodeAid, SequenceNo, WakeClass,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const CONTROLLER: &str = "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_CONTROLLER: &str = "EHJvdXRlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DEVICE: &str = "EG5vYm9keQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const WITNESS: &str = "BGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SAID_ONE: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
const SAID_TWO: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC";

fn binary<T: Serialize>(value: &T) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)?;
    Ok(out)
}

fn from_binary<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Box<dyn std::error::Error>> {
    let mut rest = bytes;
    let value = ciborium::de::from_reader_with_recursion_limit(&mut rest, 64)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err("trailing bytes after binary payload".into())
    }
}

fn frame(len: usize, fill: u8) -> Result<CesrFrame, Box<dyn std::error::Error>> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; len]))?)
}

fn sn(value: u128) -> SequenceNo {
    SequenceNo::new(value)
}

fn round_trips<T>(value: &T) -> TestOutcome
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let decoded: T = from_binary(&binary(value)?)?;
    assert_eq!(&decoded, value);
    Ok(())
}

#[test]
fn wire_ceilings_agree_across_layers() {
    assert_eq!(HIGH_ASSURANCE_MAX_FRAME_BYTES, 131_072);
    assert_eq!(
        HIGH_ASSURANCE_MESH_WIRE_LIMITS.proof_bytes.get(),
        HIGH_ASSURANCE_MAX_FRAME_BYTES
    );
    assert_eq!(HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get(), 524_288);
    assert_eq!(MAX_PROOF_ENVELOPE_BYTES, HIGH_ASSURANCE_MAX_FRAME_BYTES);
    assert_eq!(MAX_FRAME_BATCH_BYTES, 3 * HIGH_ASSURANCE_MAX_FRAME_BYTES);
    assert_eq!(MAX_FRAME_BATCH_ITEMS, 64);
}

#[test]
fn frame_batch_item_bound_is_exact() -> TestOutcome {
    let at_bound = FrameBatch::new(vec![frame(1, 0xAA)?; MAX_FRAME_BATCH_ITEMS])?;
    assert_eq!(at_bound.frames().len(), 64);
    assert_eq!(
        FrameBatch::new(vec![frame(1, 0xAA)?; MAX_FRAME_BATCH_ITEMS + 1]),
        Err(WireBoundError::BatchItems { len: 65 })
    );
    assert_eq!(FrameBatch::new(Vec::new())?.into_frames(), Vec::new());
    Ok(())
}

#[test]
fn frame_batch_byte_bound_is_exact() -> TestOutcome {
    let full = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0x55)?;
    let at_bound = FrameBatch::new(vec![full.clone(); 3])?;
    assert_eq!(
        at_bound
            .frames()
            .iter()
            .map(|item| item.as_bytes().len())
            .sum::<usize>(),
        MAX_FRAME_BATCH_BYTES
    );
    assert_eq!(
        FrameBatch::new(vec![full.clone(), full.clone(), full, frame(1, 0x55)?]),
        Err(WireBoundError::BatchBytes)
    );
    Ok(())
}

#[test]
fn frame_batch_bounds_are_enforced_again_on_decode() -> TestOutcome {
    let too_many = binary(&vec![frame(1, 0x01)?; MAX_FRAME_BATCH_ITEMS + 1])?;
    assert!(from_binary::<FrameBatch>(&too_many).is_err());
    let full = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0x02)?;
    let too_heavy = binary(&vec![full.clone(), full.clone(), full, frame(1, 0x02)?])?;
    assert!(from_binary::<FrameBatch>(&too_heavy).is_err());
    let within = binary(&vec![frame(7, 0x03)?; 2])?;
    assert_eq!(
        from_binary::<FrameBatch>(&within)?,
        FrameBatch::new(vec![frame(7, 0x03)?; 2])?
    );
    Ok(())
}

#[test]
fn heaviest_kel_range_reply_fits_the_high_assurance_input_bound() -> TestOutcome {
    let full = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0x7F)?;
    let reply: Result<KelRange, WitnessRefusal> = Ok(KelRange {
        frames: FrameBatch::new(vec![full; 3])?,
        completeness: RangeCompleteness::More {
            resume_from: sn(u128::MAX),
        },
    });
    let encoded = binary(&reply)?;
    // 3 frames x (5-byte byte-string header + 131,072 bytes) plus 79 bytes of structure.
    assert_eq!(encoded.len(), 393_310);
    assert!(encoded.len() <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get());
    assert_eq!(
        from_binary::<Result<KelRange, WitnessRefusal>>(&encoded)?,
        reply
    );
    Ok(())
}

#[test]
fn frame_inside_a_contract_is_one_cbor_byte_string() -> TestOutcome {
    let ack = WitnessAck::Receipted {
        receipt: frame(300, 0xEE)?,
    };
    let encoded = binary(&ack)?;
    // {"Receipted": {"receipt": h'..300..'}}:
    // a1 | 69 "Receipted" | a1 | 67 "receipt" | 59 01 2c | 300 bytes
    assert_eq!(encoded.len(), 1 + 10 + 1 + 8 + 3 + 300);
    assert_eq!(encoded.get(20..23), Some([0x59, 0x01, 0x2C].as_slice()));
    assert_eq!(encoded.get(23..), Some(vec![0xEE; 300].as_slice()));
    assert_eq!(from_binary::<WitnessAck>(&encoded)?, ack);
    Ok(())
}

#[test]
fn item_limits_admit_one_through_their_maximum() -> TestOutcome {
    assert_eq!(MAX_KEL_RANGE_EVENTS, 64);
    assert_eq!(MAX_MAILBOX_FETCH_ITEMS, 64);
    assert_eq!(
        KelRangeLimit::new(0),
        Err(WireBoundError::Limit {
            requested: 0,
            max: 64
        })
    );
    assert_eq!(KelRangeLimit::new(1)?.get(), 1);
    assert_eq!(KelRangeLimit::new(64)?.get(), 64);
    assert_eq!(
        KelRangeLimit::new(65),
        Err(WireBoundError::Limit {
            requested: 65,
            max: 64
        })
    );
    assert_eq!(
        MailboxFetchLimit::new(0),
        Err(WireBoundError::Limit {
            requested: 0,
            max: 64
        })
    );
    assert_eq!(MailboxFetchLimit::new(1)?.get(), 1);
    assert_eq!(MailboxFetchLimit::new(64)?.get(), 64);
    assert_eq!(
        MailboxFetchLimit::new(u16::MAX),
        Err(WireBoundError::Limit {
            requested: u16::MAX,
            max: 64
        })
    );
    Ok(())
}

#[test]
fn item_limits_are_enforced_again_on_decode() -> TestOutcome {
    assert_eq!(binary(&KelRangeLimit::new(64)?)?, binary(&64_u16)?);
    assert_eq!(
        from_binary::<KelRangeLimit>(&binary(&64_u16)?)?,
        KelRangeLimit::new(64)?
    );
    assert!(from_binary::<KelRangeLimit>(&binary(&0_u16)?).is_err());
    assert!(from_binary::<KelRangeLimit>(&binary(&65_u16)?).is_err());
    assert!(from_binary::<MailboxFetchLimit>(&binary(&0_u16)?).is_err());
    assert!(from_binary::<MailboxFetchLimit>(&binary(&65_u16)?).is_err());
    Ok(())
}

#[test]
fn witness_contracts_round_trip_on_the_binary_wire() -> TestOutcome {
    round_trips(&KelRangeQuery {
        subject: ControllerAid::parse(CONTROLLER)?,
        from_sn: sn(0),
        limit: KelRangeLimit::new(64)?,
    })?;
    round_trips(&WitnessAck::Escrowed {
        cause: EscrowCause::UnanchoredDelegation,
    })?;
    round_trips(&KelRange {
        frames: FrameBatch::new(vec![frame(64, 1)?, frame(65, 2)?])?,
        completeness: RangeCompleteness::Complete,
    })?;
    for refusal in [
        WitnessRefusal::Duplicitous {
            recorded: EventSaid::parse(SAID_ONE)?,
        },
        WitnessRefusal::InvalidEvent,
        WitnessRefusal::UnknownSubject,
        WitnessRefusal::QuotaExceeded,
        WitnessRefusal::CommitUncertain,
        WitnessRefusal::Unavailable,
    ] {
        round_trips(&refusal)?;
    }
    Ok(())
}

#[test]
fn registrar_contracts_round_trip_on_the_binary_wire() -> TestOutcome {
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let controller = ControllerAid::parse(CONTROLLER)?;
    round_trips(&HandleClaim {
        handle: handle.clone(),
        controller: controller.clone(),
        root_signed_reply: frame(512, 9)?,
    })?;
    round_trips(&DeviceDirectoryPublication {
        controller: controller.clone(),
        root_signed_reply: frame(512, 8)?,
    })?;
    round_trips(&HandleClaimReceipt {
        handle: handle.clone(),
        controller: controller.clone(),
    })?;
    round_trips(&BadaRevisionReceipt {
        controller: controller.clone(),
        kel_sn: sn(7),
    })?;
    round_trips(&HandleResolution::Claimed {
        record: Box::new(VerifiedHandleRecord {
            handle,
            controller,
            root_signed_reply: frame(512, 7)?,
        }),
    })?;
    round_trips(&HandleResolution::Unclaimed)?;
    for refusal in [
        RegistrarRefusal::HandleTaken {
            holder: ControllerAid::parse(OTHER_CONTROLLER)?,
        },
        RegistrarRefusal::InvalidClaimBinding,
        RegistrarRefusal::StaleOrReplayedClaim,
        RegistrarRefusal::UnauthorizedController,
        RegistrarRefusal::QuotaExceeded,
        RegistrarRefusal::CommitUncertain,
        RegistrarRefusal::Unavailable,
    ] {
        round_trips(&refusal)?;
    }
    Ok(())
}

#[test]
fn mailbox_contracts_round_trip_on_the_binary_wire() -> TestOutcome {
    round_trips(&MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(SAID_ONE)?,
        command_id: CommandSaid::parse(SAID_TWO)?,
        sealed_envelope: frame(4_096, 0x11)?,
        sealed_push_teaser: Some(BoundedTeaserBytes::new(Bytes::from(vec![0x22; 2_048]))?),
        wake_class: WakeClass::UserActionRequired,
    })?;
    round_trips(&MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(SAID_ONE)?,
        command_id: CommandSaid::parse(SAID_TWO)?,
        sealed_envelope: frame(1, 0x11)?,
        sealed_push_teaser: None,
        wake_class: WakeClass::BackgroundSync,
    })?;
    round_trips(&MailboxFetch {
        after_seq: MailboxSeq::START,
        limit: MailboxFetchLimit::new(64)?,
    })?;
    round_trips(&RelayEnqueueReceipt {
        seq: MailboxSeq::new(u64::MAX),
        disposition: EnqueueDisposition::Deduplicated,
    })?;
    round_trips(&RelayAckReceipt {
        acked_through: MailboxSeq::new(41),
    })?;
    for refusal in [
        RelayRefusal::OwnerQuotaExceeded,
        RelayRefusal::ExternalQuotaExceeded,
        RelayRefusal::UnauthorizedCaller,
        RelayRefusal::UnknownRecipient,
        RelayRefusal::CommitUncertain,
        RelayRefusal::Unavailable,
    ] {
        round_trips(&refusal)?;
    }
    assert_eq!(MailboxSeq::START.value(), 0);
    Ok(())
}

fn queued(seq: u64, len: usize) -> Result<RelayQueuedItem, Box<dyn std::error::Error>> {
    Ok(RelayQueuedItem {
        seq: MailboxSeq::new(seq),
        envelope_said: EnvelopeSaid::parse(SAID_ONE)?,
        sealed_envelope: frame(len, 0x33)?,
    })
}

#[test]
fn mailbox_batch_shares_the_frame_batch_budget() -> TestOutcome {
    let at_items = MailboxBatch::new(vec![queued(1, 1)?; MAX_FRAME_BATCH_ITEMS])?;
    assert_eq!(at_items.items().len(), 64);
    assert_eq!(
        MailboxBatch::new(vec![queued(1, 1)?; MAX_FRAME_BATCH_ITEMS + 1]),
        Err(WireBoundError::BatchItems { len: 65 })
    );
    let full = queued(2, HIGH_ASSURANCE_MAX_FRAME_BYTES)?;
    let at_bytes = MailboxBatch::new(vec![full.clone(); 3])?;
    round_trips(&at_bytes)?;
    assert!(binary(&at_bytes)?.len() <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get());
    assert_eq!(
        MailboxBatch::new(vec![
            full.clone(),
            full.clone(),
            full.clone(),
            queued(3, 1)?
        ]),
        Err(WireBoundError::BatchBytes)
    );
    let too_heavy = binary(&vec![full.clone(), full.clone(), full, queued(3, 1)?])?;
    assert!(from_binary::<MailboxBatch>(&too_heavy).is_err());
    assert_eq!(at_items.into_items().len(), 64);
    Ok(())
}

#[test]
fn watcher_contracts_round_trip_on_the_binary_wire() -> TestOutcome {
    round_trips(&DuplicityStanding::Unobserved)?;
    round_trips(&DuplicityStanding::Consistent {
        observed_through: sn(12),
    })?;
    let duplicitous = DuplicityStanding::Duplicitous {
        evidence: Box::new(DuplicityEvidence {
            evidence_said: DelEvidenceSaid::parse(SAID_ONE)?,
            subject: ControllerAid::parse(CONTROLLER)?,
            sn: sn(3),
            first: frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0xA1)?,
            second: frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0xA2)?,
        }),
    };
    round_trips(&duplicitous)?;
    assert!(binary(&duplicitous)?.len() <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get());
    round_trips(&WatcherRefusal::QuotaExceeded)?;
    round_trips(&WatcherRefusal::Unavailable)?;
    Ok(())
}

#[test]
fn refusals_read_as_their_cause() -> TestOutcome {
    assert_eq!(
        WitnessRefusal::Duplicitous {
            recorded: EventSaid::parse(SAID_ONE)?
        }
        .to_string(),
        "a conflicting event is already recorded at this sequence number"
    );
    assert_eq!(
        RegistrarRefusal::StaleOrReplayedClaim.to_string(),
        "the signed message is stale or replayed"
    );
    assert_eq!(
        RelayRefusal::OwnerQuotaExceeded.to_string(),
        "the owner-reserved mailbox slice is full"
    );
    assert_eq!(
        WatcherRefusal::Unavailable.to_string(),
        "the watcher is unavailable"
    );
    Ok(())
}

#[test]
fn witness_receipted_topic_payload_round_trips_as_json() -> TestOutcome {
    let payload = WitnessReceipted {
        aid: ControllerAid::parse(CONTROLLER)?,
        sn: sn(255),
        event_said: EventSaid::parse(SAID_ONE)?,
        witness: InfraNodeAid::parse(WITNESS)?,
    };
    let json = serde_json::to_string(&payload)?;
    assert_eq!(
        json,
        format!(
            r#"{{"aid":"{CONTROLLER}","sn":"ff","event_said":"{SAID_ONE}","witness":"{WITNESS}"}}"#
        )
    );
    assert_eq!(serde_json::from_str::<WitnessReceipted>(&json)?, payload);
    assert_eq!(WitnessReceipted::TOPIC, SeloTopic::WitnessReceipted);
    Ok(())
}

#[test]
fn witness_receipted_rejects_a_transferable_witness_and_unknown_fields() {
    let transferable_witness = format!(
        r#"{{"aid":"{CONTROLLER}","sn":"0","event_said":"{SAID_ONE}","witness":"{CONTROLLER}"}}"#
    );
    assert!(serde_json::from_str::<WitnessReceipted>(&transferable_witness).is_err());
    let extra_field = format!(
        r#"{{"aid":"{CONTROLLER}","sn":"0","event_said":"{SAID_ONE}","witness":"{WITNESS}","extra":1}}"#
    );
    assert!(serde_json::from_str::<WitnessReceipted>(&extra_field).is_err());
}

#[test]
fn relay_wake_signal_topic_payload_costs_four_json_bytes_per_teaser_byte() -> TestOutcome {
    let without_teaser = RelayWakeSignal {
        recipient_node_aid: DeviceNodeAid::parse(DEVICE)?,
        wake_class: WakeClass::UserActionRequired,
        collapse_key: CommandSaid::parse(SAID_TWO)?,
        push_teaser: None,
    };
    let bare = serde_json::to_string(&without_teaser)?;
    assert_eq!(
        bare,
        format!(
            r#"{{"recipient_node_aid":"{DEVICE}","wake_class":"UserActionRequired","collapse_key":"{SAID_TWO}","push_teaser":null}}"#
        )
    );
    let with_teaser = RelayWakeSignal {
        push_teaser: Some(BoundedTeaserBytes::new(Bytes::from(vec![0xFF; 2_048]))?),
        ..without_teaser.clone()
    };
    let heaviest = serde_json::to_string(&with_teaser)?;
    // Bombay 0.20 topics are JSON: 2,048 bytes of 0xFF become "[255,255,...]" = 8,193 bytes.
    assert_eq!(heaviest.len(), bare.len() - "null".len() + 8_193);
    assert_eq!(
        serde_json::from_str::<RelayWakeSignal>(&heaviest)?,
        with_teaser
    );
    assert_eq!(
        serde_json::from_str::<RelayWakeSignal>(&bare)?,
        without_teaser
    );
    assert_eq!(RelayWakeSignal::TOPIC, SeloTopic::RelayWakeSignal);
    Ok(())
}

#[test]
fn relay_wake_signal_rejects_an_oversize_teaser_on_decode() {
    let oversize = format!(
        r#"{{"recipient_node_aid":"{DEVICE}","wake_class":"BackgroundSync","collapse_key":"{SAID_TWO}","push_teaser":[{}]}}"#,
        vec!["1"; 2_049].join(",")
    );
    assert!(serde_json::from_str::<RelayWakeSignal>(&oversize).is_err());
}

#[test]
fn handles_parse_only_in_canonical_form() -> TestOutcome {
    let hosted = NormalizedHandle::parse("alice.b-c_d@selo.id")?;
    assert_eq!(hosted.kind(), HandleKind::Hosted);
    assert_eq!(hosted.as_str(), "alice.b-c_d@selo.id");
    assert_eq!(hosted.to_string(), "alice.b-c_d@selo.id");
    let domain = NormalizedHandle::parse("alice.example.com")?;
    assert_eq!(domain.kind(), HandleKind::Domain);
    for malformed in [
        "",
        "Alice@selo.id",
        " alice@selo.id",
        "alice@selo.id ",
        "alice@@selo.id",
        "alice@bob@selo.id",
        "@selo.id",
        "alice@",
        "alice@selo",
        "alice@selo.1",
        "alice@selo.i",
        "a..b@selo.id",
        ".alice@selo.id",
        "alice.@selo.id",
        "alice@-selo.id",
        "alice@selo-.id",
        "alice@selo..id",
        "alice@selo.id.",
        "al\u{0}ice@selo.id",
        "älice@selo.id",
        "example",
        "example.123",
    ] {
        assert_eq!(NormalizedHandle::parse(malformed), Err(HandleError));
    }
    Ok(())
}

#[test]
fn handle_length_bounds_are_exact() -> TestOutcome {
    let label = "a".repeat(63);
    let longest_domain = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(longest_domain.len(), MAX_HANDLE_BYTES);
    assert_eq!(
        NormalizedHandle::parse(&longest_domain)?.kind(),
        HandleKind::Domain
    );
    let one_over = format!("{label}.{label}.{label}.{}", "b".repeat(62));
    assert_eq!(one_over.len(), MAX_HANDLE_BYTES + 1);
    assert_eq!(NormalizedHandle::parse(&one_over), Err(HandleError));

    assert_eq!(
        NormalizedHandle::parse(&format!("{}@selo.id", "l".repeat(64)))?.kind(),
        HandleKind::Hosted
    );
    assert_eq!(
        NormalizedHandle::parse(&format!("{}@selo.id", "l".repeat(65))),
        Err(HandleError)
    );
    assert_eq!(
        NormalizedHandle::parse(&format!("alice@{}.id", "d".repeat(64))),
        Err(HandleError)
    );
    Ok(())
}

#[test]
fn typed_text_is_normalized_but_decoded_text_is_not() -> TestOutcome {
    assert_eq!(
        NormalizedHandle::normalize_and_parse("  Alice@Selo.ID \n")?,
        NormalizedHandle::parse("alice@selo.id")?
    );
    assert_eq!(
        NormalizedHandle::normalize_and_parse("  "),
        Err(HandleError)
    );
    assert_eq!(
        serde_json::from_str::<NormalizedHandle>(r#""alice@selo.id""#)?,
        NormalizedHandle::parse("alice@selo.id")?
    );
    assert!(serde_json::from_str::<NormalizedHandle>(r#""Alice@selo.id""#).is_err());
    assert_eq!(
        serde_json::to_string(&NormalizedHandle::parse("alice@selo.id")?)?,
        r#""alice@selo.id""#
    );
    Ok(())
}
