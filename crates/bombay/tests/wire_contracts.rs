//! Wire-level laws of the Selo mesh contracts: bounds that keep every call and reply inside
//! the high-assurance wire, CBOR byte-string framing of opaque frames, re-validation of every
//! bounded value on decode, and the sealed envelope's path from sender to device.
//!
//! Encoding goes through `ciborium` with the same calls Bombay's `wire = "binary"` makes
//! (`into_writer`, `from_reader_with_recursion_limit(.., 64)`).

use std::convert::Infallible;
use std::num::NonZeroU64;

use bytes::Bytes;
use keri_events::Identifier;
use selo_bombay::{
    BadaRevisionReceipt, DeviceDirectoryPublication, DuplicityEvidence, DuplicityStanding,
    EnqueueDisposition, EscrowCause, FrameBatch, HIGH_ASSURANCE_MESH_WIRE_LIMITS, HandleClaim,
    HandleClaimReceipt, HandleError, HandleKind, HandleResolution, KelRange, KelRangeError,
    KelRangeLimit, KelRangeQuery, MAX_FRAME_BATCH_BYTES, MAX_FRAME_BATCH_ITEMS, MAX_HANDLE_BYTES,
    MAX_KEL_RANGE_EVENTS, MAX_MAILBOX_FETCH_ITEMS, MAX_PROOF_ENVELOPE_BYTES, MailboxBatch,
    MailboxBatchError, MailboxCursor, MailboxEnqueue, MailboxFetch, MailboxFetchLimit, MailboxSeq,
    NormalizedHandle, RangeCompleteness, RegistrarRefusal, RelayAckReceipt, RelayEnqueueReceipt,
    RelayQueuedItem, RelayRefusal, RelayWakeSignal, SeloTopic, VerifiedHandleRecord,
    WatcherRefusal, WireBoundError, WitnessAck, WitnessReceipted, WitnessRefusal,
};
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid, EnvelopeContext,
    EnvelopeSaid, EventSaid, HIGH_ASSURANCE_MAX_FRAME_BYTES, HpkeError, InceptionConfig,
    InfraNodeAid, KeyAlgorithm, MAX_PUSH_TEASER_WIRE_BYTES, MIN_SEALED_WIRE_BYTES,
    PushTeaserContext, RelayCryptoError, RoleIdentifierError, SealedPushTeaser,
    SealedRelayEnvelope, SecretSeed, SenderAid, SenderAuthority, SenderSigningSlot, SequenceNo,
    SoftwareCustody, TryCryptoRng, TryRng, WakeClass, XWingEncryptionKeyring, XWingKeyPair,
    XWingKeyPurpose, incept, open_push_teaser, open_relay, seal_push_teaser, seal_relay,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::Serialize;
use serde::de::DeserializeOwned;

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const CONTROLLER: &str = "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_CONTROLLER: &str = "EHJvdXRlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DEVICE: &str = "EG5vYm9keQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const WITNESS: &str = "BGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TRANSFERABLE_BASIC: &str = "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SAID_ONE: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
const SAID_TWO: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC";
const SAID_THREE: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD";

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

/// The message of the semantic refusal `bytes` draw when decoded as `T`: a refusal of the
/// value, never a CBOR syntax or framing failure.
fn binary_refusal<T: DeserializeOwned + std::fmt::Debug>(
    bytes: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut rest = bytes;
    match ciborium::de::from_reader_with_recursion_limit::<T, _>(&mut rest, 64) {
        Err(ciborium::de::Error::Semantic(_offset, message)) => Ok(message),
        other => Err(format!("expected a semantic refusal, got {other:?}").into()),
    }
}

/// The message of the data refusal `text` draws when decoded as `T`, without the source
/// position `serde_json` appends: a refusal of the value, never a JSON syntax failure.
fn json_refusal<T: DeserializeOwned + std::fmt::Debug>(
    text: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match serde_json::from_str::<T>(text) {
        Err(refusal) if refusal.is_data() => {
            let message = refusal.to_string();
            let end = message.rfind(" at line ").unwrap_or(message.len());
            Ok(message[..end].to_owned())
        }
        other => Err(format!("expected a data refusal, got {other:?}").into()),
    }
}

fn frame(len: usize, fill: u8) -> Result<CesrFrame, Box<dyn std::error::Error>> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; len]))?)
}

fn sn(value: u128) -> SequenceNo {
    SequenceNo::new(value)
}

fn seq(position: u64) -> Result<MailboxSeq, Box<dyn std::error::Error>> {
    Ok(MailboxSeq::new(
        NonZeroU64::new(position).ok_or("mailbox positions start at 1")?,
    ))
}

/// `len` bytes that carry a sealed frame's outer header for `purpose_tag` and filler after it.
fn sealed_wire(purpose_tag: u8, len: usize, fill: u8) -> Bytes {
    let mut wire = vec![fill; len];
    if let Some(header) = wire.get_mut(..2) {
        header.copy_from_slice(&[0x01, purpose_tag]);
    }
    Bytes::from(wire)
}

fn sealed_envelope(
    len: usize,
    fill: u8,
) -> Result<SealedRelayEnvelope, Box<dyn std::error::Error>> {
    Ok(SealedRelayEnvelope::from_bytes(sealed_wire(
        0x01, len, fill,
    ))?)
}

fn sealed_teaser(len: usize, fill: u8) -> Result<SealedPushTeaser, Box<dyn std::error::Error>> {
    Ok(SealedPushTeaser::from_bytes(sealed_wire(0x02, len, fill))?)
}

/// A distinct envelope SAID per `index`.
fn envelope_said(index: usize) -> Result<EnvelopeSaid, Box<dyn std::error::Error>> {
    Ok(EnvelopeSaid::parse(&format!("E{index:A>43}"))?)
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
    assert_eq!(MAX_FRAME_BATCH_BYTES, 196_608);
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
    let half = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES / 2, 0x55)?;
    let at_bound = FrameBatch::new(vec![full.clone(), half.clone()])?;
    assert_eq!(
        at_bound
            .frames()
            .iter()
            .map(|item| item.as_bytes().len())
            .sum::<usize>(),
        MAX_FRAME_BATCH_BYTES
    );
    assert_eq!(
        FrameBatch::new(vec![full, half, frame(1, 0x55)?]),
        Err(WireBoundError::BatchBytes)
    );
    Ok(())
}

#[test]
fn frame_batch_bounds_are_enforced_again_on_decode() -> TestOutcome {
    let too_many = binary(&vec![frame(1, 0x01)?; MAX_FRAME_BATCH_ITEMS + 1])?;
    assert_eq!(
        binary_refusal::<FrameBatch>(&too_many)?,
        "batch holds 65 items, above the 64-item bound"
    );
    let full = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, 0x02)?;
    let half = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES / 2, 0x02)?;
    let too_heavy = binary(&vec![full, half, frame(1, 0x02)?])?;
    assert_eq!(
        binary_refusal::<FrameBatch>(&too_heavy)?,
        "batch carries more than 196608 frame bytes"
    );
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
    let half = frame(HIGH_ASSURANCE_MAX_FRAME_BYTES / 2, 0x7F)?;
    let reply: Result<KelRange, WitnessRefusal> = Ok(KelRange::new(
        FrameBatch::new(vec![full, half])?,
        RangeCompleteness::More {
            resume_from: sn(u128::MAX),
        },
    )?);
    let encoded = binary(&reply)?;
    // A 5-byte byte-string header on each of the 131,072-byte and 65,536-byte frames, plus
    // 79 bytes of structure.
    assert_eq!(encoded.len(), 196_697);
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
    assert_eq!(
        binary_refusal::<KelRangeLimit>(&binary(&0_u16)?)?,
        "limit 0 is outside 1..=64"
    );
    assert_eq!(
        binary_refusal::<KelRangeLimit>(&binary(&65_u16)?)?,
        "limit 65 is outside 1..=64"
    );
    assert_eq!(
        binary_refusal::<MailboxFetchLimit>(&binary(&0_u16)?)?,
        "limit 0 is outside 1..=64"
    );
    assert_eq!(
        binary_refusal::<MailboxFetchLimit>(&binary(&65_u16)?)?,
        "limit 65 is outside 1..=64"
    );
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
    round_trips(&KelRange::new(
        FrameBatch::new(vec![frame(64, 1)?, frame(65, 2)?])?,
        RangeCompleteness::Complete,
    )?)?;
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

fn enqueue(
    sealed: SealedRelayEnvelope,
    teaser: Option<SealedPushTeaser>,
) -> Result<MailboxEnqueue, Box<dyn std::error::Error>> {
    Ok(MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(SAID_ONE)?,
        recipient_node: DeviceNodeAid::parse(DEVICE)?,
        sender_aid: SenderAid::from(ControllerAid::parse(CONTROLLER)?),
        command_said: CommandSaid::parse(SAID_TWO)?,
        wake_class: WakeClass::UserActionRequired,
        sealed_envelope: sealed,
        collapse_key: None,
        push_teaser: teaser,
    })
}

#[test]
fn mailbox_contracts_round_trip_on_the_binary_wire() -> TestOutcome {
    round_trips(&enqueue(
        sealed_envelope(4_096, 0x11)?,
        Some(sealed_teaser(MAX_PUSH_TEASER_WIRE_BYTES, 0x22)?),
    )?)?;
    round_trips(&MailboxEnqueue {
        wake_class: WakeClass::BackgroundSync,
        collapse_key: Some(CommandSaid::parse(SAID_ONE)?),
        ..enqueue(sealed_envelope(MIN_SEALED_WIRE_BYTES, 0x11)?, None)?
    })?;
    round_trips(&MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(64)?,
    })?;
    round_trips(&MailboxFetch {
        after: MailboxCursor::After(seq(u64::MAX)?),
        limit: MailboxFetchLimit::new(1)?,
    })?;
    round_trips(&RelayEnqueueReceipt {
        seq: seq(u64::MAX)?,
        disposition: EnqueueDisposition::Deduplicated,
    })?;
    round_trips(&RelayAckReceipt {
        acked_through: seq(41)?,
    })?;
    for refusal in [
        RelayRefusal::OwnerQuotaExceeded,
        RelayRefusal::TrustedQuotaExceeded,
        RelayRefusal::ExternalQuotaExceeded,
        RelayRefusal::UnauthorizedCaller,
        RelayRefusal::MisroutedEnvelope,
        RelayRefusal::EnvelopeSaidMismatch,
        RelayRefusal::UnknownRecipient,
        RelayRefusal::CommitUncertain,
        RelayRefusal::Unavailable,
    ] {
        round_trips(&refusal)?;
    }
    Ok(())
}

#[test]
fn a_mailbox_position_is_never_zero() -> TestOutcome {
    assert_eq!(MailboxSeq::FIRST.value(), 1);
    assert_eq!(MailboxSeq::FIRST, seq(1)?);
    assert_eq!(MailboxSeq::FIRST.next(), Some(seq(2)?));
    assert_eq!(seq(u64::MAX)?.next(), None);
    assert_eq!(binary(&seq(7)?)?, binary(&7_u64)?);
    assert_eq!(from_binary::<MailboxSeq>(&binary(&7_u64)?)?, seq(7)?);

    assert_eq!(
        binary_refusal::<MailboxSeq>(&binary(&0_u64)?)?,
        "invalid value: integer `0`, expected a nonzero u64"
    );
    Ok(())
}

#[test]
fn a_receipt_or_queued_item_at_position_zero_does_not_decode() -> TestOutcome {
    #[derive(Serialize)]
    struct AckAtZero {
        acked_through: u64,
    }
    #[derive(Serialize)]
    struct EnqueuedAtZero {
        seq: u64,
        disposition: EnqueueDisposition,
    }

    assert_eq!(
        binary_refusal::<RelayAckReceipt>(&binary(&AckAtZero { acked_through: 0 })?)?,
        "invalid value: integer `0`, expected a nonzero u64"
    );
    assert_eq!(
        binary_refusal::<RelayEnqueueReceipt>(&binary(&EnqueuedAtZero {
            seq: 0,
            disposition: EnqueueDisposition::Enqueued,
        })?)?,
        "invalid value: integer `0`, expected a nonzero u64"
    );
    Ok(())
}

#[test]
fn a_mailbox_cursor_starts_before_every_position() -> TestOutcome {
    assert!(MailboxCursor::Start.precedes(MailboxSeq::FIRST));
    assert!(MailboxCursor::Start.precedes(seq(u64::MAX)?));
    assert!(MailboxCursor::After(seq(4)?).precedes(seq(5)?));
    assert!(!MailboxCursor::After(seq(5)?).precedes(seq(5)?));
    assert!(!MailboxCursor::After(seq(6)?).precedes(seq(5)?));
    assert!(MailboxCursor::Start < MailboxCursor::After(MailboxSeq::FIRST));
    Ok(())
}

fn queued(position: u64, len: usize) -> Result<RelayQueuedItem, Box<dyn std::error::Error>> {
    Ok(RelayQueuedItem {
        seq: seq(position)?,
        envelope_said: envelope_said(usize::try_from(position)?)?,
        sender_aid: SenderAid::from(ControllerAid::parse(CONTROLLER)?),
        command_said: CommandSaid::parse(SAID_TWO)?,
        wake_class: WakeClass::BackgroundSync,
        sealed_envelope: sealed_envelope(len, 0x33)?,
    })
}

fn queued_run(
    positions: std::ops::RangeInclusive<u64>,
    len: usize,
) -> Result<Vec<RelayQueuedItem>, Box<dyn std::error::Error>> {
    positions.map(|position| queued(position, len)).collect()
}

/// Two queued envelopes that together carry exactly `MAX_FRAME_BATCH_BYTES`.
fn heaviest_run() -> Result<Vec<RelayQueuedItem>, Box<dyn std::error::Error>> {
    Ok(vec![
        queued(1, HIGH_ASSURANCE_MAX_FRAME_BYTES)?,
        queued(2, HIGH_ASSURANCE_MAX_FRAME_BYTES / 2)?,
    ])
}

#[test]
fn mailbox_batch_shares_the_frame_batch_budget() -> TestOutcome {
    let at_items = MailboxBatch::new(queued_run(1..=64, MIN_SEALED_WIRE_BYTES)?)?;
    assert_eq!(at_items.items().len(), 64);
    assert_eq!(
        MailboxBatch::new(queued_run(1..=65, MIN_SEALED_WIRE_BYTES)?),
        Err(MailboxBatchError::Budget(WireBoundError::BatchItems {
            len: 65
        }))
    );

    let at_bytes = MailboxBatch::new(heaviest_run()?)?;
    round_trips(&at_bytes)?;
    assert!(binary(&at_bytes)?.len() <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get());
    let mut too_heavy = heaviest_run()?;
    too_heavy.push(queued(3, MIN_SEALED_WIRE_BYTES)?);
    assert_eq!(
        MailboxBatch::new(too_heavy),
        Err(MailboxBatchError::Budget(WireBoundError::BatchBytes))
    );
    assert_eq!(at_items.into_items().len(), 64);
    Ok(())
}

#[test]
fn mailbox_batch_budget_is_enforced_again_on_decode() -> TestOutcome {
    let too_many = binary(&queued_run(1..=65, MIN_SEALED_WIRE_BYTES)?)?;
    assert_eq!(
        binary_refusal::<MailboxBatch>(&too_many)?,
        "batch holds 65 items, above the 64-item bound"
    );
    let mut heavy = heaviest_run()?;
    heavy.push(queued(3, MIN_SEALED_WIRE_BYTES)?);
    assert_eq!(
        binary_refusal::<MailboxBatch>(&binary(&heavy)?)?,
        "batch carries more than 196608 frame bytes"
    );
    let within = queued_run(1..=64, MIN_SEALED_WIRE_BYTES)?;
    assert_eq!(
        from_binary::<MailboxBatch>(&binary(&within)?)?.into_items(),
        within
    );
    Ok(())
}

#[test]
fn mailbox_batch_positions_rise_strictly() -> TestOutcome {
    let len = MIN_SEALED_WIRE_BYTES;
    let repeated = vec![queued(3, len)?, queued(3, len)?];
    let descending = vec![queued(3, len)?, queued(2, len)?];
    let late_drop = vec![queued(1, len)?, queued(5, len)?, queued(4, len)?];

    for (items, previous, next) in [(repeated, 3, 3), (descending, 3, 2), (late_drop, 5, 4)] {
        let refusal = MailboxBatchError::OutOfOrder {
            previous: seq(previous)?,
            next: seq(next)?,
        };
        assert_eq!(
            binary_refusal::<MailboxBatch>(&binary(&items)?)?,
            refusal.to_string()
        );
        assert_eq!(MailboxBatch::new(items), Err(refusal));
    }
    assert_eq!(
        MailboxBatchError::OutOfOrder {
            previous: seq(5)?,
            next: seq(4)?,
        }
        .to_string(),
        "mailbox batch position 4 does not follow position 5"
    );

    let gapped = vec![queued(1, len)?, queued(9, len)?, queued(u64::MAX, len)?];
    assert_eq!(MailboxBatch::new(gapped.clone())?.into_items(), gapped);
    assert_eq!(MailboxBatch::new(Vec::new())?.into_items(), Vec::new());
    Ok(())
}

#[test]
fn mailbox_batch_holds_each_envelope_once() -> TestOutcome {
    let len = MIN_SEALED_WIRE_BYTES;
    let mut repeat = queued(7, len)?;
    repeat.envelope_said = envelope_said(2)?;
    let items = vec![queued(1, len)?, queued(2, len)?, queued(3, len)?, repeat];
    let refusal = MailboxBatchError::DuplicateEnvelope { seq: seq(7)? };

    assert_eq!(
        binary_refusal::<MailboxBatch>(&binary(&items)?)?,
        "mailbox batch repeats an envelope at position 7"
    );
    assert_eq!(MailboxBatch::new(items), Err(refusal));
    Ok(())
}

fn range_query(from: u128) -> Result<KelRangeQuery, Box<dyn std::error::Error>> {
    Ok(KelRangeQuery {
        subject: ControllerAid::parse(CONTROLLER)?,
        from_sn: sn(from),
        limit: KelRangeLimit::new(8)?,
    })
}

/// The wire shape of a `KelRange`, without its constructor's checks.
#[derive(Serialize)]
struct EmptyRangeClaimingMore {
    frames: Vec<CesrFrame>,
    completeness: RangeCompleteness,
}

#[test]
fn an_empty_kel_range_cannot_claim_more_events() -> TestOutcome {
    let more = RangeCompleteness::More { resume_from: sn(5) };
    assert_eq!(
        KelRange::new(FrameBatch::new(Vec::new())?, more),
        Err(KelRangeError::EmptyRangeClaimsMore)
    );
    assert_eq!(
        binary_refusal::<KelRange>(&binary(&EmptyRangeClaimingMore {
            frames: Vec::new(),
            completeness: more,
        })?)?,
        "a KEL range with no events claims more events follow"
    );

    let empty_and_complete =
        KelRange::new(FrameBatch::new(Vec::new())?, RangeCompleteness::Complete)?;
    assert_eq!(empty_and_complete.frames().frames().len(), 0);
    assert_eq!(
        empty_and_complete.completeness(),
        RangeCompleteness::Complete
    );
    round_trips(&empty_and_complete)?;
    Ok(())
}

#[test]
fn a_kel_range_reply_must_move_past_the_query_it_answers() -> TestOutcome {
    let asked = range_query(5)?;
    let reply_resuming_at = |resume_from: u128| {
        KelRange::new(
            FrameBatch::new(vec![frame(64, 1)?])?,
            RangeCompleteness::More {
                resume_from: sn(resume_from),
            },
        )
        .map_err(Box::<dyn std::error::Error>::from)
    };

    assert_eq!(
        reply_resuming_at(6)?.next_query(&asked)?,
        Some(range_query(6)?)
    );
    assert_eq!(
        reply_resuming_at(u128::MAX)?.next_query(&asked)?,
        Some(range_query(u128::MAX)?)
    );
    for stalled in [5, 4, 0] {
        assert_eq!(
            reply_resuming_at(stalled)?.next_query(&asked),
            Err(KelRangeError::DidNotAdvance {
                asked_from: sn(5),
                resume_from: sn(stalled),
            })
        );
    }
    assert_eq!(
        KelRangeError::DidNotAdvance {
            asked_from: sn(5),
            resume_from: sn(4),
        }
        .to_string(),
        "a KEL range asked from sequence number 5 resumes at 4"
    );

    let complete = KelRange::new(
        FrameBatch::new(vec![frame(64, 1)?])?,
        RangeCompleteness::Complete,
    )?;
    assert_eq!(complete.next_query(&asked)?, None);
    assert_eq!(complete.into_frames().into_frames(), vec![frame(64, 1)?]);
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
        RelayRefusal::TrustedQuotaExceeded.to_string(),
        "the trusted-sender mailbox slice has no room for this sender"
    );
    assert_eq!(
        RelayRefusal::ExternalQuotaExceeded.to_string(),
        "the external-sender mailbox slice has no room for this sender"
    );
    assert_eq!(
        WatcherRefusal::Unavailable.to_string(),
        "the watcher is unavailable"
    );
    Ok(())
}

#[test]
fn witness_receipted_topic_payload_round_trips_as_json() -> TestOutcome {
    let payload = WitnessReceipted::new(
        ControllerAid::parse(CONTROLLER)?,
        sn(255),
        EventSaid::parse(SAID_ONE)?,
        InfraNodeAid::parse(WITNESS)?,
    );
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
fn witness_receipted_rejects_a_transferable_witness_and_unknown_fields() -> TestOutcome {
    let transferable_witness = format!(
        r#"{{"aid":"{CONTROLLER}","sn":"0","event_said":"{SAID_ONE}","witness":"{CONTROLLER}"}}"#
    );
    assert_eq!(
        json_refusal::<WitnessReceipted>(&transferable_witness)?,
        RoleIdentifierError::Malformed.to_string()
    );
    let transferable_basic_witness = format!(
        r#"{{"aid":"{CONTROLLER}","sn":"0","event_said":"{SAID_ONE}","witness":"{TRANSFERABLE_BASIC}"}}"#
    );
    assert_eq!(
        json_refusal::<WitnessReceipted>(&transferable_basic_witness)?,
        RoleIdentifierError::TransferableInfraPrefix.to_string()
    );
    let extra_field = format!(
        r#"{{"aid":"{CONTROLLER}","sn":"0","event_said":"{SAID_ONE}","witness":"{WITNESS}","extra":1}}"#
    );
    assert_eq!(
        json_refusal::<WitnessReceipted>(&extra_field)?,
        "unknown field `extra`, expected one of `aid`, `sn`, `event_said`, `witness`"
    );
    Ok(())
}

fn wake_without_teaser() -> Result<RelayWakeSignal, Box<dyn std::error::Error>> {
    Ok(RelayWakeSignal {
        recipient_node_aid: DeviceNodeAid::parse(DEVICE)?,
        sender_aid: SenderAid::from(ControllerAid::parse(CONTROLLER)?),
        command_said: CommandSaid::parse(SAID_TWO)?,
        envelope_said: EnvelopeSaid::parse(SAID_THREE)?,
        wake_class: WakeClass::UserActionRequired,
        collapse_key: CommandSaid::parse(SAID_ONE)?,
        push_teaser: None,
    })
}

#[test]
fn relay_wake_signal_carries_its_teaser_as_one_compact_json_string() -> TestOutcome {
    let without_teaser = wake_without_teaser()?;
    let bare = serde_json::to_string(&without_teaser)?;
    assert_eq!(
        bare,
        format!(
            r#"{{"recipient_node_aid":"{DEVICE}","sender_aid":"{CONTROLLER}","command_said":"{SAID_TWO}","envelope_said":"{SAID_THREE}","wake_class":"UserActionRequired","collapse_key":"{SAID_ONE}","push_teaser":null}}"#
        )
    );
    let with_teaser = RelayWakeSignal {
        push_teaser: Some(sealed_teaser(MAX_PUSH_TEASER_WIRE_BYTES, 0xFF)?),
        ..without_teaser.clone()
    };
    let heaviest = serde_json::to_string(&with_teaser)?;
    // 2,048 bytes are 2,731 unpadded Base64 characters inside one pair of quotes.
    assert_eq!(heaviest.len(), bare.len() - "null".len() + 2 + 2_731);
    assert!(2_731 <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.token_bytes.get());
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

fn wake_json_with_teaser(teaser: &str) -> String {
    format!(
        r#"{{"recipient_node_aid":"{DEVICE}","sender_aid":"{CONTROLLER}","command_said":"{SAID_TWO}","envelope_said":"{SAID_THREE}","wake_class":"BackgroundSync","collapse_key":"{SAID_ONE}","push_teaser":{teaser}}}"#
    )
}

#[test]
fn relay_wake_signal_rejects_a_teaser_outside_its_bounds_or_form_on_decode() -> TestOutcome {
    // "AQIA" is the teaser header 0x01 0x02 and one zero byte; every further "AAAA" is three.
    let oversize = format!(r#""AQIA{}""#, "A".repeat(2_728));
    assert_eq!(
        json_refusal::<RelayWakeSignal>(&wake_json_with_teaser(&oversize))?,
        "sealed push teaser is 2049 bytes, exceeding hard 2048-byte limit"
    );
    let undersize = format!(r#""AQIA{}""#, "A".repeat(1_660));
    assert_eq!(
        json_refusal::<RelayWakeSignal>(&wake_json_with_teaser(&undersize))?,
        "sealed wire frame length 1248 is shorter than minimum 1250 bytes"
    );
    let relay_purpose = format!(r#""AQEA{}""#, "A".repeat(1_664));
    assert_eq!(
        json_refusal::<RelayWakeSignal>(&wake_json_with_teaser(&relay_purpose))?,
        "sealed wire purpose mismatch: expected PushTeaser, got tag 0x01"
    );
    let integer_array = format!("[{}]", vec!["1"; 1_250].join(","));
    assert_eq!(
        json_refusal::<RelayWakeSignal>(&wake_json_with_teaser(&integer_array))?,
        "invalid type: sequence, expected a sealed frame as one byte string or unpadded URL-safe Base64 text"
    );
    Ok(())
}

#[test]
fn a_wake_collapses_on_the_senders_key_or_else_on_the_command() -> TestOutcome {
    let on_command = enqueue(sealed_envelope(MIN_SEALED_WIRE_BYTES, 0x11)?, None)?;
    assert_eq!(
        RelayWakeSignal::for_enqueue(&on_command).collapse_key,
        CommandSaid::parse(SAID_TWO)?
    );

    let on_sender_key = MailboxEnqueue {
        collapse_key: Some(CommandSaid::parse(SAID_ONE)?),
        ..on_command
    };
    let wake = RelayWakeSignal::for_enqueue(&on_sender_key);
    assert_eq!(wake.collapse_key, CommandSaid::parse(SAID_ONE)?);
    assert_eq!(wake.command_said, CommandSaid::parse(SAID_TWO)?);
    Ok(())
}

#[test]
fn a_wake_names_the_envelope_its_teaser_is_bound_to() -> TestOutcome {
    let accepted = MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(SAID_THREE)?,
        ..enqueue(sealed_envelope(MIN_SEALED_WIRE_BYTES, 0x11)?, None)?
    };
    let bound = PushTeaserContext::new(
        EnvelopeContext::new(
            SenderAid::from(ControllerAid::parse(CONTROLLER)?),
            DeviceNodeAid::parse(DEVICE)?,
            CommandSaid::parse(SAID_TWO)?,
            WakeClass::UserActionRequired,
        ),
        EnvelopeSaid::parse(SAID_THREE)?,
    );

    let wake = RelayWakeSignal::for_enqueue(&accepted);

    assert_eq!(wake.envelope_said, EnvelopeSaid::parse(SAID_THREE)?);
    assert_eq!(accepted.teaser_context(), bound);
    assert_eq!(wake.teaser_context(), bound);
    Ok(())
}

struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn from_tag(tag: &[u8]) -> Self {
        let state = tag.iter().fold(0x9E37_79B9_7F4A_7C15_u64, |state, byte| {
            state.rotate_left(7) ^ u64::from(*byte).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        });
        Self { state }
    }

    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mixed = (self.state ^ (self.state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk
                .iter_mut()
                .zip(word)
                .for_each(|(slot, byte)| *slot = byte);
        }
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut word = [0_u8; 4];
        self.fill(&mut word);
        Ok(u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

/// A controller with a one-event verified key event log.
struct Incepted {
    custody: SoftwareCustody,
    aid: Identifier<'static>,
    kel: VerifiedKel,
}

fn incepted(seed_byte: u8) -> Result<Incepted, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    let custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
    let inception = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(inception.inception_frame.as_bytes())?;
    Ok(Incepted {
        custody,
        aid: inception.aid.as_identifier().clone(),
        kel,
    })
}

fn keyring(
    purpose: XWingKeyPurpose,
    seed_byte: u8,
) -> Result<XWingEncryptionKeyring, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    Ok(XWingEncryptionKeyring::new(XWingKeyPair::from_seed(
        purpose,
        SecretSeed::from_bytes(&mut seed)?,
    )?))
}

/// One command sealed by a sender for a device, with the keys that open it.
struct SealedCommand {
    sender: Incepted,
    recipient_node: DeviceNodeAid,
    relay_keys: XWingEncryptionKeyring,
    teaser_keys: XWingEncryptionKeyring,
    enqueue: MailboxEnqueue,
}

const COMMAND: &[u8] = b"approve the pull request merge";

/// The largest teaser plaintext: the sealed teaser is exactly `MAX_PUSH_TEASER_WIRE_BYTES`.
fn largest_teaser_text() -> Vec<u8> {
    vec![b'T'; MAX_PUSH_TEASER_WIRE_BYTES - MIN_SEALED_WIRE_BYTES]
}

fn sealed_command() -> Result<SealedCommand, Box<dyn std::error::Error>> {
    let sender = incepted(0x71)?;
    let recipient = incepted(0x72)?;
    let sender_aid = SenderAid::new(sender.aid.clone());
    let recipient_node = DeviceNodeAid::new(recipient.aid)?;
    let relay_keys = keyring(XWingKeyPurpose::RelayEnvelope, 0x73)?;
    let teaser_keys = keyring(XWingKeyPurpose::PushTeaser, 0x74)?;
    let command_said = CommandSaid::derive(&sender_aid, &recipient_node, COMMAND)?;
    let context = EnvelopeContext::new(
        sender_aid.clone(),
        recipient_node.clone(),
        command_said.clone(),
        WakeClass::UserActionRequired,
    );
    let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;
    let mut rng = DeterministicRng::from_tag(b"selo.bombay.wire.sealed-command");
    let sealed_envelope = seal_relay(
        &context,
        relay_keys.active_public_key(),
        &slot,
        COMMAND,
        &mut rng,
    )?;
    let envelope_said = EnvelopeSaid::derive(&sealed_envelope)?;
    let push_teaser = seal_push_teaser(
        &PushTeaserContext::new(context, envelope_said.clone()),
        teaser_keys.active_public_key(),
        &slot,
        &largest_teaser_text(),
        &mut rng,
    )?;
    let enqueue = MailboxEnqueue {
        envelope_said,
        recipient_node: recipient_node.clone(),
        sender_aid,
        command_said,
        wake_class: WakeClass::UserActionRequired,
        sealed_envelope,
        collapse_key: None,
        push_teaser: Some(push_teaser),
    };
    Ok(SealedCommand {
        sender,
        recipient_node,
        relay_keys,
        teaser_keys,
        enqueue,
    })
}

#[test]
fn a_sealed_envelope_crosses_the_relay_and_opens_on_its_device() -> TestOutcome {
    let sealed = sealed_command()?;

    // Sender to relay: the enqueue call on the binary wire.
    let accepted: MailboxEnqueue = from_binary(&binary(&sealed.enqueue)?)?;
    // Relay to device: the queued item inside a fetched batch on the binary wire.
    let batch = MailboxBatch::new(vec![accepted.queued_at(MailboxSeq::FIRST)])?;
    let fetched: MailboxBatch = from_binary(&binary(&batch)?)?;
    let [item] = fetched.items() else {
        return Err("the batch holds one item".into());
    };

    let opened = open_relay(
        &item.context(&sealed.recipient_node),
        &sealed.relay_keys,
        SenderAuthority::from(&sealed.sender.kel),
        &item.sealed_envelope,
    )?;
    assert_eq!(opened.plaintext(), COMMAND);
    assert_eq!(opened.verified_signature_count(), 1);
    Ok(())
}

#[test]
fn a_largest_teaser_crosses_the_wake_topic_as_json_and_opens() -> TestOutcome {
    let sealed = sealed_command()?;
    let accepted: MailboxEnqueue = from_binary(&binary(&sealed.enqueue)?)?;

    let published = serde_json::to_string(&RelayWakeSignal::for_enqueue(&accepted))?;
    let delivered: RelayWakeSignal = serde_json::from_str(&published)?;
    let Some(teaser) = &delivered.push_teaser else {
        return Err("the wake carries the teaser".into());
    };
    assert_eq!(teaser.as_bytes().len(), MAX_PUSH_TEASER_WIRE_BYTES);
    assert!(published.len() <= HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes.get());

    let opened = open_push_teaser(
        &delivered.teaser_context(),
        &sealed.teaser_keys,
        SenderAuthority::from(&sealed.sender.kel),
        teaser,
    )?;
    assert_eq!(opened.plaintext(), largest_teaser_text().as_slice());
    assert_eq!(
        opened.bound_envelope_said(),
        &EnvelopeSaid::derive(&accepted.sealed_envelope)?
    );
    Ok(())
}

#[test]
fn a_teaser_beside_a_wake_that_names_another_envelope_does_not_open() -> TestOutcome {
    let sealed = sealed_command()?;
    let swapped = RelayWakeSignal {
        envelope_said: EnvelopeSaid::parse(SAID_THREE)?,
        ..RelayWakeSignal::for_enqueue(&sealed.enqueue)
    };
    let Some(teaser) = &swapped.push_teaser else {
        return Err("the wake carries the teaser".into());
    };

    let outcome = open_push_teaser(
        &swapped.teaser_context(),
        &sealed.teaser_keys,
        SenderAuthority::from(&sealed.sender.kel),
        teaser,
    );

    assert!(
        matches!(
            outcome,
            Err(RelayCryptoError::HpkeOpen {
                source: HpkeError::OpenError
            })
        ),
        "a teaser moved beside another envelope answered {outcome:?}"
    );
    Ok(())
}

#[test]
fn a_queued_envelope_opens_only_under_the_context_it_was_sealed_to() -> TestOutcome {
    let sealed = sealed_command()?;
    let item = sealed.enqueue.queued_at(MailboxSeq::FIRST);
    let other_device = DeviceNodeAid::parse(DEVICE)?;
    let mut other_urgency = item.clone();
    other_urgency.wake_class = WakeClass::BackgroundSync;
    let mut other_command = item.clone();
    other_command.command_said = CommandSaid::parse(SAID_TWO)?;

    for context in [
        item.context(&other_device),
        other_urgency.context(&sealed.recipient_node),
        other_command.context(&sealed.recipient_node),
    ] {
        assert!(matches!(
            open_relay(
                &context,
                &sealed.relay_keys,
                SenderAuthority::from(&sealed.sender.kel),
                &item.sealed_envelope,
            ),
            Err(RelayCryptoError::HpkeOpen {
                source: HpkeError::OpenError
            })
        ));
    }
    Ok(())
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
    assert_eq!(
        json_refusal::<NormalizedHandle>(r#""Alice@selo.id""#)?,
        HandleError.to_string()
    );
    assert_eq!(
        serde_json::to_string(&NormalizedHandle::parse("alice@selo.id")?)?,
        r#""alice@selo.id""#
    );
    Ok(())
}
