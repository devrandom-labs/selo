//! Pass 1 of stream verification: one identifier's frames parsed and coalesced
//! into logical events and their detached receipts, before any key state is folded.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use cesr::core::primitives::Siger;
use keri::{Rejection, StructuralError};
use keri_codec::{EventMessage, Message, ReceiptMessage};
use keri_events::{Identifier, KeriEvent, MessageType};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::event_coordinate::EventCoordinate;
use crate::stream_bounds::{bounded_signature_count, check_stream_size, increment_frame_count};

/// Coalesced logical KEL event parsed in Pass 1 before stateful folding.
pub(crate) struct PendingEvent<'a> {
    pub(crate) coordinate: EventCoordinate,
    pub(crate) event: KeriEvent<'static>,
    pub(crate) body_bytes: Vec<u8>,
    pub(crate) sigs: Vec<Siger<'a>>,
    pub(crate) wigs: Vec<Siger<'a>>,
}

/// Parsed single-AID KEL stream ready for Pass 2 sequential validation.
pub(crate) struct ParsedKelStream<'a> {
    pub(crate) events: Vec<PendingEvent<'a>>,
    pub(crate) receipts: BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>>,
}

/// Pass 1: parse a single-AID CESR stream into bounded coalesced events + grouped detached receipts.
pub(crate) fn parse_single_aid_stream<'a>(
    policy: VerificationPolicy,
    stream: &'a [u8],
) -> Result<ParsedKelStream<'a>, VerifyError> {
    check_stream_size(policy, stream)?;
    let mut remaining = stream;
    let mut raw_frames = 0usize;
    let mut stream_aid: Option<Identifier<'static>> = None;
    let mut events: Vec<PendingEvent<'a>> = Vec::new();
    let mut receipts: BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>> = BTreeMap::new();
    let mut receipt_endorsements: BTreeMap<EventCoordinate, usize> = BTreeMap::new();

    while !remaining.is_empty() {
        raw_frames = increment_frame_count(raw_frames, policy.max_stream_frame_count())?;
        let (message, rest) =
            Message::parse_with_genus(remaining, policy.frame_limits(), policy.genus())
                .map_err(VerifyError::Message)?;
        remaining = rest;
        match message {
            Message::Event(ev) => {
                push_or_coalesce_event(policy, &mut stream_aid, &mut events, &ev)?;
            }
            Message::Receipt(rct) => {
                push_detached_receipt(policy, &mut receipts, &mut receipt_endorsements, *rct)?;
            }
            Message::Tel(tel) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: tel.event().message_type(),
                });
            }
            Message::BlindableTel(btel) => {
                return Err(VerifyError::UnexpectedBlindableTel {
                    ilk: btel.event().ilk(),
                });
            }
            Message::Exn(_) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: MessageType::Exn,
                });
            }
            Message::Routed(routed) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: routed.routed().kind(),
                });
            }
        }
    }

    ensure_no_orphan_receipts(&events, &receipts)?;
    Ok(ParsedKelStream { events, receipts })
}

pub(crate) fn push_or_coalesce_event<'a>(
    policy: VerificationPolicy,
    stream_aid: &mut Option<Identifier<'static>>,
    events: &mut Vec<PendingEvent<'a>>,
    ev: &EventMessage<'a>,
) -> Result<(), VerifyError> {
    let coord = EventCoordinate::from_event(ev.event());
    if let Some(expected_aid) = stream_aid.as_ref() {
        if coord.aid() != expected_aid {
            return Err(VerifyError::Rejected(Rejection::Structural(
                StructuralError::IdentifierMismatch,
            )));
        }
    } else {
        *stream_aid = Some(coord.aid().clone());
    }

    let max_sigs = usize::from(policy.frame_limits().work.max_signatures);
    if let Some(last) = events.last_mut()
        && last.coordinate == coord
    {
        if last.body_bytes != ev.body() {
            return Err(VerifyError::ConflictingEventBody);
        }
        bounded_signature_count(&[last.sigs.len(), ev.sigs().len()], max_sigs)?;
        bounded_signature_count(&[last.wigs.len(), ev.wigs().len()], max_sigs)?;
        last.sigs.extend(ev.sigs().iter().cloned());
        last.wigs.extend(ev.wigs().iter().cloned());
        return Ok(());
    }

    if events.len() >= policy.max_stream_event_count() {
        return Err(VerifyError::EventLimitExceeded {
            limit: policy.max_stream_event_count(),
        });
    }
    debug_assert!(
        ev.sigs().len() <= max_sigs && ev.wigs().len() <= max_sigs,
        "Message::parse must enforce per-frame max_signatures before coalescing"
    );
    events.push(PendingEvent {
        coordinate: coord,
        event: ev.event().clone().into_static(),
        body_bytes: ev.body().to_vec(),
        sigs: ev.sigs().to_vec(),
        wigs: ev.wigs().to_vec(),
    });
    Ok(())
}

pub(crate) fn push_detached_receipt<'a>(
    policy: VerificationPolicy,
    receipts: &mut BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>>,
    counts: &mut BTreeMap<EventCoordinate, usize>,
    rct: ReceiptMessage<'a>,
) -> Result<(), VerifyError> {
    let coord = EventCoordinate::from_receipt(rct.receipt());
    let max_sigs = usize::from(policy.frame_limits().work.max_signatures);
    let entry = counts.entry(coord.clone()).or_insert(0);
    *entry = bounded_signature_count(
        &[
            *entry,
            rct.wigs().len(),
            rct.couples().len(),
            rct.trans_receipts().len(),
        ],
        max_sigs,
    )?;
    receipts.entry(coord).or_default().push(rct);
    Ok(())
}

pub(crate) fn ensure_no_orphan_receipts(
    events: &[PendingEvent<'_>],
    receipts: &BTreeMap<EventCoordinate, Vec<ReceiptMessage<'_>>>,
) -> Result<(), VerifyError> {
    if receipts.is_empty() {
        return Ok(());
    }
    let known: BTreeSet<&EventCoordinate> = events.iter().map(|ev| &ev.coordinate).collect();
    for coord in receipts.keys() {
        if !known.contains(coord) {
            return Err(VerifyError::OrphanReceipt);
        }
    }
    Ok(())
}
