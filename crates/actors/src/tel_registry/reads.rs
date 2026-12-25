//! Status and range reads of a hosted registry.

use bombay::actors::external::Service;
use bombay::durable::{OutboxStreamAddressing, ProtocolName};
use mnesis::Version;
use mnesis_store::inbox::PolicyInbox;
use mnesis_store::{
    Decoded, DecodedStreamExt, FoldDecodedError, RawEventStore, Store as EventStore,
};
use selo_bombay::{
    FrameBatch, MAX_FRAME_BATCH_BYTES, TelCesrRange, TelCesrRangeQuery, TelCommittedRecord, TelIlk,
    TelRangeCompleteness, TelRegistryRefusal, TelStatusAnswer, TelStatusQuery, TelStreamCursor,
};
use selo_core::{CesrFrame, EventSaid};
use selo_verify::{EventCoordinate, VerifiedKel};

use super::backend::TelRegistryBackend;
use super::{ResolveIssuerVerifiedKel, TelRangeAnswer, TelStatusLookupAnswer};
use crate::cbor::KelCborCodec;
use crate::store_fault::StoreFault;
use crate::tel_entities::{
    CredentialStatusState, HostedTelRegistry, OfferedTelEvent, TEL_REGISTRY_STREAM_FAMILY,
    TelRegistryEvent, anchor_stands, sealed_coordinate,
};

impl<Store, KeyStates> TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + RawEventStore + Send + Sync + 'static,
    KeyStates: Service<ResolveIssuerVerifiedKel, StoreFault> + Clone + 'static,
{
    pub(super) async fn status(&mut self, query: &TelStatusQuery) -> TelStatusLookupAnswer {
        let hosted = self.hosted_registry(&query.registry_said).await?;
        let issuer_kel = self.issuer_kel(hosted.issuer()).await?;
        let asks_of_registry = query.subject_said == query.registry_said;
        if hosted.head().ilk == TelIlk::Vcp && !asks_of_registry {
            return self.credential_status(query, &hosted, &issuer_kel).await;
        }
        let head = hosted.head();
        if !asks_of_registry && !still_discloses(head, &query.subject_said, &issuer_kel)? {
            return Err(self.undisclosed_by_head(query, head, &issuer_kel).await);
        }
        still_latest(head, head, &issuer_kel)?;
        Ok(status_answer(head, &hosted, None))
    }

    /// Why `head`, which does not disclose the subject of `query` or no longer stands, answers
    /// nothing about it: an earlier event of the blindable registry that still stands disclosed
    /// it, or none did.
    ///
    /// The registry's state keeps only its head, so that it stays the same size however often
    /// the registry moves. This reads the registry's stream instead, up to the event that
    /// disclosed the subject.
    async fn undisclosed_by_head(
        &mut self,
        query: &TelStatusQuery,
        head: &TelCommittedRecord,
        issuer_kel: &VerifiedKel,
    ) -> TelRegistryRefusal {
        let stored = match self
            .stored_events(&query.registry_said, Version::INITIAL)
            .await
        {
            Ok(stored) => stored,
            Err(refusal) => return refusal,
        };
        let read = stored
            .for_each_decoded(
                KelCborCodec::default(),
                |stored: Decoded<TelRegistryEvent>| {
                    if disclosed_before(&stored.event, &query.subject_said, issuer_kel)? {
                        return Err(moved_on_to(head, issuer_kel));
                    }
                    Ok(())
                },
            )
            .await;
        match read {
            Ok(()) => TelRegistryRefusal::NotFound,
            Err(FoldDecodedError::Handler(refusal)) => refusal,
            Err(FoldDecodedError::Read(_) | FoldDecodedError::Decode(_)) => {
                TelRegistryRefusal::Unavailable
            }
        }
    }

    /// The events on the stream of `registry_said`, from version `first` on.
    pub(super) async fn stored_events(
        &mut self,
        registry_said: &EventSaid,
        first: Version,
    ) -> Result<<EventStore<Store> as RawEventStore>::Stream, TelRegistryRefusal> {
        let family = ProtocolName::try_from(Box::<str>::from(TEL_REGISTRY_STREAM_FAMILY))
            .map_err(|_unnamed| TelRegistryRefusal::Unavailable)?;
        let stream_key = OutboxStreamAddressing::DedicatedFamily(family)
            .stream_key(&self.registry(registry_said).outbox_scope())
            .ok_or(TelRegistryRefusal::Unavailable)?;
        self.events
            .read_stream(&stream_key, first)
            .await
            .map_err(|_unread| TelRegistryRefusal::Unavailable)
    }

    async fn credential_status(
        &mut self,
        query: &TelStatusQuery,
        hosted: &HostedTelRegistry,
        issuer_kel: &VerifiedKel,
    ) -> TelStatusLookupAnswer {
        let standing = self
            .credential(&query.registry_said, &query.subject_said)
            .state()
            .await
            .map_err(|_unread| TelRegistryRefusal::Unavailable)?;
        let (head, issuance_frame) = match &standing {
            CredentialStatusState::Unissued => return Err(TelRegistryRefusal::NotFound),
            CredentialStatusState::Issued { issuance } => (issuance, None),
            CredentialStatusState::Revoked {
                issuance,
                revocation,
            } => (revocation, Some(issuance.tel_frame.clone())),
        };
        still_latest(head, hosted.head(), issuer_kel)?;
        Ok(status_answer(head, hosted, issuance_frame))
    }

    pub(super) async fn range(&mut self, query: &TelCesrRangeQuery) -> TelRangeAnswer {
        drop(self.hosted_registry(&query.registry_said).await?);
        let mut page = RangePage::after(query);
        let first = query
            .cursor
            .after_stream_version
            .checked_add(1)
            .and_then(Version::new);
        // No event follows the last version there is.
        let Some(first) = first else {
            return page.ended(TelRangeCompleteness::Complete);
        };
        let stored = self.stored_events(&query.registry_said, first).await?;
        let read = stored
            .for_each_decoded(
                KelCborCodec::default(),
                |stored: Decoded<TelRegistryEvent>| page.take(stored),
            )
            .await;
        let completeness = match read {
            Ok(()) => TelRangeCompleteness::Complete,
            Err(FoldDecodedError::Handler(PageFull)) => TelRangeCompleteness::More {
                resume_cursor: page.last,
            },
            Err(FoldDecodedError::Read(_) | FoldDecodedError::Decode(_)) => {
                return Err(TelRegistryRefusal::Unavailable);
            }
        };
        page.ended(completeness)
    }
}

/// Refuse to answer with `head` once the issuer's log has moved past it.
///
/// The log must seal no later event of the subject or of its registry, whose latest event held
/// here is `registry_head`, and none in place of either that the issuer recovered from. It must
/// also still hold the key events sealing the two.
fn still_latest(
    head: &TelCommittedRecord,
    registry_head: &TelCommittedRecord,
    issuer_kel: &VerifiedKel,
) -> Result<(), TelRegistryRefusal> {
    let records = [head, registry_head];
    let newer = records
        .iter()
        .filter_map(|record| {
            let at = sealed_coordinate(&record.subject_said, record.tel_sn, &record.tel_event_said);
            if anchor_stands(&record.anchor, issuer_kel) {
                issuer_kel.latest_sealed_after(&at)
            } else {
                issuer_kel.replacement_seal_at_or_after(&at)
            }
        })
        .max_by_key(|sealed| sealed.sn().value());
    if let Some(newer) = newer {
        return Err(superseded_by(newer));
    }
    if records
        .iter()
        .all(|record| anchor_stands(&record.anchor, issuer_kel))
    {
        Ok(())
    } else {
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    }
}

/// Why an event before `head` no longer answers: whatever keeps `head` from answering, or `head`
/// itself.
fn moved_on_to(head: &TelCommittedRecord, issuer_kel: &VerifiedKel) -> TelRegistryRefusal {
    still_latest(head, head, issuer_kel)
        .err()
        .unwrap_or_else(|| TelRegistryRefusal::Superseded {
            head_sn: head.tel_sn,
            head_said: head.tel_event_said.clone(),
        })
}

fn superseded_by(newer: &EventCoordinate) -> TelRegistryRefusal {
    u64::try_from(newer.sn().value()).map_or(TelRegistryRefusal::Unavailable, |head_sn| {
        TelRegistryRefusal::Superseded {
            head_sn,
            head_said: EventSaid::new(newer.said().clone()),
        }
    })
}

/// Whether `event` is an event of the registry's own that disclosed `subject`, and that the
/// issuer has not recovered from.
fn disclosed_before(
    event: &TelRegistryEvent,
    subject: &EventSaid,
    issuer_kel: &VerifiedKel,
) -> Result<bool, TelRegistryRefusal> {
    match event {
        TelRegistryEvent::RegistryIncepted { record }
        | TelRegistryEvent::BlindableAdvanced { record } => {
            still_discloses(record, subject, issuer_kel)
        }
        TelRegistryEvent::CredentialFrameIndexed { .. } => Ok(false),
    }
}

/// Whether `record` discloses `subject`, and `issuer_kel` still holds the key event sealing it.
fn still_discloses(
    record: &TelCommittedRecord,
    subject: &EventSaid,
    issuer_kel: &VerifiedKel,
) -> Result<bool, TelRegistryRefusal> {
    if !anchor_stands(&record.anchor, issuer_kel) {
        return Ok(false);
    }
    OfferedTelEvent::parse(&record.tel_frame).map(|event| event.stated.disclosed.contains(subject))
}

fn status_answer(
    head: &TelCommittedRecord,
    hosted: &HostedTelRegistry,
    issuance_frame: Option<CesrFrame>,
) -> TelStatusAnswer {
    TelStatusAnswer {
        head: head.clone(),
        registry_inception_frame: hosted.inception_frame().clone(),
        issuance_frame,
        anchor: head.anchor.clone(),
    }
}

/// The next event does not fit the reply being filled.
struct PageFull;

/// The frames of one range reply, taken until its item or byte budget is spent.
struct RangePage {
    frames: Vec<CesrFrame>,
    most_frames: usize,
    bytes: usize,
    last: TelStreamCursor,
}

impl RangePage {
    fn after(query: &TelCesrRangeQuery) -> Self {
        Self {
            frames: Vec::new(),
            most_frames: usize::from(query.limit.get()),
            bytes: 0,
            last: query.cursor,
        }
    }

    fn take(&mut self, stored: Decoded<TelRegistryEvent>) -> Result<(), PageFull> {
        let frame = match stored.event {
            TelRegistryEvent::RegistryIncepted { record }
            | TelRegistryEvent::BlindableAdvanced { record }
            | TelRegistryEvent::CredentialFrameIndexed { record, .. } => record.tel_frame,
        };
        if self.frames.len() >= self.most_frames {
            return Err(PageFull);
        }
        self.bytes = self
            .bytes
            .checked_add(frame.as_bytes().len())
            .filter(|bytes| *bytes <= MAX_FRAME_BATCH_BYTES)
            .ok_or(PageFull)?;
        self.frames.push(frame);
        self.last = TelStreamCursor {
            after_stream_version: stored.version.as_u64(),
        };
        Ok(())
    }

    fn ended(self, completeness: TelRangeCompleteness) -> TelRangeAnswer {
        let frames =
            FrameBatch::new(self.frames).map_err(|_over_budget| TelRegistryRefusal::Unavailable)?;
        TelCesrRange::new(frames, completeness).map_err(|_stalled| TelRegistryRefusal::Unavailable)
    }
}
