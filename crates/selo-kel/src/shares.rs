//! Deterministic assembly of retained controller signature shares.

use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::num::NonZeroU32;

use bytes::Bytes;
use cesr::core::counter::CounterCodeV1;
use cesr_stream::ParseError;
use cesr_stream::encode::EncodeCount;
use futures::TryStreamExt;
use keri::Disposition;
use keri_codec::{EventMessage, EventMessageError};
use mnesis::Version;
use mnesis_store::envelope::{EnvelopeError, PersistedEnvelope, pending_envelope};
use mnesis_store::import::{AtomicAppend, AtomicAppendError, PlannedAppend};
use mnesis_store::state::{Hydrated, SnapshotStore};
use mnesis_store::{RawEventStore, SchemaVersion, StreamKey};
use selo_naming::Aid;

use crate::transaction::{
    CommandId, CommandResolution, candidate_stream, reconcile_wire, request_claim, request_stream,
};
use crate::{
    KelAggregate, KelError, LoadKelError, ReceiveError, ReceiveOutcome, accept_candidate,
    identifier_qb64, load_kel,
};

const MAX_SHARE_FRAMES: usize = 64;
const MAX_ASSEMBLED_BYTES: usize = 1_048_576;
const MAX_CLAIMED_POSITIONS_PER_SOURCE: usize = 1_024;
const PROPOSAL_CHECKPOINT_SCHEMA: NonZeroU32 = NonZeroU32::new(2).expect("nonzero schema");

/// Bounded, rebuildable hint index for immutable candidate/request facts.
/// Each lookup is keyed by AID and the exact serialized event body; assembly
/// and ordinary KERI acceptance still re-read and authenticate the sources.
pub struct ProposalWakeIndex {
    observed: HashMap<CommandId, (Aid, [u8; 32])>,
    claimed_positions: HashMap<CommandId, Vec<u32>>,
    per_aid: HashMap<Aid, usize>,
    max_sources: usize,
    max_per_aid: usize,
}

/// A committed request could not be indexed without losing its identity or
/// exceeding the host's configured evidence capacity.
#[derive(Debug, thiserror::Error)]
pub enum ProposalIndexError<E: Error + Send + Sync + 'static> {
    /// Committed log or candidate read failed.
    #[error("proposal evidence read failed: {0}")]
    Read(#[source] E),
    /// A committed candidate/request pair is malformed or mismatched.
    #[error("committed proposal evidence is corrupt")]
    Corrupt,
    /// Startup replay exceeded its row bound.
    #[error("proposal index startup scan exceeded its row bound")]
    ScanLimit,
    /// Source or per-AID capacity was reached.
    #[error("proposal evidence index capacity exceeded")]
    Capacity,
}

/// Result of loading a derived proposal index/cursor checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalCheckpointStatus {
    /// No checkpoint was saved.
    Absent,
    /// The stored schema differs; replay the committed log.
    Stale { stored_schema: NonZeroU32 },
    /// The source index and matching acknowledged cursor were restored.
    Restored,
}

/// A proposal checkpoint must never skip an unacknowledged wake batch.
#[derive(Debug, thiserror::Error)]
pub enum ProposalCheckpointError<E: Error + Send + Sync + 'static> {
    /// Snapshot adapter read or atomic state/position commit failed.
    #[error("proposal checkpoint store failed: {0}")]
    Store(#[source] E),
    /// A same-schema checkpoint was malformed or exceeded configured bounds.
    #[error("proposal checkpoint payload is corrupt")]
    Corrupt,
    /// No committed log row has been acknowledged yet.
    #[error("proposal worker has no acknowledged cursor to checkpoint")]
    NoCursor,
    /// A wake batch still requires durable host handling and acknowledgement.
    #[error("proposal worker has an unacknowledged wake batch")]
    PendingWakes,
    /// Index entry count cannot fit the version-1 encoding.
    #[error("proposal index exceeds checkpoint encoding bounds")]
    TooLarge,
}

/// Failure to durably queue the current proposal wake batch. An ambiguous
/// write is reconciled against the exact batch stream before acknowledgement.
#[derive(Debug, thiserror::Error)]
pub enum ProposalWorkError<E: Error + Send + Sync + 'static> {
    /// The bounded batch cannot fit its version-1 work fact.
    #[error("proposal work batch is too large")]
    TooLarge,
    /// The work envelope could not be built.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// No matching fact exists after a failed append.
    #[error("proposal work append failed: {0}")]
    Atomic(#[source] AtomicAppendError<E>),
    /// A same-key fact exists but differs from this exact batch.
    #[error("proposal work identity conflicts with another fact")]
    Conflict,
    /// A failed write could not be reconciled because reading also failed.
    #[error("proposal work append outcome unresolved: append {append}; read {read}")]
    Unresolved {
        /// Original append failure.
        append: AtomicAppendError<E>,
        /// Reconciliation read failure.
        read: E,
    },
    /// A nonempty atomic write returned no position.
    #[error("proposal work append returned no position")]
    NoPosition,
}

/// A persisted proposal work fact cannot be used as a bounded assembly hint.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProposalWorkDecodeError {
    /// The stream key is not the exact content-addressed work key.
    #[error("proposal work stream key does not match its payload")]
    WrongStream,
    /// Storage version, schema or event type is not the selected format.
    #[error("unsupported proposal work envelope")]
    WrongEnvelope,
    /// Work exceeds the caller's wake/source or one-mebibyte byte bounds.
    #[error("proposal work exceeds configured bounds")]
    Capacity,
    /// The payload is truncated, malformed or has trailing bytes.
    #[error("proposal work payload is corrupt")]
    Corrupt,
}

fn proposal_checkpoint_id() -> StreamKey {
    StreamKey::from_slice(b"selo/checkpoint/proposal-v1")
}

fn proposal_work_bytes<E: Error + Send + Sync + 'static>(
    wakes: &[ProposalWake],
) -> Result<Vec<u8>, ProposalWorkError<E>> {
    let count = u32::try_from(wakes.len()).map_err(|_| ProposalWorkError::TooLarge)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&count.to_be_bytes());
    for wake in wakes {
        let sources = u32::try_from(wake.sources.len()).map_err(|_| ProposalWorkError::TooLarge)?;
        bytes.extend_from_slice(wake.aid.as_ref());
        bytes.extend_from_slice(&wake.body_digest);
        bytes.extend_from_slice(&sources.to_be_bytes());
        for command in &wake.sources {
            bytes.extend_from_slice(command.as_bytes());
        }
        if bytes.len() > MAX_ASSEMBLED_BYTES {
            return Err(ProposalWorkError::TooLarge);
        }
    }
    Ok(bytes)
}

fn proposal_work_stream(payload: &[u8]) -> StreamKey {
    let mut key = b"selo/proposal/work/".to_vec();
    key.extend_from_slice(blake3::hash(payload).as_bytes());
    StreamKey::from_bytes(key)
}

/// Decode one committed work fact before rereading source commands. This
/// validates the exact content-addressed key, selected envelope, AID shape,
/// source ordering and caller bounds. It does not authenticate a KERI event;
/// `assemble_event_evidence` and the aggregate decision still do that.
///
/// # Errors
/// Returns a typed stream, envelope, capacity or payload failure.
pub fn decode_proposal_work(
    key: &StreamKey,
    row: &PersistedEnvelope,
    max_wakes: usize,
    max_sources: usize,
) -> Result<Vec<ProposalWake>, ProposalWorkDecodeError> {
    fn take<'a>(payload: &'a [u8], offset: &mut usize, length: usize) -> Option<&'a [u8]> {
        let end = offset.checked_add(length)?;
        let slice = payload.get(*offset..end)?;
        *offset = end;
        Some(slice)
    }
    if row.version() != Version::INITIAL
        || row.schema_version() != 1
        || row.event_type() != "selo.proposal.work"
        || row.metadata().is_some()
    {
        return Err(ProposalWorkDecodeError::WrongEnvelope);
    }
    let payload = row.payload();
    if key != &proposal_work_stream(payload) {
        return Err(ProposalWorkDecodeError::WrongStream);
    }
    if payload.len() > MAX_ASSEMBLED_BYTES {
        return Err(ProposalWorkDecodeError::Capacity);
    }
    let mut offset = 0usize;
    let count: [u8; 4] = take(payload, &mut offset, 4)
        .ok_or(ProposalWorkDecodeError::Corrupt)?
        .try_into()
        .map_err(|_| ProposalWorkDecodeError::Corrupt)?;
    let count = usize::try_from(u32::from_be_bytes(count))
        .map_err(|_| ProposalWorkDecodeError::Capacity)?;
    if count == 0 || count > max_wakes {
        return Err(ProposalWorkDecodeError::Capacity);
    }
    if count > payload.len().saturating_sub(offset) / (44 + 32 + 4 + 16) {
        return Err(ProposalWorkDecodeError::Corrupt);
    }
    let mut wakes = Vec::with_capacity(count);
    let mut total_sources = 0usize;
    for _ in 0..count {
        let aid_bytes = take(payload, &mut offset, 44).ok_or(ProposalWorkDecodeError::Corrupt)?;
        let aid =
            Aid::new(std::str::from_utf8(aid_bytes).map_err(|_| ProposalWorkDecodeError::Corrupt)?)
                .map_err(|_| ProposalWorkDecodeError::Corrupt)?;
        let body_digest: [u8; 32] = take(payload, &mut offset, 32)
            .ok_or(ProposalWorkDecodeError::Corrupt)?
            .try_into()
            .map_err(|_| ProposalWorkDecodeError::Corrupt)?;
        let source_count: [u8; 4] = take(payload, &mut offset, 4)
            .ok_or(ProposalWorkDecodeError::Corrupt)?
            .try_into()
            .map_err(|_| ProposalWorkDecodeError::Corrupt)?;
        let source_count = usize::try_from(u32::from_be_bytes(source_count))
            .map_err(|_| ProposalWorkDecodeError::Capacity)?;
        total_sources = total_sources
            .checked_add(source_count)
            .ok_or(ProposalWorkDecodeError::Capacity)?;
        if source_count == 0 || total_sources > max_sources {
            return Err(ProposalWorkDecodeError::Capacity);
        }
        if source_count > payload.len().saturating_sub(offset) / 16 {
            return Err(ProposalWorkDecodeError::Corrupt);
        }
        let mut sources = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            let command: [u8; 16] = take(payload, &mut offset, 16)
                .ok_or(ProposalWorkDecodeError::Corrupt)?
                .try_into()
                .map_err(|_| ProposalWorkDecodeError::Corrupt)?;
            if sources
                .last()
                .is_some_and(|last: &CommandId| last.as_bytes() >= &command)
            {
                return Err(ProposalWorkDecodeError::Corrupt);
            }
            sources.push(CommandId::new(command));
        }
        wakes.push(ProposalWake {
            aid,
            body_digest,
            sources,
        });
    }
    if offset != payload.len() {
        return Err(ProposalWorkDecodeError::Corrupt);
    }
    Ok(wakes)
}

/// Read-only assessment of a body-specific proposal against the current
/// accepted KEL. A ready frame must still pass through `accept_candidate`
/// under a distinct command ID, which rechecks the head and commits it.
pub enum ProposalReadiness {
    /// Exact assembled frame was accepted by the current pure decision.
    Ready(Vec<u8>),
    /// The current pure decision did not accept the assembled frame.
    Rejected {
        /// Awaiting, contested or terminal action class.
        disposition: Disposition,
        /// Exact KEL decision failure.
        reason: KelError,
    },
}

/// A work hint could not be safely assessed against current accepted facts.
#[derive(Debug, thiserror::Error)]
pub enum ProposalAssessmentError<E: Error + Send + Sync + 'static> {
    /// A retained source could not be assembled into one exact frame.
    #[error(transparent)]
    Assembly(#[from] ShareAssemblyError<E>),
    /// Assembled frame could not be reparsed for its body digest.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// The work fact named another serialized event body.
    #[error("proposal work body digest differs from retained sources")]
    WrongBodyDigest,
    /// Accepted KEL replay failed; no readiness decision is claimed.
    #[error(transparent)]
    Load(#[from] LoadKelError<E>),
    /// A nonempty pure decision emitted no accepted fact.
    #[error("proposal decision emitted no accepted fact")]
    EmptyDecision,
}

/// Reread a work hint's exact source commands, assemble their V1 evidence,
/// bind its body digest, and run the current pure KEL decision. This performs
/// no append or external effect; a later acceptance command must recheck the
/// head and reconcile conflicts and ambiguous writes.
///
/// # Errors
/// Returns assembly, work/body-binding, accepted-log or empty-decision errors.
pub async fn assess_proposal_wake<S: RawEventStore>(
    store: &S,
    wake: &ProposalWake,
) -> Result<ProposalReadiness, ProposalAssessmentError<S::Error>> {
    let wire = assemble_event_evidence(store, &wake.aid, &wake.sources).await?;
    let (message, remainder) = EventMessage::parse(&wire)?;
    if !remainder.is_empty() || blake3::hash(message.body()).as_bytes() != &wake.body_digest {
        return Err(ProposalAssessmentError::WrongBodyDigest);
    }
    let root = load_kel(store, wake.aid.clone()).await?;
    match KelAggregate::decide(&root, wire.clone()) {
        Ok(decided) => {
            if decided.into_iter().next().is_some() {
                Ok(ProposalReadiness::Ready(wire))
            } else {
                Err(ProposalAssessmentError::EmptyDecision)
            }
        }
        Err(reason) => Ok(ProposalReadiness::Rejected {
            disposition: reason.disposition(),
            reason,
        }),
    }
}

/// One bounded proposal-work decision. Awaiting and contested results remain
/// available for later source evidence; accepted results use a stable command
/// derived from the exact work fact and wake index.
#[derive(Debug)]
pub enum ProposalWorkOutcome<P> {
    /// The aggregate command committed, or its exact prior commit was found.
    Accepted(ReceiveOutcome<P>),
    /// The current accepted KEL cannot accept this proposal yet.
    Deferred {
        /// The pure protocol action class.
        disposition: Disposition,
        /// The precise pure decision failure.
        reason: KelError,
    },
}

/// The work fact could not be safely decoded, assessed or accepted.
#[derive(Debug, thiserror::Error)]
pub enum ProposalConsumeError<E: Error + Send + Sync + 'static> {
    /// The persisted work fact is malformed or exceeds host bounds.
    #[error(transparent)]
    Work(#[from] ProposalWorkDecodeError),
    /// A source or accepted KEL read failed or the work does not match it.
    #[error(transparent)]
    Assess(#[from] ProposalAssessmentError<E>),
    /// The stable aggregate command failed or its write remains ambiguous.
    #[error(transparent)]
    Accept(#[from] ReceiveError<E>),
    /// A terminal decision could not be durably recorded.
    #[error(transparent)]
    Resolution(#[from] ProposalResolutionError<E>),
}

/// Failure to retain the work-specific terminal decision before advancing
/// the work cursor.
#[derive(Debug, thiserror::Error)]
pub enum ProposalResolutionError<E: Error + Send + Sync + 'static> {
    /// The wake index cannot fit the version-1 resolution coordinate.
    #[error("proposal resolution wake index exceeds its encoding")]
    TooManyWakes,
    /// The resolution envelope could not be built.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// No resolution fact was confirmed after an append failure.
    #[error("proposal resolution append failed: {0}")]
    Atomic(#[source] AtomicAppendError<E>),
    /// The append may have committed, but its exact fact could not be read.
    #[error("proposal resolution outcome unresolved: append {append}; read {read}")]
    Unresolved {
        /// Original append failure.
        append: AtomicAppendError<E>,
        /// Reconciliation read failure.
        read: E,
    },
    /// A fact at the same work coordinate has a different claim.
    #[error("proposal resolution conflicts with the committed fact")]
    Conflict,
    /// A nonempty append returned no global position.
    #[error("proposal resolution append returned no position")]
    NoPosition,
}

async fn record_terminal_proposal<S: AtomicAppend>(
    store: &S,
    key: &StreamKey,
    index: usize,
    wake: &ProposalWake,
) -> Result<(), ProposalResolutionError<S::Error>> {
    let index = u32::try_from(index).map_err(|_| ProposalResolutionError::TooManyWakes)?;
    let work_hash = blake3::hash(key.as_bytes());
    let mut stream = b"selo/proposal/resolved/".to_vec();
    stream.extend_from_slice(work_hash.as_bytes());
    stream.extend_from_slice(&index.to_be_bytes());
    let stream = StreamKey::from_bytes(stream);
    let mut payload = Vec::with_capacity(69);
    payload.extend_from_slice(work_hash.as_bytes());
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&wake.body_digest);
    payload.push(1); // Terminal KEL decision under the observed accepted head.
    let head = pending_envelope(Version::INITIAL)
        .event_type("selo.proposal.resolved")
        .payload(Bytes::from(payload.clone()))
        .schema_version(SchemaVersion::new(NonZeroU32::MIN))
        .build()?;
    let write = PlannedAppend {
        target: stream.clone(),
        expected_version: None,
        head,
        tail: Vec::new(),
    };
    match store.atomic_append_many(&[write]).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(ProposalResolutionError::NoPosition),
        Err(append) => {
            let read_result = async {
                let rows = store.read_stream(&stream, Version::INITIAL).await?;
                futures::pin_mut!(rows);
                let first = rows.try_next().await?;
                let second = rows.try_next().await?;
                Ok::<_, S::Error>((first, second))
            }
            .await;
            let (first, second) = match read_result {
                Ok(rows) => rows,
                Err(read) => return Err(ProposalResolutionError::Unresolved { append, read }),
            };
            match first {
                Some(row)
                    if row.version() == Version::INITIAL
                        && row.schema_version() == 1
                        && row.event_type() == "selo.proposal.resolved"
                        && row.metadata().is_none()
                        && row.payload() == payload
                        && second.is_none() =>
                {
                    Ok(())
                }
                Some(_) => Err(ProposalResolutionError::Conflict),
                None => Err(ProposalResolutionError::Atomic(append)),
            }
        }
    }
}

fn proposal_command(key: &StreamKey, index: usize) -> CommandId {
    let mut digest = blake3::Hasher::new();
    digest.update(b"selo.proposal.accept.v1");
    digest.update(key.as_bytes());
    digest.update(&(index as u64).to_be_bytes());
    let mut command = [0u8; 16];
    command.copy_from_slice(&digest.finalize().as_bytes()[..16]);
    CommandId::new(command)
}

/// Consume one committed proposal work fact through the same direct
/// acceptance transaction as an inbound command. The caller owns the work
/// subscription, retry policy and immutable intent bytes. A retry reuses the
/// command derived from this work fact. Earlier wakes in a partly processed
/// batch may be retried; the acceptance transaction reconciles their markers.
///
/// # Errors
/// Fails closed on malformed work, unreadable source facts, command collision,
/// confirmed acceptance conflict or an unresolved append result.
pub async fn consume_proposal_work<S: AtomicAppend>(
    store: &S,
    key: &StreamKey,
    row: &PersistedEnvelope,
    max_wakes: usize,
    max_sources: usize,
    intent: &[u8],
) -> Result<Vec<ProposalWorkOutcome<S::AllPosition>>, ProposalConsumeError<S::Error>> {
    let wakes = decode_proposal_work(key, row, max_wakes, max_sources)?;
    let mut outcomes = Vec::with_capacity(wakes.len());
    for (index, wake) in wakes.iter().enumerate() {
        let result = assess_proposal_wake(store, wake).await?;
        let outcome = match result {
            ProposalReadiness::Ready(wire) => ProposalWorkOutcome::Accepted(
                accept_candidate(
                    store,
                    wake.aid.clone(),
                    proposal_command(key, index),
                    wire,
                    intent.to_vec(),
                )
                .await?,
            ),
            ProposalReadiness::Rejected {
                disposition,
                reason,
            } => {
                if matches!(reason, KelError::Duplicate) {
                    let wire = assemble_event_evidence(store, &wake.aid, &wake.sources)
                        .await
                        .map_err(ProposalAssessmentError::Assembly)?;
                    let (message, _) =
                        EventMessage::parse(&wire).map_err(ProposalAssessmentError::Wire)?;
                    match reconcile_wire(
                        store,
                        &wake.aid,
                        proposal_command(key, index),
                        message.event().said(),
                        &wire,
                        intent,
                    )
                    .await
                    .map_err(ReceiveError::Read)?
                    {
                        CommandResolution::Matches => {
                            outcomes.push(ProposalWorkOutcome::Accepted(
                                ReceiveOutcome::PreviouslyCommitted,
                            ));
                            continue;
                        }
                        CommandResolution::Different => {
                            return Err(ReceiveError::CommandIdCollision.into());
                        }
                        CommandResolution::Missing => {}
                    }
                }
                if matches!(disposition, Disposition::Terminal) {
                    record_terminal_proposal(store, key, index, wake).await?;
                }
                ProposalWorkOutcome::Deferred {
                    disposition,
                    reason,
                }
            }
        };
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

fn proposal_work_checkpoint_id() -> StreamKey {
    StreamKey::from_slice(b"selo/checkpoint/proposal-work-v1")
}

/// A bounded reader for committed proposal work. The cursor is a derived
/// projection; restarting before its checkpoint safely replays work because
/// each accepted wake uses the same command identity.
pub struct ProposalWorkLogWorker<P> {
    cursor: Option<P>,
}

/// A work reader failed before advancing past the current log row.
#[derive(Debug, thiserror::Error)]
pub enum ProposalWorkLogError<E: Error + Send + Sync + 'static> {
    /// The committed log could not be read.
    #[error("proposal work log read failed: {0}")]
    Read(#[source] E),
    /// The selected committed work fact could not be processed.
    #[error(transparent)]
    Consume(#[from] ProposalConsumeError<E>),
    /// Zero is not a valid row bound.
    #[error("proposal work log row bound must be positive")]
    ZeroRowBound,
}

/// A saved proposal-work cursor has the wrong shape or could not be stored.
#[derive(Debug, thiserror::Error)]
pub enum ProposalWorkCursorError<E: Error + Send + Sync + 'static> {
    /// Snapshot adapter read or commit failed.
    #[error("proposal work cursor store failed: {0}")]
    Store(#[source] E),
    /// A same-schema snapshot contained unexpected state bytes.
    #[error("proposal work cursor snapshot is corrupt")]
    Corrupt,
    /// No committed log row has been processed.
    #[error("proposal work reader has no cursor to checkpoint")]
    NoCursor,
}

impl<P: Copy> ProposalWorkLogWorker<P> {
    /// Start reading work from the beginning of committed `$all`.
    #[must_use]
    pub const fn new() -> Self {
        Self { cursor: None }
    }

    /// Last successfully processed committed row.
    #[must_use]
    pub const fn cursor(&self) -> Option<P> {
        self.cursor
    }
}

impl<P: Copy> Default for ProposalWorkLogWorker<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: mnesis_store::AllPosition + Copy + Send> ProposalWorkLogWorker<P> {
    /// Restore the work cursor. Absent or stale snapshots replay the log;
    /// corrupt same-schema data fails closed because its cursor could hide
    /// unprocessed work.
    ///
    /// # Errors
    /// Returns snapshot read or corruption failures.
    pub async fn restore_checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        store: &S,
    ) -> Result<(Self, ProposalCheckpointStatus), ProposalWorkCursorError<S::Error>> {
        match store
            .hydrate(&proposal_work_checkpoint_id(), NonZeroU32::MIN)
            .await
            .map_err(ProposalWorkCursorError::Store)?
        {
            Hydrated::Absent => Ok((Self::new(), ProposalCheckpointStatus::Absent)),
            Hydrated::Stale { stored_schema } => Ok((
                Self::new(),
                ProposalCheckpointStatus::Stale { stored_schema },
            )),
            Hydrated::Found { position, state } => {
                if state != b"selo.proposal.work.cursor.v1" {
                    return Err(ProposalWorkCursorError::Corrupt);
                }
                Ok((
                    Self {
                        cursor: Some(position),
                    },
                    ProposalCheckpointStatus::Restored,
                ))
            }
        }
    }

    /// Persist the last fully processed row. A crash before this checkpoint
    /// replays exact work; it never skips a failed or ambiguous acceptance.
    ///
    /// # Errors
    /// Returns a missing cursor or snapshot commit failure.
    pub async fn checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        &self,
        store: &S,
    ) -> Result<(), ProposalWorkCursorError<S::Error>> {
        let cursor = self.cursor.ok_or(ProposalWorkCursorError::NoCursor)?;
        store
            .commit(
                &proposal_work_checkpoint_id(),
                NonZeroU32::MIN,
                cursor,
                &b"selo.proposal.work.cursor.v1".to_vec(),
            )
            .await
            .map_err(ProposalWorkCursorError::Store)
    }
}

impl<P: mnesis_store::AllPosition + Copy> ProposalWorkLogWorker<P> {
    /// Scan at most `max_rows` committed rows, consuming at most one work fact.
    /// `None` means no work occurred in that bounded scan. The host supplies
    /// stable intent bytes and calls this repeatedly on a schedule or wake.
    ///
    /// # Errors
    /// Returns a read, work or zero-bound error without advancing past the
    /// failing row.
    pub async fn poll<S: AtomicAppend<AllPosition = P>>(
        &mut self,
        store: &S,
        max_rows: usize,
        max_wakes: usize,
        max_sources: usize,
        intent: &[u8],
    ) -> Result<Option<Vec<ProposalWorkOutcome<P>>>, ProposalWorkLogError<S::Error>> {
        if max_rows == 0 {
            return Err(ProposalWorkLogError::ZeroRowBound);
        }
        let stream = store
            .read_all(self.cursor)
            .await
            .map_err(ProposalWorkLogError::Read)?;
        futures::pin_mut!(stream);
        for _ in 0..max_rows {
            let Some((position, key, row)) = stream
                .try_next()
                .await
                .map_err(ProposalWorkLogError::Read)?
            else {
                return Ok(None);
            };
            if row.event_type() == "selo.proposal.work"
                || key.as_bytes().starts_with(b"selo/proposal/work/")
            {
                let outcomes =
                    consume_proposal_work(store, &key, &row, max_wakes, max_sources, intent)
                        .await?;
                self.cursor = Some(position);
                return Ok(Some(outcomes));
            }
            self.cursor = Some(position);
        }
        Ok(None)
    }
}

impl ProposalWakeIndex {
    fn encode_checkpoint<E: Error + Send + Sync + 'static>(
        &self,
    ) -> Result<Vec<u8>, ProposalCheckpointError<E>> {
        let mut entries: Vec<_> = self.observed.iter().collect();
        entries.sort_unstable_by_key(|(command, _)| *command.as_bytes());
        let count = u32::try_from(entries.len()).map_err(|_| ProposalCheckpointError::TooLarge)?;
        let length = entries.iter().try_fold(4usize, |length, (command, _)| {
            let positions = self
                .claimed_positions
                .get(command)
                .ok_or(ProposalCheckpointError::Corrupt)?;
            length
                .checked_add(16 + 44 + 32 + 4)
                .and_then(|length| {
                    positions
                        .len()
                        .checked_mul(4)
                        .and_then(|size| length.checked_add(size))
                })
                .ok_or(ProposalCheckpointError::TooLarge)
        })?;
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&count.to_be_bytes());
        for (command, (aid, digest)) in entries {
            bytes.extend_from_slice(command.as_bytes());
            bytes.extend_from_slice(aid.as_ref());
            bytes.extend_from_slice(digest);
            let positions = self
                .claimed_positions
                .get(command)
                .ok_or(ProposalCheckpointError::Corrupt)?;
            let count =
                u32::try_from(positions.len()).map_err(|_| ProposalCheckpointError::TooLarge)?;
            bytes.extend_from_slice(&count.to_be_bytes());
            for position in positions {
                bytes.extend_from_slice(&position.to_be_bytes());
            }
        }
        Ok(bytes)
    }

    fn decode_checkpoint<E: Error + Send + Sync + 'static>(
        bytes: &[u8],
        max_sources: usize,
        max_per_aid: usize,
    ) -> Result<Self, ProposalCheckpointError<E>> {
        let count_bytes: [u8; 4] = bytes
            .get(..4)
            .ok_or(ProposalCheckpointError::Corrupt)?
            .try_into()
            .map_err(|_| ProposalCheckpointError::Corrupt)?;
        let count = usize::try_from(u32::from_be_bytes(count_bytes))
            .map_err(|_| ProposalCheckpointError::Corrupt)?;
        if count > max_sources {
            return Err(ProposalCheckpointError::Corrupt);
        }
        let mut index = Self::new(max_sources, max_per_aid);
        let mut remaining = &bytes[4..];
        for _ in 0..count {
            let entry = remaining
                .get(..16 + 44 + 32 + 4)
                .ok_or(ProposalCheckpointError::Corrupt)?;
            remaining = &remaining[16 + 44 + 32 + 4..];
            let command: [u8; 16] = entry[..16]
                .try_into()
                .map_err(|_| ProposalCheckpointError::Corrupt)?;
            let aid = Aid::new(
                std::str::from_utf8(&entry[16..60])
                    .map_err(|_| ProposalCheckpointError::Corrupt)?,
            )
            .map_err(|_| ProposalCheckpointError::Corrupt)?;
            let digest: [u8; 32] = entry[60..92]
                .try_into()
                .map_err(|_| ProposalCheckpointError::Corrupt)?;
            let position_count = u32::from_be_bytes(
                entry[92..96]
                    .try_into()
                    .map_err(|_| ProposalCheckpointError::Corrupt)?,
            );
            let position_count =
                usize::try_from(position_count).map_err(|_| ProposalCheckpointError::Corrupt)?;
            if position_count > MAX_CLAIMED_POSITIONS_PER_SOURCE {
                return Err(ProposalCheckpointError::Corrupt);
            }
            let position_bytes = position_count
                .checked_mul(4)
                .ok_or(ProposalCheckpointError::Corrupt)?;
            let encoded_positions = remaining
                .get(..position_bytes)
                .ok_or(ProposalCheckpointError::Corrupt)?;
            remaining = &remaining[position_bytes..];
            let mut positions = Vec::with_capacity(position_count);
            for encoded in encoded_positions.chunks_exact(4) {
                let position = u32::from_be_bytes(
                    encoded
                        .try_into()
                        .map_err(|_| ProposalCheckpointError::Corrupt)?,
                );
                if positions
                    .last()
                    .is_some_and(|previous| *previous >= position)
                {
                    return Err(ProposalCheckpointError::Corrupt);
                }
                positions.push(position);
            }
            let aid_count = index.per_aid.get(&aid).copied().unwrap_or(0);
            if aid_count >= max_per_aid
                || index
                    .observed
                    .insert(CommandId::new(command), (aid.clone(), digest))
                    .is_some()
            {
                return Err(ProposalCheckpointError::Corrupt);
            }
            index
                .claimed_positions
                .insert(CommandId::new(command), positions);
            index.per_aid.insert(aid, aid_count + 1);
        }
        if !remaining.is_empty() {
            return Err(ProposalCheckpointError::Corrupt);
        }
        Ok(index)
    }

    /// Create an empty live index with explicit global and per-AID bounds.
    #[must_use]
    pub fn new(max_sources: usize, max_per_aid: usize) -> Self {
        Self {
            observed: HashMap::new(),
            claimed_positions: HashMap::new(),
            per_aid: HashMap::new(),
            max_sources,
            max_per_aid,
        }
    }

    /// Rebuild from a bounded committed `$all` replay after restart.
    ///
    /// # Errors
    /// Fails closed on store errors, corrupt observations or configured bounds.
    pub async fn rebuild<S: RawEventStore>(
        store: &S,
        max_rows: usize,
        max_sources: usize,
        max_per_aid: usize,
    ) -> Result<Self, ProposalIndexError<S::Error>> {
        let mut index = Self::new(max_sources, max_per_aid);
        let stream = store
            .read_all(None)
            .await
            .map_err(ProposalIndexError::Read)?;
        futures::pin_mut!(stream);
        let mut rows = 0usize;
        while let Some((_, key, row)) = stream.try_next().await.map_err(ProposalIndexError::Read)? {
            rows = rows.checked_add(1).ok_or(ProposalIndexError::ScanLimit)?;
            if rows > max_rows {
                return Err(ProposalIndexError::ScanLimit);
            }
            index.observe(store, &key, &row).await?;
        }
        Ok(index)
    }

    /// Index one committed request fact after its atomic candidate/request
    /// append. Returns whether it named a newly observed source. Notifications
    /// alone must never call this method.
    ///
    /// # Errors
    /// Fails closed on corrupt observations, store errors or quota overflow.
    pub async fn observe<S: RawEventStore>(
        &mut self,
        store: &S,
        key: &StreamKey,
        row: &PersistedEnvelope,
    ) -> Result<bool, ProposalIndexError<S::Error>> {
        let Some(suffix) = key.as_bytes().strip_prefix(b"selo/request/") else {
            return Ok(false);
        };
        let command_bytes: [u8; 16] = suffix.try_into().map_err(|_| ProposalIndexError::Corrupt)?;
        let command = CommandId::new(command_bytes);
        if row.version() != Version::INITIAL
            || row.schema_version() != 1
            || row.event_type() != "selo.request.observed"
        {
            return Err(ProposalIndexError::Corrupt);
        }
        let delimiter = row
            .payload()
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(ProposalIndexError::Corrupt)?;
        if row.payload().len() < delimiter + 33 {
            return Err(ProposalIndexError::Corrupt);
        }
        let aid_text = std::str::from_utf8(&row.payload()[..delimiter])
            .map_err(|_| ProposalIndexError::Corrupt)?;
        let aid = Aid::new(aid_text).map_err(|_| ProposalIndexError::Corrupt)?;
        let wire = load_observed_wire(store, &aid, command)
            .await
            .map_err(|error| match error {
                ShareAssemblyError::Read(source) => ProposalIndexError::Read(source),
                _ => ProposalIndexError::Corrupt,
            })?;
        // Rejected ingress is intentionally retained as raw evidence. It is
        // not a wakeable proposal, but it must not poison startup replay.
        if wire.is_empty() || wire.len() > MAX_ASSEMBLED_BYTES {
            return Ok(false);
        }
        let Ok((message, remainder)) = EventMessage::parse(&wire) else {
            return Ok(false);
        };
        if !remainder.is_empty()
            || identifier_qb64(message.event().prefix()) != aid.as_str()
            || (message.sigs().is_empty() && message.wigs().is_empty())
        {
            return Ok(false);
        }
        let digest = *blake3::hash(message.body()).as_bytes();
        let mut positions: Vec<_> = message.wigs().iter().map(cesr::Siger::index).collect();
        positions.sort_unstable();
        positions.dedup();
        if positions.len() > MAX_CLAIMED_POSITIONS_PER_SOURCE {
            return Err(ProposalIndexError::Capacity);
        }
        if let Some(existing) = self.observed.get(&command) {
            return if existing == &(aid, digest) {
                Ok(false)
            } else {
                Err(ProposalIndexError::Corrupt)
            };
        }
        let aid_count = self.per_aid.get(&aid).copied().unwrap_or(0);
        if self.observed.len() >= self.max_sources || aid_count >= self.max_per_aid {
            return Err(ProposalIndexError::Capacity);
        }
        self.observed.insert(command, (aid.clone(), digest));
        self.claimed_positions.insert(command, positions);
        self.per_aid.insert(aid, aid_count + 1);
        Ok(true)
    }

    /// Deterministic source commands for this AID and exact serialized body.
    /// The digest is a wake hint, not authentication: assembly rechecks every
    /// retained body and the pure fold verifies each signature and threshold.
    #[must_use]
    pub fn sources_for(&self, aid: &Aid, body: &[u8]) -> Vec<CommandId> {
        let digest = *blake3::hash(body).as_bytes();
        self.sources_for_digest(aid, digest)
    }

    /// Commands claiming this witness position for the exact event body.
    /// This is only a bounded wake hint: the KERI fold must authenticate the
    /// signature against the governing historical witness set.
    #[must_use]
    pub fn claimed_witness_sources_for(
        &self,
        aid: &Aid,
        body: &[u8],
        position: u32,
    ) -> Vec<CommandId> {
        let digest = *blake3::hash(body).as_bytes();
        let mut matches: Vec<_> = self
            .observed
            .iter()
            .filter_map(|(command, (owner, candidate))| {
                (owner == aid
                    && *candidate == digest
                    && self
                        .claimed_positions
                        .get(command)
                        .is_some_and(|positions| positions.binary_search(&position).is_ok()))
                .then_some(*command)
            })
            .collect();
        matches.sort_unstable_by_key(|command| *command.as_bytes());
        matches
    }

    fn sources_for_digest(&self, aid: &Aid, digest: [u8; 32]) -> Vec<CommandId> {
        let mut matches: Vec<_> = self
            .observed
            .iter()
            .filter_map(|(command, (owner, candidate))| {
                (owner == aid && *candidate == digest).then_some(*command)
            })
            .collect();
        matches.sort_unstable_by_key(|command| *command.as_bytes());
        matches
    }
}

/// Newly committed evidence for one body-specific proposal. Source IDs are
/// hints: the assembler rereads their exact bytes and KERI decides authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalWake {
    /// Candidate AID from the committed request.
    pub aid: Aid,
    /// BLAKE3 digest of the exact serialized event body.
    pub body_digest: [u8; 32],
    /// Deterministic command IDs currently naming that body.
    pub sources: Vec<CommandId>,
}

/// Cursor-driven committed-log observer for proposal share/receipt arrivals.
/// The host calls `poll` on a schedule or after a wake. Notifications never
/// enter the index; a fresh worker replays the immutable log after restart.
pub struct ProposalLogWorker<P> {
    cursor: Option<P>,
    index: ProposalWakeIndex,
    pending: Option<PendingProposalBatch<P>>,
}

struct PendingProposalBatch<P> {
    end: P,
    wakes: Vec<ProposalWake>,
    recorded: bool,
}

impl<P: Copy> ProposalLogWorker<P> {
    /// Create a worker with global and per-AID source bounds.
    #[must_use]
    pub fn new(max_sources: usize, max_per_aid: usize) -> Self {
        Self {
            cursor: None,
            index: ProposalWakeIndex::new(max_sources, max_per_aid),
            pending: None,
        }
    }

    /// Last acknowledged committed-log position. A returned wake batch does
    /// not advance this cursor until `acknowledge` is called.
    #[must_use]
    pub const fn cursor(&self) -> Option<P> {
        self.cursor
    }

    /// Current derived source index.
    #[must_use]
    pub const fn index(&self) -> &ProposalWakeIndex {
        &self.index
    }

    /// Atomically queue the current exact wake batch in an immutable work
    /// stream. Repeating this call, including after an ambiguous store error,
    /// reconciles the same payload; a different payload at the same key fails.
    /// Only a confirmed work fact permits `acknowledge` and checkpointing.
    ///
    /// # Errors
    /// Returns encoding, append, conflicting-fact or unresolved-read errors.
    pub async fn record_pending<S: AtomicAppend>(
        &mut self,
        store: &S,
    ) -> Result<bool, ProposalWorkError<S::Error>> {
        let Some(batch) = self.pending.as_ref() else {
            return Ok(false);
        };
        if batch.recorded {
            return Ok(true);
        }
        let payload = proposal_work_bytes(&batch.wakes)?;
        let key = proposal_work_stream(&payload);
        let head = pending_envelope(Version::INITIAL)
            .event_type("selo.proposal.work")
            .payload(Bytes::from(payload.clone()))
            .schema_version(SchemaVersion::new(NonZeroU32::MIN))
            .build()?;
        let write = PlannedAppend {
            target: key.clone(),
            expected_version: None,
            head,
            tail: Vec::new(),
        };
        match store.atomic_append_many(&[write]).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(ProposalWorkError::NoPosition),
            Err(append) => {
                let read_result = async {
                    let stream = store.read_stream(&key, Version::INITIAL).await?;
                    futures::pin_mut!(stream);
                    stream.try_next().await
                }
                .await;
                let row = match read_result {
                    Ok(row) => row,
                    Err(read) => return Err(ProposalWorkError::Unresolved { append, read }),
                };
                match row {
                    Some(row)
                        if row.version() == Version::INITIAL
                            && row.schema_version() == 1
                            && row.event_type() == "selo.proposal.work"
                            && row.payload() == payload => {}
                    Some(_) => return Err(ProposalWorkError::Conflict),
                    None => return Err(ProposalWorkError::Atomic(append)),
                }
            }
        }
        if let Some(batch) = self.pending.as_mut() {
            batch.recorded = true;
        }
        Ok(true)
    }

    /// Acknowledge only after `record_pending` has durably queued this exact
    /// batch. The queued fact is the restart source for later host action.
    /// A crash before acknowledgement replays committed source facts; a
    /// retry of `record_pending` reconciles the same queued fact.
    ///
    /// Returns whether an unacknowledged batch existed.
    #[must_use]
    pub fn acknowledge(&mut self) -> bool {
        let Some(batch) = self.pending.take() else {
            return false;
        };
        if !batch.recorded {
            self.pending = Some(batch);
            return false;
        }
        self.cursor = Some(batch.end);
        true
    }

    fn stage(&mut self, end: Option<P>, wakes: Vec<ProposalWake>) -> Vec<ProposalWake> {
        if wakes.is_empty() {
            self.cursor = end;
        } else {
            self.pending = Some(PendingProposalBatch {
                end: end.expect("a wake comes from a committed row"),
                wakes: wakes.clone(),
                recorded: false,
            });
        }
        wakes
    }
}

impl<P: mnesis_store::AllPosition + Copy + Send> ProposalLogWorker<P> {
    /// Restore an atomically paired source index and acknowledged `$all`
    /// cursor. Absent/stale schema starts full replay; corrupt same-schema
    /// bytes fail closed because their cursor could hide source facts.
    ///
    /// # Errors
    /// Returns snapshot read or payload errors.
    pub async fn restore_checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        store: &S,
        max_sources: usize,
        max_per_aid: usize,
    ) -> Result<(Self, ProposalCheckpointStatus), ProposalCheckpointError<S::Error>> {
        match store
            .hydrate(&proposal_checkpoint_id(), PROPOSAL_CHECKPOINT_SCHEMA)
            .await
            .map_err(ProposalCheckpointError::Store)?
        {
            Hydrated::Absent => Ok((
                Self::new(max_sources, max_per_aid),
                ProposalCheckpointStatus::Absent,
            )),
            Hydrated::Stale { stored_schema } => Ok((
                Self::new(max_sources, max_per_aid),
                ProposalCheckpointStatus::Stale { stored_schema },
            )),
            Hydrated::Found { position, state } => Ok((
                Self {
                    cursor: Some(position),
                    index: ProposalWakeIndex::decode_checkpoint(&state, max_sources, max_per_aid)?,
                    pending: None,
                },
                ProposalCheckpointStatus::Restored,
            )),
        }
    }

    /// Save the index with its acknowledged cursor. The caller must first
    /// persist handling for every wake before calling `acknowledge`; this
    /// method refuses a still-pending batch. One worker owns this checkpoint.
    ///
    /// # Errors
    /// Returns missing cursor, pending wakes, encoding or store errors.
    pub async fn checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        &self,
        store: &S,
    ) -> Result<(), ProposalCheckpointError<S::Error>> {
        if self.pending.is_some() {
            return Err(ProposalCheckpointError::PendingWakes);
        }
        let cursor = self.cursor.ok_or(ProposalCheckpointError::NoCursor)?;
        let state = self.index.encode_checkpoint()?;
        store
            .commit(
                &proposal_checkpoint_id(),
                PROPOSAL_CHECKPOINT_SCHEMA,
                cursor,
                &state,
            )
            .await
            .map_err(ProposalCheckpointError::Store)
    }
}

impl<P: mnesis_store::AllPosition> ProposalLogWorker<P> {
    /// Observe a bounded committed `$all` batch and return newly touched
    /// proposal coordinates in log order. A batch with wakes remains pending
    /// and is returned again until `acknowledge` is called after durable host
    /// handling. Rows with no wakes advance automatically. A failed row stays
    /// after the last completed row; earlier wakes remain pending for retry.
    ///
    /// # Errors
    /// Returns store, corrupt-fact, capacity or zero-row-bound failures.
    pub async fn poll<S: RawEventStore<AllPosition = P>>(
        &mut self,
        store: &S,
        max_rows: usize,
    ) -> Result<Vec<ProposalWake>, ProposalIndexError<S::Error>> {
        if let Some(batch) = &self.pending {
            return Ok(batch.wakes.clone());
        }
        if max_rows == 0 {
            return Err(ProposalIndexError::ScanLimit);
        }
        let stream = store
            .read_all(self.cursor)
            .await
            .map_err(ProposalIndexError::Read)?;
        futures::pin_mut!(stream);
        let mut processed = 0usize;
        let mut wakes = Vec::new();
        let mut end = self.cursor;
        loop {
            let next = match stream.try_next().await {
                Ok(next) => next,
                Err(error) => {
                    self.stage(end, wakes);
                    return Err(ProposalIndexError::Read(error));
                }
            };
            let Some((position, key, row)) = next else {
                return Ok(self.stage(end, wakes));
            };
            if processed >= max_rows {
                return Ok(self.stage(end, wakes));
            }
            let observed = match self.index.observe(store, &key, &row).await {
                Ok(observed) => observed,
                Err(error) => {
                    self.stage(end, wakes);
                    return Err(error);
                }
            };
            if observed {
                let suffix = key
                    .as_bytes()
                    .strip_prefix(b"selo/request/")
                    .ok_or(ProposalIndexError::Corrupt)?;
                let command: [u8; 16] =
                    suffix.try_into().map_err(|_| ProposalIndexError::Corrupt)?;
                let (aid, digest) = self
                    .index
                    .observed
                    .get(&CommandId::new(command))
                    .ok_or(ProposalIndexError::Corrupt)?;
                wakes.push(ProposalWake {
                    aid: aid.clone(),
                    body_digest: *digest,
                    sources: self.index.sources_for_digest(aid, *digest),
                });
            }
            end = Some(position);
            processed = processed
                .checked_add(1)
                .ok_or(ProposalIndexError::ScanLimit)?;
        }
    }
}

/// Read, framing, body-binding and output-bound failures while assembling
/// previously observed controller signature shares.
#[derive(Debug, thiserror::Error)]
pub enum ShareAssemblyError<E: Error + Send + Sync + 'static> {
    /// At least one and at most 64 share commands are required.
    #[error("controller share count must be between 1 and 64")]
    ShareCount,
    /// A retained candidate stream could not be read.
    #[error("controller share read failed: {0}")]
    Read(#[source] E),
    /// The named command lacks exactly one version-1 raw candidate fact.
    #[error("controller share candidate fact is missing or corrupt")]
    CorruptCandidate,
    /// A signed frame failed canonical parsing.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// The frame addresses another AID.
    #[error("controller share addresses a different AID")]
    WrongAid,
    /// Share frames sign different serialized event bodies.
    #[error("controller shares sign different event bodies")]
    DifferentBody,
    /// A share frame has no selected evidence, or a controller-only merge
    /// would drop witness receipts.
    #[error("share frame has no selected signatures or receipts")]
    WrongEvidence,
    /// The V1 signature group count cannot be encoded.
    #[error(transparent)]
    Group(#[from] ParseError),
    /// The merged frame exceeds Selo's one-mebibyte signed-frame limit.
    #[error("assembled controller frame exceeds one mebibyte")]
    FrameLength,
}

/// Assemble one V1 controller signature group from exact raw candidates
/// already retained under separate command IDs. Each frame must address the
/// same AID and sign byte-identical event bodies. Exact duplicate signatures
/// are removed; the stable qb64 order makes retries byte-identical. This
/// operation does not authenticate the merged signatures or accept a KEL fact;
/// pass its result through `accept_candidate` under a distinct aggregate
/// command ID so the ordinary atomic marker/intent transaction decides it.
///
/// # Errors
/// Rejects missing/corrupt candidate facts, mixed bodies, unexpected witness
/// material and resource limits without changing accepted state.
pub async fn assemble_controller_shares<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    assemble(store, aid, commands, false).await
}

/// Assemble retained controller signatures and delayed indexed witness
/// receipts over the same exact V1 event body. Each source command is an
/// immutable candidate/request observation; the resulting frame must still
/// be authenticated and accepted under a separate aggregate command ID.
///
/// # Errors
/// Rejects mismatched body/AID, missing or unclaimed facts, malformed
/// attachment evidence, and configured input/output limits.
pub async fn assemble_event_evidence<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    assemble(store, aid, commands, true).await
}

async fn assemble<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    commands: &[CommandId],
    include_witness: bool,
) -> Result<Vec<u8>, ShareAssemblyError<S::Error>> {
    if commands.is_empty() || commands.len() > MAX_SHARE_FRAMES {
        return Err(ShareAssemblyError::ShareCount);
    }
    let mut body: Option<Vec<u8>> = None;
    let mut controllers = BTreeSet::new();
    let mut witnesses = BTreeSet::new();
    for command in commands {
        let wire = load_observed_wire(store, aid, *command).await?;
        if wire.is_empty() || wire.len() > MAX_ASSEMBLED_BYTES {
            return Err(ShareAssemblyError::CorruptCandidate);
        }
        let (message, remainder) = EventMessage::parse(&wire)?;
        if !remainder.is_empty() {
            return Err(ShareAssemblyError::CorruptCandidate);
        }
        if identifier_qb64(message.event().prefix()) != aid.as_str() {
            return Err(ShareAssemblyError::WrongAid);
        }
        if (message.sigs().is_empty() && message.wigs().is_empty())
            || (!include_witness && (message.sigs().is_empty() || !message.wigs().is_empty()))
        {
            return Err(ShareAssemblyError::WrongEvidence);
        }
        if let Some(original) = &body {
            if original != message.body() {
                return Err(ShareAssemblyError::DifferentBody);
            }
        } else {
            body = Some(message.body().to_vec());
        }
        controllers.extend(message.sigs().iter().map(cesr::Siger::to_qb64));
        witnesses.extend(message.wigs().iter().map(cesr::Siger::to_qb64));
    }
    if controllers.is_empty() {
        return Err(ShareAssemblyError::WrongEvidence);
    }
    let mut output = body.ok_or(ShareAssemblyError::ShareCount)?;
    for (code, signatures) in [
        (CounterCodeV1::ControllerIdxSigs, &controllers),
        (CounterCodeV1::WitnessIdxSigs, &witnesses),
    ] {
        if signatures.is_empty() {
            continue;
        }
        let count = u32::try_from(signatures.len()).map_err(|_| ShareAssemblyError::FrameLength)?;
        let counter = code.encode_count(count)?;
        let initial_size = output
            .len()
            .checked_add(counter.len())
            .ok_or(ShareAssemblyError::FrameLength)?;
        let size = signatures
            .iter()
            .try_fold(initial_size, |size, signature| {
                size.checked_add(signature.len())
                    .ok_or(ShareAssemblyError::FrameLength)
            })?;
        if size > MAX_ASSEMBLED_BYTES {
            return Err(ShareAssemblyError::FrameLength);
        }
        output.extend_from_slice(&counter);
        for signature in signatures {
            output.extend_from_slice(signature.as_bytes());
        }
    }
    Ok(output)
}

async fn load_observed_wire<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
) -> Result<Bytes, ShareAssemblyError<S::Error>> {
    let stream = store
        .read_stream(&candidate_stream(aid, command), Version::INITIAL)
        .await
        .map_err(ShareAssemblyError::Read)?;
    futures::pin_mut!(stream);
    let first = stream
        .try_next()
        .await
        .map_err(ShareAssemblyError::Read)?
        .ok_or(ShareAssemblyError::CorruptCandidate)?;
    let extra = stream.try_next().await.map_err(ShareAssemblyError::Read)?;
    if extra.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.candidate.observed"
    {
        return Err(ShareAssemblyError::CorruptCandidate);
    }
    let request = store
        .read_stream(&request_stream(command), Version::INITIAL)
        .await
        .map_err(ShareAssemblyError::Read)?;
    futures::pin_mut!(request);
    let saved = request
        .try_next()
        .await
        .map_err(ShareAssemblyError::Read)?
        .ok_or(ShareAssemblyError::CorruptCandidate)?;
    let request_extra = request.try_next().await.map_err(ShareAssemblyError::Read)?;
    if request_extra.is_some()
        || saved.version() != Version::INITIAL
        || saved.schema_version() != 1
        || saved.event_type() != "selo.request.observed"
        || !saved
            .payload()
            .starts_with(&request_claim(aid, first.payload(), &[]))
    {
        return Err(ShareAssemblyError::CorruptCandidate);
    }
    Ok(first.payload_bytes())
}
