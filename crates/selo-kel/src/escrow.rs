//! First durable Kevery escrow slice: signed KEL events missing prior events.

use bytes::Bytes;
use futures::TryStreamExt;
use keri::{Disposition, EvidenceKind};
use keri_codec::EventMessage;
use mnesis::Version;
use mnesis_store::envelope::{PersistedEnvelope, pending_envelope};
use mnesis_store::import::{AtomicAppend, AtomicAppendError, PlannedAppend};
use mnesis_store::{RawEventStore, StreamKey};
use selo_naming::Aid;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;

use mnesis_store::state::{Hydrated, SnapshotStore};

use crate::transaction::{
    CommandId, CommandResolution, candidate_stream, reconcile_wire, request_claim, request_stream,
};
use crate::{
    KelError, KelState, LoadKelError, ReceiveError, ReceiveOutcome, accept_candidate,
    identifier_qb64, load_kel,
};

/// One immutable command-specific pending stream. A second fact records its
/// resolution, so `$all` replay can rebuild the pending set after a crash.
#[must_use]
pub fn pending_stream(command: CommandId) -> StreamKey {
    let mut key = b"selo/pending/".to_vec();
    key.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(key)
}

/// Direct receive result with an explicitly durable missing-prior outcome.
#[derive(Debug)]
pub enum EscrowOutcome<P> {
    /// The candidate was accepted through the ordinary A21 transaction.
    Accepted(ReceiveOutcome<P>),
    /// The exact candidate and intent are retained, and its missing prior
    /// sequence is durably recorded under this command ID.
    Parked {
        /// Next KERI sequence required before re-drive.
        expected_sn: u128,
    },
}

/// One targeted re-drive result.
#[derive(Debug)]
pub enum RedriveOutcome<P> {
    /// The exact missing prior has not been accepted yet.
    StillWaiting,
    /// The candidate was accepted and the pending record was resolved.
    Accepted(ReceiveOutcome<P>),
    /// The candidate became terminal or contested after evidence changed;
    /// its raw bytes remain and the pending record is closed.
    Rejected(KelError),
    /// A prior attempt already closed this pending record.
    AlreadyResolved,
}

/// Durable escrow and re-drive failure domains.
#[derive(Debug, thiserror::Error)]
pub enum EscrowError<E: std::error::Error + Send + Sync + 'static> {
    /// The ordinary A21 acceptance path failed.
    #[error(transparent)]
    Receive(#[from] ReceiveError<E>),
    /// Pending/request/candidate stream read failed.
    #[error("escrow read failed: {0}")]
    Read(#[source] E),
    /// Accepted KEL rehydration failed.
    #[error(transparent)]
    Load(#[from] LoadKelError<E>),
    /// Pending append returned a confirmed failure.
    #[error("escrow append failed: {0}")]
    Append(#[source] AtomicAppendError<E>),
    /// Pending append may have committed, but its follow-up read did not
    /// establish a durable result.
    #[error("escrow append outcome remains ambiguous: {0}")]
    AmbiguousAppend(#[source] AtomicAppendError<E>),
    /// The append and its reconciliation read both failed; neither error is
    /// discarded because the write may have committed.
    #[error("escrow append failed ({append}); reconciliation read failed ({read})")]
    ReconcileRead {
        /// Original append failure.
        append: AtomicAppendError<E>,
        /// Original read failure.
        #[source]
        read: E,
    },
    /// The pending record was malformed during append reconciliation.
    #[error("escrow append failed ({append}); reconciliation found corrupt pending data")]
    ReconcileCorrupt {
        /// Original append failure.
        append: AtomicAppendError<E>,
    },
    /// A persisted pending/request/candidate stream is malformed or belongs
    /// to another command, AID or wire digest.
    #[error("stored escrow request or pending record is corrupt")]
    Corrupt,
    /// No pending record exists for this command.
    #[error("pending command was not found")]
    MissingPending,
    /// Startup replay exceeded the caller's row or request capacity.
    #[error("escrow startup scan exceeded its configured bound")]
    ScanLimit,
    /// Re-drive reached another evidence dependency that this first KEL
    /// escrow slice does not yet index. The original pending fact is kept.
    #[error("KEL re-drive needs a different evidence dependency: {0}")]
    UnsupportedEvidence(#[source] KelError),
}

enum Pending {
    Missing,
    Prior(u128),
    Closed(PendingClose),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingClose {
    Resolved,
    Rejected,
}

/// A malformed committed pending fact or a configured active-set limit.
#[derive(Debug, thiserror::Error)]
pub enum PriorIndexError {
    /// A fact contradicts its command stream or prior pending state.
    #[error("committed prior pending fact is corrupt")]
    Corrupt,
    /// The active pending set reached its configured capacity.
    #[error("prior pending index capacity exceeded")]
    Capacity,
}

/// Result of loading a derived prior-escrow checkpoint. Absent and stale
/// checkpoints both start full committed-log replay, but remain observable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorCheckpointStatus {
    /// No checkpoint has been saved.
    Absent,
    /// The saved payload schema differs and requires full replay.
    Stale { stored_schema: NonZeroU32 },
    /// A validated index and its matching `$all` cursor were restored.
    Restored,
}

/// Durable checkpoint failures. A corrupt same-schema payload is never
/// silently discarded, because its cursor might conceal committed facts.
#[derive(Debug, thiserror::Error)]
pub enum PriorCheckpointError<E: std::error::Error + Send + Sync + 'static> {
    /// Snapshot adapter read or atomic state/position commit failed.
    #[error("prior escrow checkpoint store failed: {0}")]
    Store(#[source] E),
    /// The saved index payload is malformed or exceeds the configured bound.
    #[error("prior escrow checkpoint payload is corrupt")]
    Corrupt,
    /// No committed log row has been processed yet.
    #[error("prior escrow worker has no committed cursor to checkpoint")]
    NoCursor,
    /// The active index cannot fit the version-1 checkpoint encoding.
    #[error("prior escrow checkpoint exceeds its encoding bounds")]
    TooLarge,
}

fn prior_checkpoint_id() -> StreamKey {
    StreamKey::from_slice(b"selo/checkpoint/prior-v1")
}

/// Rebuildable live index for one missing-prior evidence coordinate. Only
/// committed pending facts enter this map; the source log remains authority.
pub struct PriorWakeIndex {
    observed: HashMap<CommandId, Option<(Aid, u128)>>,
    active: usize,
    max_pending: usize,
}

impl PriorWakeIndex {
    fn encode_checkpoint<E: std::error::Error + Send + Sync + 'static>(
        &self,
    ) -> Result<Vec<u8>, PriorCheckpointError<E>> {
        let mut entries: Vec<_> = self
            .observed
            .iter()
            .filter_map(|(command, state)| state.as_ref().map(|(aid, sn)| (*command, aid, *sn)))
            .collect();
        entries.sort_unstable_by_key(|(command, _, _)| *command.as_bytes());
        if entries.len() != self.active {
            return Err(PriorCheckpointError::Corrupt);
        }
        let count = u32::try_from(entries.len()).map_err(|_| PriorCheckpointError::TooLarge)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&count.to_be_bytes());
        for (command, aid, sn) in entries {
            let aid_bytes = aid.as_ref();
            let length =
                u16::try_from(aid_bytes.len()).map_err(|_| PriorCheckpointError::TooLarge)?;
            bytes.extend_from_slice(command.as_bytes());
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(aid_bytes);
            bytes.extend_from_slice(&sn.to_be_bytes());
        }
        Ok(bytes)
    }

    fn decode_checkpoint<E: std::error::Error + Send + Sync + 'static>(
        bytes: &[u8],
        max_pending: usize,
    ) -> Result<Self, PriorCheckpointError<E>> {
        fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Option<&'a [u8]> {
            let end = cursor.checked_add(length)?;
            let slice = bytes.get(*cursor..end)?;
            *cursor = end;
            Some(slice)
        }
        let mut cursor = 0usize;
        let count: [u8; 4] = take(bytes, &mut cursor, 4)
            .ok_or(PriorCheckpointError::Corrupt)?
            .try_into()
            .map_err(|_| PriorCheckpointError::Corrupt)?;
        let count = usize::try_from(u32::from_be_bytes(count))
            .map_err(|_| PriorCheckpointError::Corrupt)?;
        if count > max_pending {
            return Err(PriorCheckpointError::Corrupt);
        }
        let mut observed = HashMap::with_capacity(count);
        for _ in 0..count {
            let command: [u8; 16] = take(bytes, &mut cursor, 16)
                .ok_or(PriorCheckpointError::Corrupt)?
                .try_into()
                .map_err(|_| PriorCheckpointError::Corrupt)?;
            let length: [u8; 2] = take(bytes, &mut cursor, 2)
                .ok_or(PriorCheckpointError::Corrupt)?
                .try_into()
                .map_err(|_| PriorCheckpointError::Corrupt)?;
            let aid_bytes = take(bytes, &mut cursor, usize::from(u16::from_be_bytes(length)))
                .ok_or(PriorCheckpointError::Corrupt)?;
            let aid_text =
                std::str::from_utf8(aid_bytes).map_err(|_| PriorCheckpointError::Corrupt)?;
            let aid = Aid::new(aid_text).map_err(|_| PriorCheckpointError::Corrupt)?;
            let sn: [u8; 16] = take(bytes, &mut cursor, 16)
                .ok_or(PriorCheckpointError::Corrupt)?
                .try_into()
                .map_err(|_| PriorCheckpointError::Corrupt)?;
            if observed
                .insert(
                    CommandId::new(command),
                    Some((aid, u128::from_be_bytes(sn))),
                )
                .is_some()
            {
                return Err(PriorCheckpointError::Corrupt);
            }
        }
        if cursor != bytes.len() {
            return Err(PriorCheckpointError::Corrupt);
        }
        Ok(Self {
            observed,
            active: count,
            max_pending,
        })
    }

    /// Rebuild from the committed `$all` log with explicit row and active
    /// pending bounds. No partial index escapes when either limit is reached.
    ///
    /// # Errors
    /// Fails on store, malformed pending fact or configured scan limit.
    pub async fn rebuild<S: RawEventStore>(
        store: &S,
        max_rows: usize,
        max_pending: usize,
    ) -> Result<Self, EscrowError<S::Error>> {
        let mut index = Self {
            observed: HashMap::new(),
            active: 0,
            max_pending,
        };
        let stream = store.read_all(None).await.map_err(EscrowError::Read)?;
        futures::pin_mut!(stream);
        let mut rows = 0usize;
        while let Some((_, key, row)) = stream.try_next().await.map_err(EscrowError::Read)? {
            rows = rows.checked_add(1).ok_or(EscrowError::ScanLimit)?;
            if rows > max_rows {
                return Err(EscrowError::ScanLimit);
            }
            index.observe(&key, &row).map_err(|error| match error {
                PriorIndexError::Corrupt => EscrowError::Corrupt,
                PriorIndexError::Capacity => EscrowError::ScanLimit,
            })?;
        }
        Ok(index)
    }

    /// Apply one *committed* pending fact from a live `$all` subscription.
    /// A mailbox message or speculative write must never call this method.
    ///
    /// # Errors
    /// Rejects malformed command facts or active-set overflow.
    pub fn observe(
        &mut self,
        key: &StreamKey,
        row: &PersistedEnvelope,
    ) -> Result<(), PriorIndexError> {
        let Some(suffix) = key.as_bytes().strip_prefix(b"selo/pending/") else {
            return Ok(());
        };
        let bytes: [u8; 16] = suffix.try_into().map_err(|_| PriorIndexError::Corrupt)?;
        let command = CommandId::new(bytes);
        if row.schema_version() != 1 {
            return Err(PriorIndexError::Corrupt);
        }
        match row.event_type() {
            "selo.pending.prior" => {
                if row.version() != Version::INITIAL || self.observed.contains_key(&command) {
                    return Err(PriorIndexError::Corrupt);
                }
                if self.active >= self.max_pending {
                    return Err(PriorIndexError::Capacity);
                }
                let payload = row.payload();
                let delimiter = payload
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(PriorIndexError::Corrupt)?;
                if payload.len() != delimiter + 17 {
                    return Err(PriorIndexError::Corrupt);
                }
                let aid_text = std::str::from_utf8(&payload[..delimiter])
                    .map_err(|_| PriorIndexError::Corrupt)?;
                let aid = Aid::new(aid_text).map_err(|_| PriorIndexError::Corrupt)?;
                let sn: [u8; 16] = payload[delimiter + 1..]
                    .try_into()
                    .map_err(|_| PriorIndexError::Corrupt)?;
                self.observed
                    .insert(command, Some((aid, u128::from_be_bytes(sn))));
                self.active = self
                    .active
                    .checked_add(1)
                    .ok_or(PriorIndexError::Capacity)?;
                Ok(())
            }
            "selo.pending.resolved" | "selo.pending.rejected" => {
                if row.version() != mnesis::version!(2) {
                    return Err(PriorIndexError::Corrupt);
                }
                let Some(slot) = self.observed.get_mut(&command) else {
                    return Err(PriorIndexError::Corrupt);
                };
                let Some((aid, _)) = slot.as_ref() else {
                    return Err(PriorIndexError::Corrupt);
                };
                let mut expected = aid.as_ref().to_vec();
                expected.push(0);
                if row.payload() != expected {
                    return Err(PriorIndexError::Corrupt);
                }
                *slot = None;
                self.active = self.active.checked_sub(1).ok_or(PriorIndexError::Corrupt)?;
                Ok(())
            }
            _ => Err(PriorIndexError::Corrupt),
        }
    }

    /// Commands waiting for exactly this AID and missing KERI sequence.
    /// The order is stable so an external worker can apply its own fairness
    /// and retry policy without a hash-map iteration dependency.
    #[must_use]
    pub fn waiting_for(&self, aid: &Aid, expected_sn: u128) -> Vec<CommandId> {
        let mut matches: Vec<_> = self
            .observed
            .iter()
            .filter_map(|(command, state)| match state {
                Some((owner, sn)) if owner == aid && *sn == expected_sn => Some(*command),
                _ => None,
            })
            .collect();
        matches.sort_unstable_by_key(|command| *command.as_bytes());
        matches
    }
}

/// Cursor-driven committed-log worker for missing-prior KEL escrow. The host
/// calls `poll` on a schedule or after a wake; restarting from `new` replays
/// committed facts and rechecks each pending dependency. The cursor is only
/// an optimization: the store's `$all` log is the recovery source.
pub struct PriorLogWorker<P> {
    cursor: Option<P>,
    index: PriorWakeIndex,
}

impl<P: Copy> PriorLogWorker<P> {
    /// Create a worker with an explicit maximum active pending count.
    #[must_use]
    pub fn new(max_pending: usize) -> Self {
        Self {
            cursor: None,
            index: PriorWakeIndex {
                observed: HashMap::new(),
                active: 0,
                max_pending,
            },
        }
    }

    /// Current committed-log resume position, if any.
    #[must_use]
    pub const fn cursor(&self) -> Option<P> {
        self.cursor
    }

    /// The derived pending index after committed facts processed so far.
    #[must_use]
    pub const fn index(&self) -> &PriorWakeIndex {
        &self.index
    }
}

impl<P: mnesis_store::AllPosition + Copy + Send> PriorLogWorker<P> {
    /// Restore an atomic index/position snapshot, or return a fresh worker
    /// for full committed-log replay after absent/stale schema. A corrupt
    /// same-schema payload fails closed instead of skipping earlier rows.
    ///
    /// # Errors
    /// Returns snapshot adapter or payload errors.
    pub async fn restore_checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        store: &S,
        max_pending: usize,
    ) -> Result<(Self, PriorCheckpointStatus), PriorCheckpointError<S::Error>> {
        match store
            .hydrate(&prior_checkpoint_id(), NonZeroU32::MIN)
            .await
            .map_err(PriorCheckpointError::Store)?
        {
            Hydrated::Absent => Ok((Self::new(max_pending), PriorCheckpointStatus::Absent)),
            Hydrated::Stale { stored_schema } => Ok((
                Self::new(max_pending),
                PriorCheckpointStatus::Stale { stored_schema },
            )),
            Hydrated::Found { position, state } => Ok((
                Self {
                    cursor: Some(position),
                    index: PriorWakeIndex::decode_checkpoint(&state, max_pending)?,
                },
                PriorCheckpointStatus::Restored,
            )),
        }
    }

    /// Atomically save the derived active index with its processed `$all`
    /// cursor. Call after polling committed facts; one worker owns this ID.
    /// The immutable log remains the recovery source on schema changes.
    ///
    /// # Errors
    /// Returns a missing-cursor, encoding or snapshot commit failure.
    pub async fn checkpoint<S: SnapshotStore<Vec<u8>, P>>(
        &self,
        store: &S,
    ) -> Result<(), PriorCheckpointError<S::Error>> {
        let cursor = self.cursor.ok_or(PriorCheckpointError::NoCursor)?;
        let state = self.index.encode_checkpoint()?;
        store
            .commit(&prior_checkpoint_id(), NonZeroU32::MIN, cursor, &state)
            .await
            .map_err(PriorCheckpointError::Store)
    }
}

impl<P: mnesis_store::AllPosition> PriorLogWorker<P> {
    /// Process a bounded `$all` batch. A new committed pending fact is
    /// immediately checked against the accepted head, and an accepted KEL
    /// fact wakes only its exact AID and sequence coordinate. A failed row
    /// leaves the cursor before that row so a retry can reprocess it. Reaching
    /// a positive row limit returns the processed count for the next poll.
    ///
    /// # Errors
    /// Returns store, malformed fact, quota or targeted re-drive failure.
    pub async fn poll<S: AtomicAppend<AllPosition = P>>(
        &mut self,
        store: &S,
        max_rows: usize,
    ) -> Result<usize, EscrowError<S::Error>> {
        let stream = store
            .read_all(self.cursor)
            .await
            .map_err(EscrowError::Read)?;
        futures::pin_mut!(stream);
        let mut processed = 0usize;
        while let Some((position, key, row)) = stream.try_next().await.map_err(EscrowError::Read)? {
            if processed >= max_rows {
                return if max_rows == 0 {
                    Err(EscrowError::ScanLimit)
                } else {
                    Ok(processed)
                };
            }
            if let Some(command_bytes) = key.as_bytes().strip_prefix(b"selo/pending/") {
                self.index
                    .observe(&key, &row)
                    .map_err(|error| match error {
                        PriorIndexError::Corrupt => EscrowError::Corrupt,
                        PriorIndexError::Capacity => EscrowError::ScanLimit,
                    })?;
                if row.event_type() == "selo.pending.prior" {
                    let bytes: [u8; 16] =
                        command_bytes.try_into().map_err(|_| EscrowError::Corrupt)?;
                    let command = CommandId::new(bytes);
                    let Some(Some((aid, _))) = self.index.observed.get(&command) else {
                        return Err(EscrowError::Corrupt);
                    };
                    if let Err(error) = redrive_prior(store, aid.clone(), command).await {
                        self.index.observed.remove(&command);
                        self.index.active = self
                            .index
                            .active
                            .checked_sub(1)
                            .ok_or(EscrowError::Corrupt)?;
                        return Err(error);
                    }
                }
            } else if let Some(aid_bytes) = key.as_bytes().strip_prefix(b"selo/kel/") {
                if row.schema_version() != 1 || row.event_type() != "selo.kel.accepted" {
                    return Err(EscrowError::Corrupt);
                }
                let aid =
                    Aid::new(std::str::from_utf8(aid_bytes).map_err(|_| EscrowError::Corrupt)?)
                        .map_err(|_| EscrowError::Corrupt)?;
                let (message, remainder) =
                    EventMessage::parse(row.payload()).map_err(|_| EscrowError::Corrupt)?;
                if !remainder.is_empty()
                    || identifier_qb64(message.event().prefix()) != aid.as_str()
                {
                    return Err(EscrowError::Corrupt);
                }
                let sn = message.event().sn().value();
                for command in self.index.waiting_for(&aid, sn) {
                    redrive_prior(store, aid.clone(), command).await?;
                }
            }
            self.cursor = Some(position);
            processed = processed.checked_add(1).ok_or(EscrowError::ScanLimit)?;
        }
        Ok(processed)
    }
}

/// Discover observed command IDs by bounded `$all` replay. The caller uses
/// `recover_request` on each ID; replay from a durable checkpoint or select a
/// sufficiently large bound for the complete startup scan. This does not
/// decide from notifications or mailbox state.
///
/// # Errors
/// Fails closed on store errors, malformed request facts and scan bounds.
pub async fn observed_request_ids<S: RawEventStore>(
    store: &S,
    max_rows: usize,
    max_requests: usize,
) -> Result<Vec<CommandId>, EscrowError<S::Error>> {
    let stream = store.read_all(None).await.map_err(EscrowError::Read)?;
    futures::pin_mut!(stream);
    let mut rows = 0usize;
    let mut seen = HashSet::new();
    let mut commands = Vec::new();
    while let Some((_, key, row)) = stream.try_next().await.map_err(EscrowError::Read)? {
        rows = rows.checked_add(1).ok_or(EscrowError::ScanLimit)?;
        if rows > max_rows {
            return Err(EscrowError::ScanLimit);
        }
        let Some(suffix) = key.as_bytes().strip_prefix(b"selo/request/") else {
            continue;
        };
        let bytes: [u8; 16] = suffix.try_into().map_err(|_| EscrowError::Corrupt)?;
        if row.version() != Version::INITIAL
            || row.schema_version() != 1
            || row.event_type() != "selo.request.observed"
        {
            return Err(EscrowError::Corrupt);
        }
        let command = CommandId::new(bytes);
        if !seen.insert(command) {
            return Err(EscrowError::Corrupt);
        }
        if commands.len() >= max_requests {
            return Err(EscrowError::ScanLimit);
        }
        commands.push(command);
    }
    Ok(commands)
}

/// Replay one committed request after a crash between request observation
/// and pending registration. The saved request provides the original AID,
/// candidate wire and intent, then the ordinary receive path reconciles the
/// command marker or records the missing-prior dependency.
///
/// # Errors
/// Returns typed store, request-integrity, acceptance or escrow failures.
pub async fn recover_request<S: AtomicAppend>(
    store: &S,
    command: CommandId,
) -> Result<EscrowOutcome<S::AllPosition>, EscrowError<S::Error>> {
    let aid = read_request_aid(store, command).await?;
    let (wire, intent) = load_request(store, &aid, command).await?;
    receive_or_park(store, aid, command, wire, intent).await
}

async fn read_request_aid<S: RawEventStore>(
    store: &S,
    command: CommandId,
) -> Result<Aid, EscrowError<S::Error>> {
    let stream = store
        .read_stream(&request_stream(command), Version::INITIAL)
        .await
        .map_err(EscrowError::Read)?;
    futures::pin_mut!(stream);
    let first = stream
        .try_next()
        .await
        .map_err(EscrowError::Read)?
        .ok_or(EscrowError::Corrupt)?;
    let second = stream.try_next().await.map_err(EscrowError::Read)?;
    if first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.request.observed"
        || second.is_some()
    {
        return Err(EscrowError::Corrupt);
    }
    let payload = first.payload();
    let delimiter = payload
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(EscrowError::Corrupt)?;
    let aid_text = std::str::from_utf8(&payload[..delimiter]).map_err(|_| EscrowError::Corrupt)?;
    Aid::new(aid_text).map_err(|_| EscrowError::Corrupt)
}

/// Retain a candidate and park only a missing-prior KEL verdict. Other
/// rejection classes keep their typed A21 error. The initial request write
/// atomically retains the raw wire and intent before this decision.
///
/// # Errors
/// Returns typed acceptance, store and persisted-data failures.
pub async fn receive_or_park<S: AtomicAppend>(
    store: &S,
    aid: Aid,
    command: CommandId,
    wire: Vec<u8>,
    intent: Vec<u8>,
) -> Result<EscrowOutcome<S::AllPosition>, EscrowError<S::Error>> {
    match accept_candidate(store, aid.clone(), command, wire, intent).await {
        Ok(outcome) => Ok(EscrowOutcome::Accepted(outcome)),
        Err(ReceiveError::Decision(error)) => {
            if let Disposition::Awaiting(EvidenceKind::PriorEvents { expected_sn }) =
                error.disposition()
            {
                park_prior(store, &aid, command, expected_sn).await?;
                Ok(EscrowOutcome::Parked { expected_sn })
            } else {
                Err(EscrowError::Receive(ReceiveError::Decision(error)))
            }
        }
        Err(error) => Err(EscrowError::Receive(error)),
    }
}

/// Re-drive one recorded missing-prior command after its exact AID's
/// accepted KEL has advanced. The saved request supplies the original intent;
/// the worker never invents a new command ID or substitutes candidate bytes.
///
/// # Errors
/// Returns typed store, accepted-KEL, request-integrity and append failures.
pub async fn redrive_prior<S: AtomicAppend>(
    store: &S,
    aid: Aid,
    command: CommandId,
) -> Result<RedriveOutcome<S::AllPosition>, EscrowError<S::Error>> {
    let expected_sn = match read_pending(store, &aid, command).await? {
        Pending::Missing => return Err(EscrowError::MissingPending),
        Pending::Closed(kind) => {
            verify_closed(store, &aid, command, kind).await?;
            return Ok(RedriveOutcome::AlreadyResolved);
        }
        Pending::Prior(expected_sn) => expected_sn,
    };
    let root = load_kel(store, aid.clone()).await?;
    let ready = match root.state() {
        KelState::Empty => false,
        KelState::Live(snapshot) => snapshot.view().sn().value() >= expected_sn,
        KelState::Corrupt => return Err(EscrowError::Corrupt),
    };
    if !ready {
        return Ok(RedriveOutcome::StillWaiting);
    }
    let (wire, intent) = load_request(store, &aid, command).await?;
    match accept_candidate(store, aid.clone(), command, wire, intent).await {
        Ok(outcome) => {
            close_pending(store, &aid, command, "selo.pending.resolved").await?;
            Ok(RedriveOutcome::Accepted(outcome))
        }
        Err(ReceiveError::Decision(error)) => {
            if matches!(error.disposition(), Disposition::Awaiting(_)) {
                Err(EscrowError::UnsupportedEvidence(error))
            } else {
                close_pending(store, &aid, command, "selo.pending.rejected").await?;
                Ok(RedriveOutcome::Rejected(error))
            }
        }
        Err(error) => Err(EscrowError::Receive(error)),
    }
}

async fn verify_closed<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    kind: PendingClose,
) -> Result<(), EscrowError<S::Error>> {
    let (wire, intent) = load_request(store, aid, command).await?;
    let (message, remainder) = EventMessage::parse(&wire).map_err(|_| EscrowError::Corrupt)?;
    if !remainder.is_empty() {
        return Err(EscrowError::Corrupt);
    }
    let marker = reconcile_wire(store, aid, command, message.event().said(), &wire, &intent)
        .await
        .map_err(EscrowError::Read)?;
    match (kind, marker) {
        (PendingClose::Resolved, CommandResolution::Matches)
        | (PendingClose::Rejected, CommandResolution::Missing) => Ok(()),
        _ => Err(EscrowError::Corrupt),
    }
}

async fn park_prior<S: AtomicAppend>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    expected_sn: u128,
) -> Result<(), EscrowError<S::Error>> {
    let mut payload = Vec::with_capacity(aid.as_ref().len() + 17);
    payload.extend_from_slice(aid.as_ref());
    payload.push(0);
    payload.extend_from_slice(&expected_sn.to_be_bytes());
    let envelope = pending_envelope(Version::INITIAL)
        .event_type("selo.pending.prior")
        .payload(Bytes::from(payload))
        .build()
        .map_err(|_| EscrowError::Corrupt)?;
    let write = PlannedAppend {
        target: pending_stream(command),
        expected_version: None,
        head: envelope,
        tail: Vec::new(),
    };
    match store.atomic_append_many(&[write]).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(EscrowError::Corrupt),
        Err(error) => match read_pending(store, aid, command).await {
            Err(EscrowError::Read(read)) => Err(EscrowError::ReconcileRead {
                append: error,
                read,
            }),
            Err(_) => Err(EscrowError::ReconcileCorrupt { append: error }),
            Ok(Pending::Prior(saved)) if saved == expected_sn => Ok(()),
            Ok(Pending::Missing) if matches!(error, AtomicAppendError::Store(_)) => {
                Err(EscrowError::AmbiguousAppend(error))
            }
            Ok(Pending::Missing) => Err(EscrowError::Append(error)),
            Ok(Pending::Prior(_) | Pending::Closed(_)) => Err(EscrowError::Corrupt),
        },
    }
}

async fn read_pending<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
) -> Result<Pending, EscrowError<S::Error>> {
    let stream = store
        .read_stream(&pending_stream(command), Version::INITIAL)
        .await
        .map_err(EscrowError::Read)?;
    futures::pin_mut!(stream);
    let Some(first) = stream.try_next().await.map_err(EscrowError::Read)? else {
        return Ok(Pending::Missing);
    };
    let second = stream.try_next().await.map_err(EscrowError::Read)?;
    let third = stream.try_next().await.map_err(EscrowError::Read)?;
    let mut prefix = aid.as_ref().to_vec();
    prefix.push(0);
    let payload = first.payload();
    if first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.pending.prior"
        || payload.len() != prefix.len() + 16
        || !payload.starts_with(&prefix)
        || third.is_some()
    {
        return Err(EscrowError::Corrupt);
    }
    let sn: [u8; 16] = payload[prefix.len()..]
        .try_into()
        .map_err(|_| EscrowError::Corrupt)?;
    match second {
        None => Ok(Pending::Prior(u128::from_be_bytes(sn))),
        Some(second)
            if second.version() == mnesis::version!(2)
                && second.schema_version() == 1
                && second.payload() == prefix =>
        {
            match second.event_type() {
                "selo.pending.resolved" => Ok(Pending::Closed(PendingClose::Resolved)),
                "selo.pending.rejected" => Ok(Pending::Closed(PendingClose::Rejected)),
                _ => Err(EscrowError::Corrupt),
            }
        }
        Some(_) => Err(EscrowError::Corrupt),
    }
}

async fn close_pending<S: AtomicAppend>(
    store: &S,
    aid: &Aid,
    command: CommandId,
    event_type: &'static str,
) -> Result<(), EscrowError<S::Error>> {
    let mut payload = aid.as_ref().to_vec();
    payload.push(0);
    let envelope = pending_envelope(mnesis::version!(2))
        .event_type(event_type)
        .payload(Bytes::from(payload))
        .build()
        .map_err(|_| EscrowError::Corrupt)?;
    let write = PlannedAppend {
        target: pending_stream(command),
        expected_version: Some(Version::INITIAL),
        head: envelope,
        tail: Vec::new(),
    };
    let expected = if event_type == "selo.pending.resolved" {
        PendingClose::Resolved
    } else {
        PendingClose::Rejected
    };
    match store.atomic_append_many(&[write]).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(EscrowError::Corrupt),
        Err(error) => match read_pending(store, aid, command).await {
            Err(EscrowError::Read(read)) => Err(EscrowError::ReconcileRead {
                append: error,
                read,
            }),
            Err(_) => Err(EscrowError::ReconcileCorrupt { append: error }),
            Ok(Pending::Closed(actual)) if actual == expected => Ok(()),
            Ok(Pending::Closed(_) | Pending::Missing) => Err(EscrowError::Corrupt),
            Ok(Pending::Prior(_)) if matches!(error, AtomicAppendError::Store(_)) => {
                Err(EscrowError::AmbiguousAppend(error))
            }
            Ok(Pending::Prior(_)) => Err(EscrowError::Append(error)),
        },
    }
}

async fn load_request<S: RawEventStore>(
    store: &S,
    aid: &Aid,
    command: CommandId,
) -> Result<(Vec<u8>, Vec<u8>), EscrowError<S::Error>> {
    let candidate = store
        .read_stream(&candidate_stream(aid, command), Version::INITIAL)
        .await
        .map_err(EscrowError::Read)?;
    futures::pin_mut!(candidate);
    let first = candidate
        .try_next()
        .await
        .map_err(EscrowError::Read)?
        .ok_or(EscrowError::Corrupt)?;
    let extra = candidate.try_next().await.map_err(EscrowError::Read)?;
    if extra.is_some()
        || first.version() != Version::INITIAL
        || first.schema_version() != 1
        || first.event_type() != "selo.candidate.observed"
    {
        return Err(EscrowError::Corrupt);
    }
    let wire = first.payload().to_vec();
    let request = store
        .read_stream(&request_stream(command), Version::INITIAL)
        .await
        .map_err(EscrowError::Read)?;
    futures::pin_mut!(request);
    let saved = request
        .try_next()
        .await
        .map_err(EscrowError::Read)?
        .ok_or(EscrowError::Corrupt)?;
    let extra = request.try_next().await.map_err(EscrowError::Read)?;
    let prefix = request_claim(aid, &wire, &[]);
    if extra.is_some()
        || saved.version() != Version::INITIAL
        || saved.schema_version() != 1
        || saved.event_type() != "selo.request.observed"
        || !saved.payload().starts_with(&prefix)
    {
        return Err(EscrowError::Corrupt);
    }
    Ok((wire, saved.payload()[prefix.len()..].to_vec()))
}
