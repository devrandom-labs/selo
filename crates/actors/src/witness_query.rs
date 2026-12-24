//! Read-only KEL range queries (`WitnessIngress::query_kel_range`) and live witness
//! key-state lookup for registrar verification.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::prelude::{Answer, CallReply, MailAddr};
use cesr::crypto::verify as verify_signature;
use keri::{WitnessIndex, Witnessing};
use keri_codec::ReceiptMessage;
use keri_events::{BasicPrefix, Toad};
use selo_bombay::{
    FrameBatch, KelRange, KelRangeQuery, MAX_FRAME_BATCH_BYTES, MAX_FRAME_BATCH_ITEMS,
    RangeCompleteness, WitnessRefusal,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{DEFAULT_MAX_STREAM_FRAMES, VerificationPolicy, VerifiedKel, Verifier};

use crate::backend_call::asked;
use crate::kel_commit_gate::ReadKelLog;
use crate::kel_entity::{CommittedKelRecord, KelAggregateState, KelLogHealth, parse_key_event};
use crate::receipt_store::{
    ReadReceipt, ReadReceiptRange, ReceiptCoordinate, ReceiptLookup, ReceiptRange,
};
use crate::registrar::{ResolveControllerKeyState, ResolvedControllerState};
use crate::store_fault::StoreFault;

/// Wire-ready answer to [`crate::WitnessIngress::query_kel_range`].
pub type KelRangeAnswer = Result<KelRange, WitnessRefusal>;

/// Distinguishes one in-flight KEL range query held by [`WitnessQueryWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct QueryTicket(u64);

impl QueryTicket {
    /// The ticket numbered `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The ticket's number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// Ticketed read-only query for a bounded contiguous range of committed key events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryKelRange {
    /// Identifies the awaiting caller.
    pub ticket: QueryTicket,
    /// Subject, starting sequence number, and maximum event count.
    pub query: KelRangeQuery,
}

/// Settled KEL range query paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KelRangeSettlement {
    /// Identifies the awaiting caller.
    pub ticket: QueryTicket,
    /// Wire-ready range or refusal.
    pub answer: KelRangeAnswer,
}

impl OwnedItem for QueryKelRange {
    type Accepted = KelRangeSettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// Serves bounded read-only [`KelRange`] pages from a [`ReadKelLog`] backend.
#[derive(Clone, Debug)]
pub struct WitnessKelQuery<Reader> {
    reader: Reader,
}

impl<Reader> WitnessKelQuery<Reader> {
    /// Serve KEL range queries from `reader`.
    #[must_use]
    pub const fn new(reader: Reader) -> Self {
        Self { reader }
    }
}

impl<Reader> Service<QueryKelRange, Infallible> for WitnessKelQuery<Reader>
where
    Reader: Service<ReadKelLog, Infallible> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut service: Self,
        operation: QueryKelRange,
    ) -> Outcome<QueryKelRange, Infallible> {
        let ticket = operation.ticket;
        let query = operation.query;
        let answer = match asked(
            &mut service.reader,
            ReadKelLog {
                subject: query.subject.clone(),
            },
        )
        .await
        {
            Outcome::Completed(log) => paginate_committed_log(&log, &query),
            Outcome::Rejected { .. } => Err(WitnessRefusal::Unavailable),
            Outcome::Uncertain { reason, .. } => match reason {},
        };
        Outcome::Completed(KelRangeSettlement { ticket, answer })
    }
}

/// Marker distinguishing the committed-KEL range worker (`WitnessIngress::query_kel_range`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KelEventsScope;

/// Marker distinguishing the witness-receipt range worker (`WitnessIngress::query_receipt_range`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WitnessReceiptsScope;

/// Serves bounded read-only [`KelRange`] pages of witness-signed receipts from a
/// [`ReadReceiptRange`] backend.
#[derive(Clone, Debug)]
pub struct WitnessReceiptQuery<Receipts> {
    receipts: Receipts,
}

impl<Receipts> WitnessReceiptQuery<Receipts> {
    /// Serve witness receipt range queries from `receipts`.
    #[must_use]
    pub const fn new(receipts: Receipts) -> Self {
        Self { receipts }
    }
}

impl<Receipts> Service<QueryKelRange, Infallible> for WitnessReceiptQuery<Receipts>
where
    Receipts: Service<ReadReceiptRange, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut service: Self,
        operation: QueryKelRange,
    ) -> Outcome<QueryKelRange, Infallible> {
        let ticket = operation.ticket;
        let query = operation.query;
        let answer = match asked(
            &mut service.receipts,
            ReadReceiptRange {
                subject: query.subject.clone(),
                from_sn: query.from_sn,
                limit: query.limit,
            },
        )
        .await
        {
            Outcome::Completed(range) => paginate_receipt_range(&range, &query),
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                Err(WitnessRefusal::Unavailable)
            }
        };
        Outcome::Completed(KelRangeSettlement { ticket, answer })
    }
}

/// Build one wire-bounded [`KelRange`] page of signed witness receipts from `range`.
///
/// # Errors
/// Returns [`WitnessRefusal::Unavailable`] if a single receipt exceeds wire bounds or
/// sequence progression overflows.
pub fn paginate_receipt_range(range: &ReceiptRange, query: &KelRangeQuery) -> KelRangeAnswer {
    if range.receipts.is_empty() {
        let empty = FrameBatch::new(Vec::new()).map_err(|_bound| WitnessRefusal::Unavailable)?;
        return KelRange::new(empty, RangeCompleteness::Complete)
            .map_err(|_range| WitnessRefusal::Unavailable);
    }
    let max_items = usize::from(query.limit.get()).min(MAX_FRAME_BATCH_ITEMS);
    let mut frames = Vec::new();
    let mut bytes_used = 0_usize;
    let mut overflow_resume: Option<SequenceNo> = None;
    let mut last_packed_sn: Option<SequenceNo> = None;

    for recorded in &range.receipts {
        if frames.len() >= max_items {
            overflow_resume = Some(recorded.sn);
            break;
        }
        let frame_len = recorded.receipt.as_bytes().len();
        let Some(updated) = bytes_used.checked_add(frame_len) else {
            overflow_resume = Some(recorded.sn);
            break;
        };
        if updated > MAX_FRAME_BATCH_BYTES {
            overflow_resume = Some(recorded.sn);
            break;
        }
        bytes_used = updated;
        frames.push(recorded.receipt.clone());
        last_packed_sn = Some(recorded.sn);
    }
    if frames.is_empty() {
        return Err(WitnessRefusal::Unavailable);
    }

    let completeness = if let Some(resume_from) = overflow_resume {
        RangeCompleteness::More { resume_from }
    } else if range.receipts.len() >= usize::from(query.limit.get()) {
        let last_sn = last_packed_sn.ok_or(WitnessRefusal::Unavailable)?;
        let next_sn = last_sn
            .value()
            .checked_add(1)
            .ok_or(WitnessRefusal::Unavailable)?;
        RangeCompleteness::More {
            resume_from: SequenceNo::new(next_sn),
        }
    } else {
        RangeCompleteness::Complete
    };
    let batch = FrameBatch::new(frames).map_err(|_bound| WitnessRefusal::Unavailable)?;
    KelRange::new(batch, completeness).map_err(|_range| WitnessRefusal::Unavailable)
}

/// Build one wire-bounded [`KelRange`] page from `log` starting at `query.from_sn`.
///
/// # Errors
/// Returns [`WitnessRefusal::UnknownSubject`] if `log` holds no events, or
/// [`WitnessRefusal::Unavailable`] if `log` is corrupted or cannot form a valid bounded page.
pub fn paginate_committed_log(log: &KelAggregateState, query: &KelRangeQuery) -> KelRangeAnswer {
    if log.health() != KelLogHealth::Sound {
        return Err(WitnessRefusal::Unavailable);
    }
    if log.is_empty() {
        return Err(WitnessRefusal::UnknownSubject);
    }
    let start = usize::try_from(query.from_sn.value()).unwrap_or(usize::MAX);
    let records = log.records();
    if start >= records.len() {
        let empty = FrameBatch::new(Vec::new()).map_err(|_bound| WitnessRefusal::Unavailable)?;
        return KelRange::new(empty, RangeCompleteness::Complete)
            .map_err(|_range| WitnessRefusal::Unavailable);
    }
    let max_items = usize::from(query.limit.get()).min(MAX_FRAME_BATCH_ITEMS);
    let mut frames = Vec::new();
    let mut bytes_used = 0_usize;
    let mut next_index = start;
    for record in &records[start..] {
        if frames.len() >= max_items {
            break;
        }
        let frame_len = record.frame.as_bytes().len();
        let Some(updated) = bytes_used.checked_add(frame_len) else {
            break;
        };
        if updated > MAX_FRAME_BATCH_BYTES {
            break;
        }
        bytes_used = updated;
        frames.push(record.frame.clone());
        next_index = next_index
            .checked_add(1)
            .ok_or(WitnessRefusal::Unavailable)?;
    }
    if frames.is_empty() {
        return Err(WitnessRefusal::Unavailable);
    }
    let completeness = if next_index < records.len() {
        RangeCompleteness::More {
            resume_from: SequenceNo::new(next_index as u128),
        }
    } else {
        RangeCompleteness::Complete
    };
    let batch = FrameBatch::new(frames).map_err(|_bound| WitnessRefusal::Unavailable)?;
    KelRange::new(batch, completeness).map_err(|_range| WitnessRefusal::Unavailable)
}

/// Resolves controller key states directly from a single local witness's [`ReadKelLog`]
/// backend.
///
/// Intended for single-box personal Desktop hubs where Witness and Registrar share one
/// trust domain. Multi-witness cloud Registrars should plug in [`WitnessQuorumKeyStates`]
/// backed by a witness pool.
#[derive(Clone, Debug)]
pub struct KelReadKeyStates<Reader> {
    reader: Reader,
}

impl<Reader> KelReadKeyStates<Reader> {
    /// Read live controller key states from `reader`.
    #[must_use]
    pub const fn new(reader: Reader) -> Self {
        Self { reader }
    }
}

impl<Reader> Service<ResolveControllerKeyState, StoreFault> for KelReadKeyStates<Reader>
where
    Reader: Service<ReadKelLog, Infallible> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut service: Self,
        operation: ResolveControllerKeyState,
    ) -> Outcome<ResolveControllerKeyState, StoreFault> {
        let lookup = ReadKelLog {
            subject: operation.controller.clone(),
        };
        match asked(&mut service.reader, lookup).await {
            Outcome::Completed(log) if log.health() == KelLogHealth::Sound => {
                match log.last_establishment_key_state() {
                    Some(snapshot) => Outcome::Completed(ResolvedControllerState::clean(snapshot)),
                    None => Outcome::Rejected {
                        operation,
                        reason: StoreFault::new(io::Error::other("controller KEL not committed")),
                    },
                }
            }
            Outcome::Completed(_) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(io::Error::other("controller KEL corrupted")),
            },
            Outcome::Rejected { reason, .. } => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(reason),
            },
            Outcome::Uncertain { reason, .. } => match reason {},
        }
    }
}

/// One read-only KEL range query forwarded from [`crate::WitnessIngress`] to [`WitnessQueryWorker`].
#[derive(Debug)]
pub struct WitnessRangeRequest {
    /// Subject, starting sequence number, and limit.
    pub query: KelRangeQuery,
    /// Answers the caller.
    pub reply: CallReply<KelRangeAnswer>,
}

#[derive(Debug)]
struct QueryTicketCounter {
    next: Option<QueryTicket>,
}

impl QueryTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(QueryTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<QueryTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(QueryTicket::new);
        Some(issued)
    }
}

type QuerySettled = Outcome<QueryKelRange, Infallible>;
type WitnessQueryEvent = EventLayer<QuerySettled, User<MailAddr, WitnessRangeRequest>>;

/// One witness source queried by [`WitnessQuorumKeyStates`]: its hosted KEL reader and
/// companion receipt store holding the witness's signed receipts.
#[derive(Clone, Debug)]
pub struct WitnessQuorumMember<Reader, Receipts> {
    /// Reader of the witness's committed KEL records.
    pub log: Reader,
    /// Companion receipt store supplying this witness's signed receipts for committed events.
    pub receipts: Receipts,
}

/// Multi-witness quorum [`ResolveControllerKeyState`] resolver (`Sharp Edge #4`).
///
/// Queries every configured witness member for both its committed KEL records and its
/// stored receipts, pools matching receipts across the responding witnesses (so events
/// committed in the normal flow without pre-attached receipts still satisfy `toad`),
/// requires at least `min_quorum_witnesses` witnesses to yield a valid witness-receipted
/// KEL verified by [`selo_verify::Verifier`], selects the highest verified sequence number
/// across the pool (never allowing a lagging witness to pin stale pre-rotation keys), and
/// refuses fail-closed if two witnesses serve conflicting quorum-verified histories.
#[derive(Clone, Debug)]
pub struct WitnessQuorumKeyStates<Reader, Receipts> {
    witnesses: Vec<WitnessQuorumMember<Reader, Receipts>>,
    min_quorum_witnesses: NonZeroUsize,
}

impl<Reader, Receipts> WitnessQuorumKeyStates<Reader, Receipts> {
    /// Resolve controller key states across `witnesses`, requiring at least
    /// `min_quorum_witnesses` verified witness responses.
    #[must_use]
    pub const fn new(
        witnesses: Vec<WitnessQuorumMember<Reader, Receipts>>,
        min_quorum_witnesses: NonZeroUsize,
    ) -> Self {
        Self {
            witnesses,
            min_quorum_witnesses,
        }
    }
}

type PooledReceipts = BTreeMap<(SequenceNo, EventSaid), Vec<CesrFrame>>;

fn verified_single_governing_index(
    subject: &ControllerAid,
    record: &CommittedKelRecord,
    governing: &[BasicPrefix<'static>],
    receipt: &CesrFrame,
    policy: VerificationPolicy,
) -> Option<u32> {
    let (message, rest) =
        ReceiptMessage::parse_with_genus(receipt.as_bytes(), policy.frame_limits(), policy.genus())
            .ok()?;
    if !rest.is_empty()
        || !message.trans_receipts().is_empty()
        || message.wigs().len().checked_add(message.couples().len()) != Some(1)
    {
        return None;
    }
    let rct = message.receipt();
    if rct.prefix() != subject.as_identifier()
        || rct.sn().value() != record.sn.value()
        || rct.said() != record.event_said.as_said()
    {
        return None;
    }
    let event = parse_key_event(&record.frame).ok()?;
    let body = event.body();
    let witnessing = Witnessing::new(governing, Toad::from_wire(0));
    if let [wig] = message.wigs() {
        return witnessing.receipt(body, wig).ok().map(WitnessIndex::value);
    }
    if let [couple] = message.couples() {
        verify_signature(couple.receiptor().as_matter(), body, couple.signature()).ok()?;
        return witnessing
            .witness_index(couple.receiptor())
            .map(WitnessIndex::value);
    }
    None
}

fn append_verified_receipts(
    subject: &ControllerAid,
    record: &CommittedKelRecord,
    governing: &[BasicPrefix<'static>],
    candidates: &[CesrFrame],
    policy: VerificationPolicy,
    stream: &mut Vec<u8>,
) -> usize {
    let mut seen_indices = BTreeSet::new();
    let mut appended = 0_usize;
    for receipt in candidates {
        let Some(index) =
            verified_single_governing_index(subject, record, governing, receipt, policy)
        else {
            continue;
        };
        if seen_indices.insert(index) {
            stream.extend_from_slice(receipt.as_bytes());
            if let Some(next) = appended.checked_add(1) {
                appended = next;
            }
        }
    }
    appended
}

fn verify_quorum_kel(
    subject: &ControllerAid,
    log: &KelAggregateState,
    pooled_receipts: &PooledReceipts,
) -> Result<VerifiedKel, StoreFault> {
    if log.health() == KelLogHealth::Corrupted || log.is_empty() {
        return Err(StoreFault::new(io::Error::other(
            "witness returned empty or corrupted KEL",
        )));
    }
    let base_policy = VerificationPolicy::standard();
    let mut stream = Vec::new();
    let mut frame_count = 0_usize;
    for record in log.records() {
        stream.extend_from_slice(record.frame.as_bytes());
        frame_count = frame_count.checked_add(1).ok_or_else(|| {
            StoreFault::new(io::Error::other("quorum KEL stream frame count overflow"))
        })?;
        if let (Some(governing), Some(candidates)) = (
            log.governing_witnesses_at(record.sn),
            pooled_receipts.get(&(record.sn, record.event_said.clone())),
        ) {
            let added = append_verified_receipts(
                subject,
                record,
                governing,
                candidates,
                base_policy,
                &mut stream,
            );
            frame_count = frame_count.checked_add(added).ok_or_else(|| {
                StoreFault::new(io::Error::other("quorum KEL stream frame count overflow"))
            })?;
        }
    }
    let policy = base_policy.max_stream_frames(DEFAULT_MAX_STREAM_FRAMES.max(frame_count));
    Verifier::new(policy)
        .verify_kel_stream(&stream)
        .map_err(StoreFault::new)
}

fn histories_conflict(left: &VerifiedKel, right: &VerifiedKel) -> bool {
    let common_head = left.state().sn().value().min(right.state().sn().value());
    (0..=common_head).any(|sn| {
        left.event_at(sn)
            .map(selo_verify::VerifiedEvent::coordinate)
            != right
                .event_at(sn)
                .map(selo_verify::VerifiedEvent::coordinate)
    })
}

async fn collect_member_receipts<Receipts>(
    receipts: &mut Receipts,
    subject: &ControllerAid,
    log: &KelAggregateState,
    pooled: &mut PooledReceipts,
    last_fault: &mut Option<StoreFault>,
) where
    Receipts: Service<ReadReceipt, StoreFault>,
{
    for record in log.records() {
        let read = ReadReceipt {
            coordinate: ReceiptCoordinate {
                subject: subject.clone(),
                sn: record.sn,
                event_said: record.event_said.clone(),
            },
        };
        match asked(receipts, read).await {
            Outcome::Completed(ReceiptLookup::Present { receipt }) => {
                pooled
                    .entry((record.sn, record.event_said.clone()))
                    .or_default()
                    .push(receipt);
            }
            Outcome::Completed(
                ReceiptLookup::Absent | ReceiptLookup::OtherEventRecorded { .. },
            ) => {}
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                *last_fault = Some(reason);
            }
        }
    }
}

struct GatheredWitnessLogs {
    candidate_logs: Vec<KelAggregateState>,
    pooled_receipts: PooledReceipts,
    last_fault: Option<StoreFault>,
}

async fn gather_witness_logs<Reader, Receipts>(
    witnesses: &mut [WitnessQuorumMember<Reader, Receipts>],
    subject: &ControllerAid,
) -> GatheredWitnessLogs
where
    Reader: Service<ReadKelLog, Infallible>,
    Receipts: Service<ReadReceipt, StoreFault>,
{
    let mut candidate_logs = Vec::new();
    let mut pooled_receipts = PooledReceipts::new();
    let mut last_fault = None;

    for member in witnesses {
        match asked(
            &mut member.log,
            ReadKelLog {
                subject: subject.clone(),
            },
        )
        .await
        {
            Outcome::Completed(log) if log.health() == KelLogHealth::Sound && !log.is_empty() => {
                collect_member_receipts(
                    &mut member.receipts,
                    subject,
                    &log,
                    &mut pooled_receipts,
                    &mut last_fault,
                )
                .await;
                candidate_logs.push(log);
            }
            Outcome::Completed(_) => {
                last_fault = Some(StoreFault::new(io::Error::other(
                    "witness returned empty or corrupted KEL",
                )));
            }
            Outcome::Rejected { reason, .. } => {
                last_fault = Some(StoreFault::new(reason));
            }
            Outcome::Uncertain { reason, .. } => match reason {},
        }
    }
    GatheredWitnessLogs {
        candidate_logs,
        pooled_receipts,
        last_fault,
    }
}

impl<Reader, Receipts> Service<ResolveControllerKeyState, StoreFault>
    for WitnessQuorumKeyStates<Reader, Receipts>
where
    Reader: Service<ReadKelLog, Infallible> + Clone + 'static,
    Receipts: Service<ReadReceipt, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut resolver: Self,
        operation: ResolveControllerKeyState,
    ) -> Outcome<ResolveControllerKeyState, StoreFault> {
        let GatheredWitnessLogs {
            candidate_logs,
            pooled_receipts,
            last_fault: storage_fault,
        } = gather_witness_logs(&mut resolver.witnesses, &operation.controller).await;
        let mut verify_fault = None;
        let mut freshest: Option<VerifiedKel> = None;
        let mut verified_responses: usize = 0;

        for log in &candidate_logs {
            let verified = match verify_quorum_kel(&operation.controller, log, &pooled_receipts) {
                Ok(kel) => kel,
                Err(fault) => {
                    verify_fault = Some(fault);
                    continue;
                }
            };
            if let Some(best) = &freshest {
                if histories_conflict(best, &verified) {
                    return Outcome::Rejected {
                        operation,
                        reason: StoreFault::new(io::Error::other(
                            "conflicting quorum-verified KEL histories across witness pool",
                        )),
                    };
                }
                if verified.state().sn().value() > best.state().sn().value() {
                    freshest = Some(verified);
                }
            } else {
                freshest = Some(verified);
            }
            verified_responses = match verified_responses.checked_add(1) {
                Some(count) => count,
                None => {
                    return Outcome::Uncertain {
                        operation,
                        reason: StoreFault::new(io::Error::other("witness count overflow")),
                    };
                }
            };
        }

        let last_fault = storage_fault.or(verify_fault);
        if verified_responses < resolver.min_quorum_witnesses.get() {
            return Outcome::Uncertain {
                operation,
                reason: last_fault.unwrap_or_else(|| {
                    StoreFault::new(io::Error::other(
                        "fewer than minimum quorum witnesses returned a verified KEL",
                    ))
                }),
            };
        }

        match freshest {
            Some(kel) => Outcome::Completed(ResolvedControllerState::clean(
                kel.last_establishment_snapshot().clone(),
            )),
            None => Outcome::Uncertain {
                operation,
                reason: last_fault.unwrap_or_else(|| {
                    StoreFault::new(io::Error::other(
                        "no witness in pool returned a quorum-verified KEL",
                    ))
                }),
            },
        }
    }
}

/// Runs bounded concurrent read-only range queries for [`crate::WitnessIngress`],
/// scoped by `Scope` (`KelEventsScope` for KEL frames or `WitnessReceiptsScope` for receipts).
#[derive(Debug)]
pub struct WitnessQueryWorker<Scope = KelEventsScope> {
    in_flight: MailboxCapacity,
    tickets: QueryTicketCounter,
    awaiting: BTreeMap<QueryTicket, CallReply<KelRangeAnswer>>,
    _scope: PhantomData<fn() -> Scope>,
}

impl<Scope> WitnessQueryWorker<Scope> {
    /// A query worker running at most `in_flight` concurrent read-only range queries.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: QueryTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
            _scope: PhantomData,
        }
    }

    fn admit(&mut self, request: WitnessRangeRequest) -> Result<QueryKelRange, Answer> {
        let WitnessRangeRequest { query, reply } = request;
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(reply.respond(Err(WitnessRefusal::Unavailable)));
        };
        drop(self.awaiting.insert(ticket, reply));
        Ok(QueryKelRange { ticket, query })
    }

    fn answer(&mut self, settled: QuerySettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|reply| reply.respond(settlement.answer))
    }
}

impl<Scope> BehaviorBase for WitnessQueryWorker<Scope> {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl<Scope> Behavior for WitnessQueryWorker<Scope> {
    type Protocol = MessageProtocol<MailAddr, WitnessRangeRequest>;
    type Event = WitnessQueryEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<QueryKelRange, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: WitnessQueryEvent) -> BehaviorActed<Self> {
        let actions = Actions::cont();
        Ok(match event {
            EventLayer::Inner(User { message, .. }) => match self.admit(message) {
                Ok(operation) => actions.with_send(AsyncRequest::new(operation)),
                Err(refusal) => actions.with_send(refusal),
            },
            EventLayer::Owned(settled) => match self.answer(settled) {
                Some(answer) => actions.with_send(answer),
                None => actions,
            },
        })
    }
}
