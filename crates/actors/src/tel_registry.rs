//! Hub role actors serving transaction event log registries (`selo.tel`).
//!
//! [`TelRegistryIngress`] takes calls, [`TelRegistryWorker`] runs them beside each other, and
//! [`TelRegistryBackend`] commits to the aggregates of [`crate::TelRegistryEntity`],
//! [`crate::CredentialStatusEntity`] and [`crate::IssuerTelQuotaEntity`]. A hub vouches for
//! nothing on its own word: it commits only events sealed in the issuer's witnessed log, and
//! answers with the frames a reader checks itself.

mod backend;
mod reads;
mod recovery;

use std::collections::BTreeMap;
use std::convert::Infallible;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use selo_bombay::{
    TelCesrRange, TelCesrRangeQuery, TelCommittedRecord, TelFrameSubmission, TelRegistryRefusal,
    TelStatusAnswer, TelStatusQuery,
};
use selo_core::ControllerAid;
use selo_verify::VerifiedKel;

pub use self::backend::TelRegistryBackend;
use crate::store_fault::StoreFault;
use crate::witness_quorum::WitnessTailStatus;

/// Answer to [`TelRegistryIngress::submit_tel_frame`].
pub type TelSubmissionAnswer = Result<TelCommittedRecord, TelRegistryRefusal>;

/// Answer to [`TelRegistryIngress::query_tel_status`].
pub type TelStatusLookupAnswer = Result<TelStatusAnswer, TelRegistryRefusal>;

/// Answer to [`TelRegistryIngress::query_tel_cesr_range`].
pub type TelRangeAnswer = Result<TelCesrRange, TelRegistryRefusal>;

/// Look up an issuer's witness-verified key event log. The answer is `None` for an issuer
/// nobody has heard of.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveIssuerVerifiedKel {
    /// The issuer whose log is needed.
    pub issuer: ControllerAid,
}

impl OwnedItem for ResolveIssuerVerifiedKel {
    type Accepted = Option<ResolvedIssuerKel>;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// An issuer's verified key event log, and whether its witnesses hold a later event.
#[derive(Clone, Debug)]
pub struct ResolvedIssuerKel {
    /// The log at the longest fully witnessed prefix.
    pub verified: VerifiedKel,
    /// Whether an authenticated but under-witnessed event follows that prefix.
    pub tail_status: WitnessTailStatus,
}

/// Distinguishes one in-flight registry operation from the others held by
/// [`TelRegistryWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TelRegistryTicket(u64);

impl TelRegistryTicket {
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

/// Which registry operation [`TelRegistryWorker`] starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TelRegistryOperationKind {
    /// Commit a transaction event.
    Submit(Box<TelFrameSubmission>),
    /// Read a subject's latest status.
    QueryStatus(TelStatusQuery),
    /// Read a run of a registry's committed events.
    QueryRange(TelCesrRangeQuery),
}

impl TelRegistryOperationKind {
    /// The outcome that refuses this operation with `refusal`.
    #[must_use]
    pub fn refused(&self, refusal: TelRegistryRefusal) -> TelRegistryOutcome {
        match self {
            Self::Submit(_) => TelRegistryOutcome::Submitted(Box::new(Err(refusal))),
            Self::QueryStatus(_) => TelRegistryOutcome::StatusRead(Box::new(Err(refusal))),
            Self::QueryRange(_) => TelRegistryOutcome::RangeRead(Err(refusal)),
        }
    }
}

/// One ticketed registry operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelRegistryOperation {
    /// Identifies the awaiting caller.
    pub ticket: TelRegistryTicket,
    /// The operation to run.
    pub kind: TelRegistryOperationKind,
}

/// Wire-ready answer produced when a [`TelRegistryOperation`] settles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TelRegistryOutcome {
    /// Outcome of [`TelRegistryOperationKind::Submit`].
    Submitted(Box<TelSubmissionAnswer>),
    /// Outcome of [`TelRegistryOperationKind::QueryStatus`].
    StatusRead(Box<TelStatusLookupAnswer>),
    /// Outcome of [`TelRegistryOperationKind::QueryRange`].
    RangeRead(TelRangeAnswer),
}

/// A settled [`TelRegistryOperation`] paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelRegistrySettlement {
    /// Identifies the awaiting caller.
    pub ticket: TelRegistryTicket,
    /// Wire-ready answer for that caller.
    pub outcome: TelRegistryOutcome,
}

impl OwnedItem for TelRegistryOperation {
    type Accepted = TelRegistrySettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// One registry call forwarded from [`TelRegistryIngress`] to [`TelRegistryWorker`].
#[derive(Debug)]
pub enum TelRegistryCommand {
    /// Commit a transaction event.
    Submit {
        /// The event and the key event said to seal it.
        submission: Box<TelFrameSubmission>,
        /// Answers the issuer.
        reply: CallReply<TelSubmissionAnswer>,
    },
    /// Read a subject's latest status.
    QueryStatus {
        /// Whose status.
        query: TelStatusQuery,
        /// Answers the reader.
        reply: CallReply<TelStatusLookupAnswer>,
    },
    /// Read a run of a registry's committed events.
    QueryRange {
        /// Which events.
        query: TelCesrRangeQuery,
        /// Answers the reader.
        reply: CallReply<TelRangeAnswer>,
    },
}

#[derive(Debug)]
enum PendingTelReply {
    Submit(CallReply<TelSubmissionAnswer>),
    QueryStatus(CallReply<TelStatusLookupAnswer>),
    QueryRange(CallReply<TelRangeAnswer>),
}

impl PendingTelReply {
    fn refuse_unavailable(self) -> Answer {
        match self {
            Self::Submit(reply) => reply.respond(Err(TelRegistryRefusal::Unavailable)),
            Self::QueryStatus(reply) => reply.respond(Err(TelRegistryRefusal::Unavailable)),
            Self::QueryRange(reply) => reply.respond(Err(TelRegistryRefusal::Unavailable)),
        }
    }

    fn settle(self, outcome: TelRegistryOutcome) -> Answer {
        match (self, outcome) {
            (Self::Submit(reply), TelRegistryOutcome::Submitted(answer)) => reply.respond(*answer),
            (Self::QueryStatus(reply), TelRegistryOutcome::StatusRead(answer)) => {
                reply.respond(*answer)
            }
            (Self::QueryRange(reply), TelRegistryOutcome::RangeRead(answer)) => {
                reply.respond(answer)
            }
            // A backend answers in the shape it was asked in; any other shape fails closed.
            (pending, _) => pending.refuse_unavailable(),
        }
    }
}

#[derive(Debug)]
struct TelTicketCounter {
    next: Option<TelRegistryTicket>,
}

impl TelTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(TelRegistryTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<TelRegistryTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(TelRegistryTicket::new);
        Some(issued)
    }
}

type TelSettled = Outcome<TelRegistryOperation, Infallible>;
type TelWorkerEvent = EventLayer<TelSettled, User<MailAddr, TelRegistryCommand>>;

/// Runs bounded concurrent registry operations for [`TelRegistryIngress`].
#[derive(Debug)]
pub struct TelRegistryWorker {
    in_flight: MailboxCapacity,
    tickets: TelTicketCounter,
    awaiting: BTreeMap<TelRegistryTicket, PendingTelReply>,
}

impl TelRegistryWorker {
    /// A worker running at most `in_flight` concurrent registry operations.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: TelTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, command: TelRegistryCommand) -> Result<TelRegistryOperation, Answer> {
        let (kind, pending) = match command {
            TelRegistryCommand::Submit { submission, reply } => (
                TelRegistryOperationKind::Submit(submission),
                PendingTelReply::Submit(reply),
            ),
            TelRegistryCommand::QueryStatus { query, reply } => (
                TelRegistryOperationKind::QueryStatus(query),
                PendingTelReply::QueryStatus(reply),
            ),
            TelRegistryCommand::QueryRange { query, reply } => (
                TelRegistryOperationKind::QueryRange(query),
                PendingTelReply::QueryRange(reply),
            ),
        };
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(pending.refuse_unavailable());
        };
        drop(self.awaiting.insert(ticket, pending));
        Ok(TelRegistryOperation { ticket, kind })
    }

    fn answer(&mut self, settled: TelSettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|pending| pending.settle(settlement.outcome))
    }
}

impl BehaviorBase for TelRegistryWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for TelRegistryWorker {
    type Protocol = MessageProtocol<MailAddr, TelRegistryCommand>;
    type Event = TelWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<TelRegistryOperation, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: TelWorkerEvent) -> BehaviorActed<Self> {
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

/// Remote ingress actor serving `selo.tel` over `wire = "binary"`.
#[derive(Clone, Debug)]
pub struct TelRegistryIngress {
    worker: ActorRef<StopOnShutdown<TelRegistryWorker>>,
}

impl TelRegistryIngress {
    /// Construct a registry ingress backed by `worker`.
    #[must_use]
    pub const fn new(worker: ActorRef<StopOnShutdown<TelRegistryWorker>>) -> Self {
        Self { worker }
    }
}

#[bombay::actor(remote = "selo.tel", wire = "binary")]
impl TelRegistryIngress {
    /// Commit one transaction event sealed in its issuer's key event log.
    pub fn submit_tel_frame(
        &mut self,
        submission: TelFrameSubmission,
        reply: ReplyHandle<TelSubmissionAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            TelRegistryCommand::Submit {
                submission: Box::new(submission),
                reply,
            }
        })
    }

    /// Read-only lookup of a subject's latest status, with the frames that prove it.
    pub fn query_tel_status(
        &self,
        query: TelStatusQuery,
        reply: ReplyHandle<TelStatusLookupAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            TelRegistryCommand::QueryStatus { query, reply }
        })
    }

    /// Read-only run of a registry's committed events, in stream order.
    pub fn query_tel_cesr_range(
        &self,
        query: TelCesrRangeQuery,
        reply: ReplyHandle<TelRangeAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            TelRegistryCommand::QueryRange { query, reply }
        })
    }
}
