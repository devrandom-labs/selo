//! The worker that runs grant operations beside each other and answers each caller.

use std::collections::BTreeMap;
use std::convert::Infallible;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::prelude::{Answer, CallReply, MailAddr};
use selo_bombay::{
    ApproveDeviceFlowRpcRequest, BurnChallengeRpcRequest, BurnDpopJtiRpcRequest,
    ConsumeParRpcRequest, IssueAuthCodeRpcRequest, OAuthGrantRpcRefusal, PollDeviceFlowRpcRequest,
    PutVleiPresentationRpcRequest, RedeemAuthCodeRpcRequest, StageDeviceFlowRpcRequest,
    StageParRpcRequest, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};
use selo_core::{ControllerAid, EventSaid};

/// Answer to every grant call that only records something.
pub type OAuthGrantRecordAnswer = Result<(), OAuthGrantRpcRefusal>;

/// Answer to [`OAuthGrantIngress::consume_par`](crate::OAuthGrantIngress::consume_par).
pub type ParConsumptionAnswer = Result<StoredParRequest, OAuthGrantRpcRefusal>;

/// Answer to
/// [`OAuthGrantIngress::redeem_auth_code`](crate::OAuthGrantIngress::redeem_auth_code).
pub type AuthCodeRedemptionAnswer = Result<StoredAuthCodeGrant, OAuthGrantRpcRefusal>;

/// Answer to
/// [`OAuthGrantIngress::poll_device_flow`](crate::OAuthGrantIngress::poll_device_flow).
pub type DeviceFlowPollAnswer = Result<StoredDeviceFlowState, OAuthGrantRpcRefusal>;

/// Answer to [`OAuthGrantIngress::read_vlei_presentation`](crate::OAuthGrantIngress::read_vlei_presentation).
pub type VleiPresentationAnswer = Result<Option<StoredVleiPresentation>, OAuthGrantRpcRefusal>;

/// Answer to [`OAuthGrantIngress::list_active_vlei_presentations`](crate::OAuthGrantIngress::list_active_vlei_presentations).
pub type VleiPresentationListAnswer = Result<Vec<StoredVleiPresentation>, OAuthGrantRpcRefusal>;

/// A grant call that records something and has nothing to give back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OAuthGrantWrite {
    /// Hold a pushed authorization request.
    StagePar(Box<StageParRpcRequest>),
    /// Hold an authorization code grant.
    IssueAuthCode(Box<IssueAuthCodeRpcRequest>),
    /// Mark a challenge used.
    BurnChallenge(BurnChallengeRpcRequest),
    /// Mark a `DPoP` proof identifier used.
    BurnDpopJti(BurnDpopJtiRpcRequest),
    /// Hold a device authorization.
    StageDeviceFlow(Box<StageDeviceFlowRpcRequest>),
    /// Record an approved device authorization.
    ApproveDeviceFlow(Box<ApproveDeviceFlowRpcRequest>),
    /// Record a refused device authorization.
    DenyDeviceFlow {
        /// Code the end user typed.
        user_code: String,
    },
    /// Remember a vLEI presentation.
    PutVleiPresentation(Box<PutVleiPresentationRpcRequest>),
}

/// Which grant operation [`OAuthGrantWorker`] starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OAuthGrantOperationKind {
    /// Record something.
    Record(OAuthGrantWrite),
    /// Take a pushed authorization request.
    ConsumePar(ConsumeParRpcRequest),
    /// Redeem an authorization code.
    RedeemAuthCode(Box<RedeemAuthCodeRpcRequest>),
    /// Ask for the outcome of a device authorization.
    PollDeviceFlow(Box<PollDeviceFlowRpcRequest>),
    /// Read one vLEI presentation.
    ReadVleiPresentation(EventSaid),
    /// Read a holder's vLEI presentations.
    ListVleiPresentations(ControllerAid),
}

impl OAuthGrantOperationKind {
    /// The outcome that refuses this operation with `refusal`.
    #[must_use]
    pub const fn refused(&self, refusal: OAuthGrantRpcRefusal) -> OAuthGrantOutcome {
        match self {
            Self::Record(_) => OAuthGrantOutcome::Recorded(Err(refusal)),
            Self::ConsumePar(_) => OAuthGrantOutcome::ParConsumed(Err(refusal)),
            Self::RedeemAuthCode(_) => OAuthGrantOutcome::AuthCodeRedeemed(Err(refusal)),
            Self::PollDeviceFlow(_) => OAuthGrantOutcome::DeviceFlowPolled(Err(refusal)),
            Self::ReadVleiPresentation(_) => OAuthGrantOutcome::VleiPresentationRead(Err(refusal)),
            Self::ListVleiPresentations(_) => {
                OAuthGrantOutcome::VleiPresentationsListed(Err(refusal))
            }
        }
    }
}

/// Distinguishes one in-flight grant operation from the others held by [`OAuthGrantWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OAuthGrantTicket(u64);

impl OAuthGrantTicket {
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

/// One ticketed grant operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OAuthGrantOperation {
    /// Identifies the awaiting caller.
    pub ticket: OAuthGrantTicket,
    /// The operation to run.
    pub kind: OAuthGrantOperationKind,
}

/// Wire-ready answer produced when an [`OAuthGrantOperation`] settles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OAuthGrantOutcome {
    /// Outcome of [`OAuthGrantOperationKind::Record`].
    Recorded(OAuthGrantRecordAnswer),
    /// Outcome of [`OAuthGrantOperationKind::ConsumePar`].
    ParConsumed(ParConsumptionAnswer),
    /// Outcome of [`OAuthGrantOperationKind::RedeemAuthCode`].
    AuthCodeRedeemed(AuthCodeRedemptionAnswer),
    /// Outcome of [`OAuthGrantOperationKind::PollDeviceFlow`].
    DeviceFlowPolled(DeviceFlowPollAnswer),
    /// Outcome of [`OAuthGrantOperationKind::ReadVleiPresentation`].
    VleiPresentationRead(VleiPresentationAnswer),
    /// Outcome of [`OAuthGrantOperationKind::ListVleiPresentations`].
    VleiPresentationsListed(VleiPresentationListAnswer),
}

/// A settled [`OAuthGrantOperation`] paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OAuthGrantSettlement {
    /// Identifies the awaiting caller.
    pub ticket: OAuthGrantTicket,
    /// Wire-ready answer for that caller.
    pub outcome: OAuthGrantOutcome,
}

impl OwnedItem for OAuthGrantOperation {
    type Accepted = OAuthGrantSettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// One grant call forwarded from [`OAuthGrantIngress`](crate::OAuthGrantIngress) to
/// [`OAuthGrantWorker`].
#[derive(Debug)]
pub enum OAuthGrantCommand {
    /// Record something.
    Record {
        /// What to record.
        write: OAuthGrantWrite,
        /// Answers the gateway.
        reply: CallReply<OAuthGrantRecordAnswer>,
    },
    /// Take a pushed authorization request.
    ConsumePar {
        /// Which request, and for whom.
        request: ConsumeParRpcRequest,
        /// Answers the gateway.
        reply: CallReply<ParConsumptionAnswer>,
    },
    /// Redeem an authorization code.
    RedeemAuthCode {
        /// The redemption.
        request: Box<RedeemAuthCodeRpcRequest>,
        /// Answers the gateway.
        reply: CallReply<AuthCodeRedemptionAnswer>,
    },
    /// Ask for the outcome of a device authorization.
    PollDeviceFlow {
        /// The poll.
        request: Box<PollDeviceFlowRpcRequest>,
        /// Answers the gateway.
        reply: CallReply<DeviceFlowPollAnswer>,
    },
    /// Read one vLEI presentation.
    ReadVleiPresentation {
        /// SAID of the presentation.
        presentation_said: EventSaid,
        /// Answers the gateway.
        reply: CallReply<VleiPresentationAnswer>,
    },
    /// Read a holder's vLEI presentations.
    ListVleiPresentations {
        /// Controller that presented them.
        holder_aid: ControllerAid,
        /// Answers the gateway.
        reply: CallReply<VleiPresentationListAnswer>,
    },
}

#[derive(Debug)]
enum PendingGrantReply {
    Record(CallReply<OAuthGrantRecordAnswer>),
    ConsumePar(CallReply<ParConsumptionAnswer>),
    RedeemAuthCode(CallReply<AuthCodeRedemptionAnswer>),
    PollDeviceFlow(CallReply<DeviceFlowPollAnswer>),
    ReadVleiPresentation(CallReply<VleiPresentationAnswer>),
    ListVleiPresentations(CallReply<VleiPresentationListAnswer>),
}

impl PendingGrantReply {
    fn refuse_unavailable(self) -> Answer {
        let refusal = OAuthGrantRpcRefusal::Unavailable;
        match self {
            Self::Record(reply) => reply.respond(Err(refusal)),
            Self::ConsumePar(reply) => reply.respond(Err(refusal)),
            Self::RedeemAuthCode(reply) => reply.respond(Err(refusal)),
            Self::PollDeviceFlow(reply) => reply.respond(Err(refusal)),
            Self::ReadVleiPresentation(reply) => reply.respond(Err(refusal)),
            Self::ListVleiPresentations(reply) => reply.respond(Err(refusal)),
        }
    }

    fn settle(self, outcome: OAuthGrantOutcome) -> Answer {
        match (self, outcome) {
            (Self::Record(reply), OAuthGrantOutcome::Recorded(answer)) => reply.respond(answer),
            (Self::ConsumePar(reply), OAuthGrantOutcome::ParConsumed(answer)) => {
                reply.respond(answer)
            }
            (Self::RedeemAuthCode(reply), OAuthGrantOutcome::AuthCodeRedeemed(answer)) => {
                reply.respond(answer)
            }
            (Self::PollDeviceFlow(reply), OAuthGrantOutcome::DeviceFlowPolled(answer)) => {
                reply.respond(answer)
            }
            (
                Self::ReadVleiPresentation(reply),
                OAuthGrantOutcome::VleiPresentationRead(answer),
            ) => reply.respond(answer),
            (
                Self::ListVleiPresentations(reply),
                OAuthGrantOutcome::VleiPresentationsListed(answer),
            ) => reply.respond(answer),
            // A backend answers in the shape it was asked in; any other shape fails closed.
            (pending, _) => pending.refuse_unavailable(),
        }
    }
}

#[derive(Debug)]
struct GrantTicketCounter {
    next: Option<OAuthGrantTicket>,
}

impl GrantTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(OAuthGrantTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<OAuthGrantTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(OAuthGrantTicket::new);
        Some(issued)
    }
}

type GrantSettled = Outcome<OAuthGrantOperation, Infallible>;
type GrantWorkerEvent = EventLayer<GrantSettled, User<MailAddr, OAuthGrantCommand>>;

/// Runs bounded concurrent grant operations for
/// [`OAuthGrantIngress`](crate::OAuthGrantIngress).
#[derive(Debug)]
pub struct OAuthGrantWorker {
    in_flight: MailboxCapacity,
    tickets: GrantTicketCounter,
    awaiting: BTreeMap<OAuthGrantTicket, PendingGrantReply>,
}

impl OAuthGrantWorker {
    /// A worker running at most `in_flight` concurrent grant operations.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: GrantTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, command: OAuthGrantCommand) -> Result<OAuthGrantOperation, Answer> {
        let (kind, pending) = match command {
            OAuthGrantCommand::Record { write, reply } => (
                OAuthGrantOperationKind::Record(write),
                PendingGrantReply::Record(reply),
            ),
            OAuthGrantCommand::ConsumePar { request, reply } => (
                OAuthGrantOperationKind::ConsumePar(request),
                PendingGrantReply::ConsumePar(reply),
            ),
            OAuthGrantCommand::RedeemAuthCode { request, reply } => (
                OAuthGrantOperationKind::RedeemAuthCode(request),
                PendingGrantReply::RedeemAuthCode(reply),
            ),
            OAuthGrantCommand::PollDeviceFlow { request, reply } => (
                OAuthGrantOperationKind::PollDeviceFlow(request),
                PendingGrantReply::PollDeviceFlow(reply),
            ),
            OAuthGrantCommand::ReadVleiPresentation {
                presentation_said,
                reply,
            } => (
                OAuthGrantOperationKind::ReadVleiPresentation(presentation_said),
                PendingGrantReply::ReadVleiPresentation(reply),
            ),
            OAuthGrantCommand::ListVleiPresentations { holder_aid, reply } => (
                OAuthGrantOperationKind::ListVleiPresentations(holder_aid),
                PendingGrantReply::ListVleiPresentations(reply),
            ),
        };
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(pending.refuse_unavailable());
        };
        drop(self.awaiting.insert(ticket, pending));
        Ok(OAuthGrantOperation { ticket, kind })
    }

    fn answer(&mut self, settled: GrantSettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|pending| pending.settle(settlement.outcome))
    }
}

impl BehaviorBase for OAuthGrantWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for OAuthGrantWorker {
    type Protocol = MessageProtocol<MailAddr, OAuthGrantCommand>;
    type Event = GrantWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<OAuthGrantOperation, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: GrantWorkerEvent) -> BehaviorActed<Self> {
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
