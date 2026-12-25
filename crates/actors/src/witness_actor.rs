//! The actor that witnesses submitted key events, one operation per event.
//!
//! Each submission is handed to the witness's backends as one
//! [`WitnessKelEvent`] and runs beside the others, so a slow event holds no other event up.
//! The actor keeps who to answer under the submission's ticket and, when the operation
//! settles, tells that submitter what became of its event.

use std::collections::BTreeMap;

use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::{Answer, CallReply, MailAddr, MailboxCapacity};
use selo_bombay::{WitnessAck, WitnessRefusal};
use selo_core::{CesrFrame, HIGH_ASSURANCE_MAX_FRAME_BYTES};

use crate::kel_entity::parse_key_event;
use crate::store_instant::StoreInstant;
use crate::witness_receipting::{
    WitnessKelEvent, WitnessTicket, WitnessedKelEvent, WitnessingUncertainty,
};

/// What a submitter is told became of its event.
pub type WitnessAnswer = Result<WitnessAck, WitnessRefusal>;

/// One key event submitted to the witness.
#[derive(Debug)]
pub struct WitnessSubmission {
    /// The event with its controller signatures and any witness receipts.
    pub frame: CesrFrame,
    /// When the event was submitted.
    pub received_at: StoreInstant,
    /// Answers the submitter.
    pub reply: CallReply<WitnessAnswer>,
}

type Witnessed = Outcome<WitnessKelEvent, WitnessingUncertainty>;

type WitnessEvent = EventLayer<Witnessed, User<MailAddr, WitnessSubmission>>;

/// Numbers submissions, each number once, and holds the largest event body a number is given to.
#[derive(Debug)]
struct TicketSequence {
    next: Option<WitnessTicket>,
    max_signable_body_bytes: usize,
}

impl TicketSequence {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(WitnessTicket::new(first)),
            max_signable_body_bytes: HIGH_ASSURANCE_MAX_FRAME_BYTES,
        }
    }

    /// Whether the event body signed in `frame` is within the limit.
    fn admits_body_of(&self, frame: &CesrFrame) -> bool {
        // The body lies within its frame, so only a frame past the limit has to be parsed.
        frame.as_bytes().len() <= self.max_signable_body_bytes
            || parse_key_event(frame)
                .is_ok_and(|event| event.body().len() <= self.max_signable_body_bytes)
    }

    /// The next ticket, or `None` once every number is issued.
    fn issue(&mut self) -> Option<WitnessTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(WitnessTicket::new);
        Some(issued)
    }
}

/// Witnesses submitted key events.
///
/// The backends that commit, sign and keep are the actor's interpreter: register the actor
/// as `WitnessActor::new(capacity).stop_on_shutdown().with_interpreter(..)` with a factory
/// of a [`Service`](bombay::actors::external::Service) for [`WitnessKelEvent`].
///
/// A submission whose signed event body is larger than the key custody signs is answered
/// [`WitnessRefusal::InvalidEvent`], and one past the in-flight limit
/// [`WitnessRefusal::Unavailable`]. Only the body counts against the custody's limit: the
/// signatures attached to it may carry the frame past that limit, up to
/// [`HIGH_ASSURANCE_MAX_FRAME_BYTES`]. An answer is matched to its submitter by the ticket the
/// operation hands back, so an answer whose ticket no submission holds reaches nobody. A
/// witness that stops leaves the submitters it has not answered unanswered; the events it
/// started still settle.
#[derive(Debug)]
pub struct WitnessActor {
    in_flight: MailboxCapacity,
    tickets: TicketSequence,
    awaiting: BTreeMap<WitnessTicket, CallReply<WitnessAnswer>>,
}

impl WitnessActor {
    /// A witness that runs at most `in_flight` events at once.
    ///
    /// `in_flight` is the mailbox capacity of the application the actor runs on: Bombay
    /// runs no more operations than that for one actor and rejects the rest unstarted (see
    /// [`AsyncRequest`]), so the actor refuses what it could not start.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: TicketSequence::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    /// This witness told that its key custody signs event bodies of at most
    /// `max_signable_body_bytes`.
    ///
    /// The default is [`HIGH_ASSURANCE_MAX_FRAME_BYTES`], which every admitted frame fits.
    /// A submission whose body is larger is refused before the log sees it: once committed,
    /// an event the custody cannot sign would hold its place in the log without a receipt.
    ///
    /// The limit is on the signed body alone. A body within it is admitted and receipted even
    /// when its controller signatures carry the whole frame past it, as one `MlDsa65`
    /// signature of about 4.4 KiB can, provided the frame stays within
    /// [`HIGH_ASSURANCE_MAX_FRAME_BYTES`].
    #[must_use]
    pub const fn with_max_signable_body_bytes(mut self, max_signable_body_bytes: usize) -> Self {
        self.tickets.max_signable_body_bytes = max_signable_body_bytes;
        self
    }

    /// Largest signed event body this witness admits, which is the largest its key custody signs.
    #[must_use]
    pub const fn max_signable_body_bytes(&self) -> usize {
        self.tickets.max_signable_body_bytes
    }

    /// The operation that witnesses `submission`, or the refusal its submitter is told.
    fn admit(&mut self, submission: WitnessSubmission) -> Result<WitnessKelEvent, Answer> {
        let WitnessSubmission {
            frame,
            received_at,
            reply,
        } = submission;
        if !self.tickets.admits_body_of(&frame) {
            return Err(reply.respond(Err(WitnessRefusal::InvalidEvent)));
        }
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(reply.respond(Err(WitnessRefusal::Unavailable)));
        };
        // A ticket is issued once, so no earlier submission waits under it.
        drop(self.awaiting.insert(ticket, reply));
        Ok(WitnessKelEvent {
            ticket,
            frame,
            received_at,
        })
    }

    /// The answer to the submitter of a settled operation.
    fn answer(&mut self, witnessed: Witnessed) -> Option<Answer> {
        let (ticket, answer) = match witnessed {
            Outcome::Completed(WitnessedKelEvent { ticket, ack }) => (ticket, Ok(ack)),
            Outcome::Rejected { operation, reason } => (operation.ticket, Err(reason.to_wire())),
            Outcome::Uncertain { operation, reason } => (operation.ticket, Err(reason.to_wire())),
        };
        self.awaiting
            .remove(&ticket)
            .map(|reply| reply.respond(answer))
    }
}

impl BehaviorBase for WitnessActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for WitnessActor {
    type Protocol = MessageProtocol<MailAddr, WitnessSubmission>;
    type Event = WitnessEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<WitnessKelEvent, WitnessingUncertainty>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: WitnessEvent) -> BehaviorActed<Self> {
        let actions = Actions::cont();
        Ok(match event {
            EventLayer::Inner(User { message, .. }) => match self.admit(message) {
                Ok(operation) => actions.with_send(AsyncRequest::new(operation)),
                Err(refusal) => actions.with_send(refusal),
            },
            EventLayer::Owned(witnessed) => match self.answer(witnessed) {
                Some(answer) => actions.with_send(answer),
                None => actions,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bombay::{CallReply, MailboxCapacity};
    use bytes::Bytes;
    use selo_core::CesrFrame;

    use super::{TicketSequence, WitnessActor, WitnessSubmission};
    use crate::store_instant::StoreInstant;
    use crate::witness_receipting::WitnessTicket;

    type Failure = Box<dyn std::error::Error>;

    fn submission() -> Result<WitnessSubmission, Failure> {
        Ok(WitnessSubmission {
            frame: CesrFrame::new(Bytes::from_static(b"an event"))?,
            received_at: StoreInstant::from_unix_millis(0),
            reply: CallReply::detached(),
        })
    }

    #[test]
    fn tickets_count_up_one_at_a_time() {
        let mut tickets = TicketSequence::starting_at(0);

        assert_eq!(
            [tickets.issue(), tickets.issue(), tickets.issue()],
            [
                Some(WitnessTicket::new(0)),
                Some(WitnessTicket::new(1)),
                Some(WitnessTicket::new(2))
            ]
        );
    }

    #[test]
    fn tickets_end_after_the_last_number() {
        let mut tickets = TicketSequence::starting_at(u64::MAX - 1);

        assert_eq!(
            [
                tickets.issue(),
                tickets.issue(),
                tickets.issue(),
                tickets.issue()
            ],
            [
                Some(WitnessTicket::new(u64::MAX - 1)),
                Some(WitnessTicket::new(u64::MAX)),
                None,
                None
            ]
        );
    }

    #[test]
    fn submission_with_no_ticket_left_is_refused_and_awaits_nothing() -> Result<(), Failure> {
        let mut witness = WitnessActor {
            in_flight: MailboxCapacity::new(4)?,
            tickets: TicketSequence::starting_at(u64::MAX),
            awaiting: BTreeMap::new(),
        };

        let last = witness.admit(submission()?).map(|started| started.ticket);
        let past_last = witness.admit(submission()?).map(|started| started.ticket);

        assert_eq!(last.ok(), Some(WitnessTicket::new(u64::MAX)));
        assert_eq!(past_last.ok(), None);
        assert_eq!(
            witness.awaiting.keys().copied().collect::<Vec<_>>(),
            [WitnessTicket::new(u64::MAX)]
        );
        Ok(())
    }
}
