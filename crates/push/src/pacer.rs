//! Pure Bombay actors for per-device wake pacing (`DevicePushPacer`) and bounded
//! concurrent outbound push dispatch (`PushDispatchWorker`).

use std::collections::BTreeMap;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use selo_actors::{ClockFault, StoreInstant};
use selo_bombay::RelayWakeSignal;

use crate::policy::{DevicePacingWindow, PacingVerdict, PushDispatchOrder, PushPacerPolicy};
use crate::transport::{
    DispatchPushWake, PushDeliveryReceipt, PushDeliveryRefusal, PushTransportFault,
};

/// Clock function reading wall-clock instants for rolling `BackgroundSync` rate limits.
pub type PushClock = fn() -> Result<StoreInstant, ClockFault>;

/// Distinguishes one in-flight outbound push dispatch inside [`PushDispatchWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PushTicket(u64);

impl PushTicket {
    /// Construct a ticket numbered `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The ticket's sequence number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// Outcome of processing one [`RelayWakeSignal`] through [`DevicePushPacer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushDisposition {
    /// Forwarded to the push provider and accepted.
    Dispatched {
        /// Provider delivery receipt.
        receipt: PushDeliveryReceipt,
    },
    /// Suppressed because the same `command_said` was already dispatched for this device.
    DuplicateSuppressed,
    /// Coalesced because the device reached its rolling `BackgroundSync` rate cap.
    RateLimitedBackgroundSync,
    /// Provider authoritatively refused the dispatch.
    DeliveryRefused(PushDeliveryRefusal),
    /// Provider transport failed or worker was saturated; delivery outcome is uncertain.
    DeliveryUncertain {
        /// Diagnostic description.
        reason: String,
    },
    /// Wall clock could not be read to evaluate the rolling pacing window.
    ClockUnavailable,
}

/// Request sent from [`DevicePushPacer`] to [`PushDispatchWorker`] to deliver `order`.
#[derive(Debug)]
pub struct PushDispatchOrderRequest {
    /// Validated outbound push order.
    pub order: PushDispatchOrder,
    /// Answers the deferred caller directly once the transport settles.
    pub reply: CallReply<PushDisposition>,
}

#[derive(Debug)]
struct PushTicketCounter {
    next: Option<PushTicket>,
}

impl PushTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(PushTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<PushTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(PushTicket::new);
        Some(issued)
    }
}

type PushSettled = Outcome<DispatchPushWake, PushTransportFault>;
type PushWorkerEvent = EventLayer<PushSettled, User<MailAddr, PushDispatchOrderRequest>>;

/// Pure Bombay behavior executing bounded concurrent [`DispatchPushWake`] operations
/// through a [`crate::PushTransport`] `Service` interpreter.
#[derive(Debug)]
pub struct PushDispatchWorker {
    in_flight: MailboxCapacity,
    tickets: PushTicketCounter,
    awaiting: BTreeMap<PushTicket, CallReply<PushDisposition>>,
}

impl PushDispatchWorker {
    /// Create a worker allowing at most `in_flight` concurrent outbound push dispatches.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: PushTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, request: PushDispatchOrderRequest) -> Result<DispatchPushWake, Answer> {
        let PushDispatchOrderRequest { order, reply } = request;
        if self.awaiting.len() >= self.in_flight.get() {
            return Err(reply.respond(PushDisposition::DeliveryUncertain {
                reason: String::from("push dispatch worker at concurrency capacity"),
            }));
        }
        let Some(ticket) = self.tickets.issue() else {
            return Err(reply.respond(PushDisposition::DeliveryUncertain {
                reason: String::from("push dispatch ticket counter exhausted"),
            }));
        };
        drop(self.awaiting.insert(ticket, reply));
        Ok(DispatchPushWake { ticket, order })
    }

    fn answer(&mut self, settled: PushSettled) -> Option<Answer> {
        let (ticket, disposition) = match settled {
            Outcome::Completed(receipt) => {
                (receipt.ticket, PushDisposition::Dispatched { receipt })
            }
            Outcome::Rejected { operation, reason } => {
                (operation.ticket, PushDisposition::DeliveryRefused(reason))
            }
            Outcome::Uncertain { operation, reason } => (
                operation.ticket,
                PushDisposition::DeliveryUncertain {
                    reason: reason.to_string(),
                },
            ),
        };
        self.awaiting
            .remove(&ticket)
            .map(|reply| reply.respond(disposition))
    }
}

impl BehaviorBase for PushDispatchWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for PushDispatchWorker {
    type Protocol = MessageProtocol<MailAddr, PushDispatchOrderRequest>;
    type Event = PushWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<DispatchPushWake, PushTransportFault>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: PushWorkerEvent) -> BehaviorActed<Self> {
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

/// Keyed virtual actor pacing mobile wake notifications for one [`selo_core::DeviceNodeAid`].
pub struct DevicePushPacer {
    window: DevicePacingWindow,
    policy: PushPacerPolicy,
    clock: PushClock,
    worker: ActorRef<StopOnShutdown<PushDispatchWorker>>,
}

impl DevicePushPacer {
    /// Construct a pacer for one device backed by `worker`, `policy`, and `clock`.
    #[must_use]
    pub fn new(
        policy: PushPacerPolicy,
        clock: PushClock,
        worker: ActorRef<StopOnShutdown<PushDispatchWorker>>,
    ) -> Self {
        Self {
            window: DevicePacingWindow::new(),
            policy,
            clock,
            worker,
        }
    }
}

#[bombay::actor]
impl DevicePushPacer {
    /// Evaluate `signal` against this device's rolling [`selo_core::WakeClass`] pacing
    /// window and, when admitted, forward it to [`PushDispatchWorker`] without blocking
    /// this actor.
    pub fn deliver(
        &mut self,
        signal: RelayWakeSignal,
        reply: ReplyHandle<PushDisposition>,
    ) -> Answer {
        let Ok(now) = (self.clock)() else {
            return reply.stage(PushDisposition::ClockUnavailable);
        };
        match self.window.evaluate(&signal, now, &self.policy) {
            PacingVerdict::DuplicateSuppressed => reply.stage(PushDisposition::DuplicateSuppressed),
            PacingVerdict::RateLimitedBackgroundSync => {
                reply.stage(PushDisposition::RateLimitedBackgroundSync)
            }
            PacingVerdict::Dispatch(order) => {
                ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
                    PushDispatchOrderRequest {
                        order: *order,
                        reply,
                    }
                })
            }
        }
    }
}
