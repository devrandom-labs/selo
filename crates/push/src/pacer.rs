//! Pure Bombay actors for two-phase per-device wake pacing (`DevicePushPacer`),
//! bounded concurrent outbound push dispatch (`PushDispatchWorker`), and non-blocking
//! disposition collection (`PushOutcomeCollector`).

use std::collections::{BTreeMap, VecDeque};

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::prelude::{ActorRef, Answer, MailAddr, ReplyHandle};
use selo_actors::{ClockFault, StoreInstant};
use selo_bombay::RelayWakeSignal;

use crate::policy::{
    DevicePacingWindow, PacingVerdict, PushDispatchOrder, PushPacerPolicy, PushReservationId,
};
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
    /// Suppressed because the same `command_said` was already dispatched at equal or higher priority.
    DuplicateSuppressed,
    /// Coalesced because the device reached its rolling `BackgroundSync` rate cap.
    RateLimitedBackgroundSync,
    /// Provider authoritatively refused the dispatch (reservation released).
    DeliveryRefused(PushDeliveryRefusal),
    /// Provider transport failed, timed out, or worker was saturated (reservation released).
    DeliveryUncertain {
        /// Diagnostic description.
        reason: String,
    },
    /// Wall clock could not be read to evaluate the rolling pacing window.
    ClockUnavailable,
}

/// Result of reserving one wake inside [`DevicePushPacer`] before outbound dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacingReservationOutcome {
    /// Slot reserved; dispatch `order` and then settle `reservation`.
    Reserved {
        /// Reservation token that must be committed or released.
        reservation: PushReservationId,
        /// Validated outbound push order.
        order: Box<PushDispatchOrder>,
    },
    /// Suppressed because `command_said` is already covered at equal or higher priority.
    DuplicateSuppressed,
    /// Coalesced because the device reached its rolling `BackgroundSync` cap.
    RateLimitedBackgroundSync,
    /// Wall clock could not be read.
    ClockUnavailable,
}

/// Transport outcome fed back into [`DevicePushPacer::settle`] to commit or release
/// a pending [`PushReservationId`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushDispatchSettlement {
    /// Provider accepted the push notification; commit dedup and budget.
    Delivered(PushDeliveryReceipt),
    /// Provider authoritatively refused; release reservation.
    Refused(PushDeliveryRefusal),
    /// Transport fault, deadline expiry, or worker saturation; release reservation.
    Uncertain {
        /// Diagnostic description.
        reason: String,
    },
}

/// Pure Bombay actor collecting settled [`PushDisposition`]s from concurrent dispatches
/// so slow provider calls for one device never block urgent wakes for another.
#[derive(Default)]
pub struct PushOutcomeCollector {
    ready: VecDeque<PushDisposition>,
    waiter: Option<ReplyHandle<PushDisposition>>,
}

#[bombay::actor]
impl PushOutcomeCollector {
    /// Record a settled disposition, immediately waking a waiting consumer if present.
    pub fn record(&mut self, disposition: PushDisposition, reply: ReplyHandle<()>) -> Answer {
        if let Some(waiter) = self.waiter.take() {
            Answer::batch(vec![waiter.stage(disposition), reply.stage(())])
        } else {
            self.ready.push_back(disposition);
            reply.stage(())
        }
    }

    /// Take the next settled disposition without blocking other actors.
    pub fn next_settled(&mut self, reply: ReplyHandle<PushDisposition>) -> Answer {
        if let Some(disposition) = self.ready.pop_front() {
            reply.stage(disposition)
        } else {
            self.waiter = Some(reply);
            Answer::deferred()
        }
    }
}

/// Request sent to [`PushDispatchWorker`] to execute one reserved outbound push order.
#[derive(Debug)]
pub struct PushDispatchOrderRequest {
    /// Validated outbound push order.
    pub order: PushDispatchOrder,
    /// Owning device pacer whose reservation must be committed or released on settlement.
    pub pacer: ActorRef<DevicePushPacer>,
    /// Reservation token held in `pacer`.
    pub reservation: PushReservationId,
    /// Collector receiving the settled [`PushDisposition`].
    pub collector: ActorRef<PushOutcomeCollector>,
}

struct PendingDispatch {
    pacer: ActorRef<DevicePushPacer>,
    reservation: PushReservationId,
    collector: ActorRef<PushOutcomeCollector>,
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

fn settle_effect(pending: PendingDispatch, outcome: PushDispatchSettlement) -> Answer {
    Answer::effect(async move {
        let disposition = match pending.pacer.settle(pending.reservation, outcome).await {
            Ok(disposition) => disposition,
            Err(err) => PushDisposition::DeliveryUncertain {
                reason: format!("device pacer retired before settling dispatch: {err}"),
            },
        };
        let _ = pending.collector.record(disposition).await;
    })
}

/// Pure Bombay behavior executing bounded concurrent [`DispatchPushWake`] operations
/// through a [`crate::PushTransport`] `Service` interpreter.
pub struct PushDispatchWorker {
    in_flight: MailboxCapacity,
    tickets: PushTicketCounter,
    awaiting: BTreeMap<PushTicket, PendingDispatch>,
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
        let PushDispatchOrderRequest {
            order,
            pacer,
            reservation,
            collector,
        } = request;
        let pending = PendingDispatch {
            pacer,
            reservation,
            collector,
        };
        if self.awaiting.len() >= self.in_flight.get() {
            return Err(settle_effect(
                pending,
                PushDispatchSettlement::Uncertain {
                    reason: String::from("push dispatch worker at concurrency capacity"),
                },
            ));
        }
        let Some(ticket) = self.tickets.issue() else {
            return Err(settle_effect(
                pending,
                PushDispatchSettlement::Uncertain {
                    reason: String::from("push dispatch ticket counter exhausted"),
                },
            ));
        };
        drop(self.awaiting.insert(ticket, pending));
        Ok(DispatchPushWake { ticket, order })
    }

    fn answer(&mut self, settled: PushSettled) -> Option<Answer> {
        let (ticket, settlement) = match settled {
            Outcome::Completed(receipt) => {
                (receipt.ticket, PushDispatchSettlement::Delivered(receipt))
            }
            Outcome::Rejected { operation, reason } => {
                (operation.ticket, PushDispatchSettlement::Refused(reason))
            }
            Outcome::Uncertain { operation, reason } => (
                operation.ticket,
                PushDispatchSettlement::Uncertain {
                    reason: reason.to_string(),
                },
            ),
        };
        self.awaiting
            .remove(&ticket)
            .map(|pending| settle_effect(pending, settlement))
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
}

impl DevicePushPacer {
    /// Construct a pacer for one device backed by `policy` and `clock`.
    #[must_use]
    pub fn new(policy: PushPacerPolicy, clock: PushClock) -> Self {
        Self {
            window: DevicePacingWindow::new(),
            policy,
            clock,
        }
    }
}

#[bombay::actor]
impl DevicePushPacer {
    /// Phase 1: reserve a dispatch slot for `signal` without permanently committing
    /// deduplication or hourly background budget until [`Self::settle`] confirms delivery.
    pub fn reserve(&mut self, signal: RelayWakeSignal) -> PacingReservationOutcome {
        let Ok(now) = (self.clock)() else {
            return PacingReservationOutcome::ClockUnavailable;
        };
        match self.window.reserve(&signal, now, &self.policy) {
            PacingVerdict::Reserved { reservation, order } => {
                PacingReservationOutcome::Reserved { reservation, order }
            }
            PacingVerdict::DuplicateSuppressed => PacingReservationOutcome::DuplicateSuppressed,
            PacingVerdict::RateLimitedBackgroundSync => {
                PacingReservationOutcome::RateLimitedBackgroundSync
            }
        }
    }

    /// Phase 2: commit dedup and budget on `Delivered`, or release the pending reservation
    /// on `Refused` / `Uncertain` so retries succeed cleanly.
    pub fn settle(
        &mut self,
        reservation: PushReservationId,
        outcome: PushDispatchSettlement,
    ) -> PushDisposition {
        match outcome {
            PushDispatchSettlement::Delivered(receipt) => {
                self.window.commit_delivery(reservation, &self.policy);
                PushDisposition::Dispatched { receipt }
            }
            PushDispatchSettlement::Refused(reason) => {
                self.window.release_reservation(reservation);
                PushDisposition::DeliveryRefused(reason)
            }
            PushDispatchSettlement::Uncertain { reason } => {
                self.window.release_reservation(reservation);
                PushDisposition::DeliveryUncertain { reason }
            }
        }
    }
}
