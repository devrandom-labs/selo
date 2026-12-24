//! Pure Bombay actors for two-phase per-device wake pacing (`DevicePushPacer`),
//! bounded concurrent outbound push dispatch with bounded transient retry
//! (`PushDispatchWorker`), and cancel-safe disposition collection (`PushOutcomeCollector`).

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::prelude::{ActorRef, Answer, MailAddr, ReplyHandle, StopOnShutdown, VirtualActors};
use selo_actors::{ClockFault, StoreInstant};
use selo_bombay::RelayWakeSignal;
use selo_core::{CommandSaid, DeviceNodeAid};

use crate::policy::{
    DevicePacingWindow, PacingVerdict, PushDispatchOrder, PushPacerPolicy, PushReservationId,
};
use crate::transport::{
    DispatchPushWake, PushDeliveryReceipt, PushDeliveryRefusal, PushTransportFault,
};

/// Clock function reading wall-clock instants for rolling `BackgroundSync` rate limits.
pub type PushClock = fn() -> Result<StoreInstant, ClockFault>;

/// Base backoff applied on the first automatic retry after an `Outcome::Uncertain` fault.
const BASE_RETRY_BACKOFF_MS: u64 = 25;

/// Default number of automatic retries on transient [`Outcome::Uncertain`] transport faults.
pub const DEFAULT_MAX_DISPATCH_RETRIES: u8 = 2;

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

/// Settled wake disposition paired with its target device and command identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettledPushWake {
    /// Target mobile device `NodeAid`.
    pub recipient: DeviceNodeAid,
    /// Command identifier of the wake signal.
    pub command_said: CommandSaid,
    /// Final disposition after pacing, dispatch, and any bounded transient retries.
    pub disposition: PushDisposition,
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

/// Monotonically sequenced settlement returned by [`PushOutcomeCollector::peek_after`]
/// so callers remain 100% cancel-safe across `tokio::select!` and timeouts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencedSettlement {
    /// Monotonic collector sequence number.
    pub seq: u64,
    /// Settled wake disposition.
    pub wake: SettledPushWake,
}

/// Cancel-safe pure Bombay actor collecting [`SettledPushWake`] outcomes from concurrent
/// dispatches.
///
/// `record` ALWAYS queues the settled wake into `ready` with a monotonic sequence number
/// and wakes parked `wait_non_empty` callers. Callers inspect items via idempotent
/// `peek_after(ack_up_to)` and advance `ack_up_to` only synchronously after `.await`
/// returns — cancelling ANY future inside `tokio::select!` or `tokio::time::timeout`
/// NEVER drops or loses a settled wake!
#[derive(Default)]
pub struct PushOutcomeCollector {
    next_seq: u64,
    ready: VecDeque<SequencedSettlement>,
    waiter: Option<ReplyHandle<()>>,
}

impl PushOutcomeCollector {
    fn prune_acked(&mut self, ack_up_to: Option<u64>) {
        if let Some(acked) = ack_up_to {
            while self.ready.front().is_some_and(|entry| entry.seq <= acked) {
                let _ = self.ready.pop_front();
            }
        }
    }
}

#[bombay::actor]
impl PushOutcomeCollector {
    /// Enqueue `settled` durably in memory and wake any parked `wait_non_empty` caller.
    pub fn record(&mut self, settled: SettledPushWake, reply: ReplyHandle<()>) -> Answer {
        let seq = self.next_seq;
        if let Some(next) = self.next_seq.checked_add(1) {
            self.next_seq = next;
        }
        self.ready
            .push_back(SequencedSettlement { seq, wake: settled });
        let mut answers = Vec::new();
        if let Some(waiter) = self.waiter.take() {
            answers.push(waiter.stage(()));
        }
        answers.push(reply.stage(()));
        Answer::batch(answers)
    }

    /// Discard any settlements with `seq <= ack_up_to` and peek the next unacknowledged
    /// [`SequencedSettlement`] without removing it (100% idempotent and cancel-safe).
    pub fn peek_after(&mut self, ack_up_to: Option<u64>) -> Option<SequencedSettlement> {
        self.prune_acked(ack_up_to);
        self.ready.front().cloned()
    }

    /// Wait until `ready` contains at least one settlement with `seq > ack_up_to`
    /// (notification-only; replaces any stale cancelled waiter so waiter memory stays O(1)).
    pub fn wait_non_empty(&mut self, ack_up_to: Option<u64>, reply: ReplyHandle<()>) -> Answer {
        self.prune_acked(ack_up_to);
        if self.ready.is_empty() {
            let _ = self.waiter.replace(reply);
            Answer::deferred()
        } else {
            reply.stage(())
        }
    }
}

/// Request sent to [`PushDispatchWorker`] to execute one reserved outbound push order.
#[derive(Debug)]
pub struct PushDispatchOrderRequest {
    /// Target mobile device `NodeAid`.
    pub recipient: DeviceNodeAid,
    /// Command identifier of the wake signal.
    pub command_said: CommandSaid,
    /// Validated outbound push order.
    pub order: PushDispatchOrder,
    /// Owning device pacer whose reservation must be committed or released on settlement.
    pub pacer: ActorRef<DevicePushPacer>,
    /// Reservation token held in `pacer`.
    pub reservation: PushReservationId,
    /// Collector receiving the final [`SettledPushWake`].
    pub collector: ActorRef<PushOutcomeCollector>,
}

struct PendingDispatch {
    recipient: DeviceNodeAid,
    command_said: CommandSaid,
    order: PushDispatchOrder,
    pacer: ActorRef<DevicePushPacer>,
    reservation: PushReservationId,
    collector: ActorRef<PushOutcomeCollector>,
    retries_remaining: u8,
    retry_attempt: u8,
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
type PushWorkerSends = SendLayer<
    InterpreterRequests<AsyncRequest<DispatchPushWake, PushTransportFault>>,
    InterpreterRequests<Answer>,
>;

fn settle_effect(pending: PendingDispatch, outcome: PushDispatchSettlement) -> Answer {
    Answer::effect(async move {
        let disposition = match pending.pacer.settle(pending.reservation, outcome).await {
            Ok(disposition) => disposition,
            Err(err) => PushDisposition::DeliveryUncertain {
                reason: format!("device pacer retired before settling dispatch: {err}"),
            },
        };
        let _ = pending
            .collector
            .record(SettledPushWake {
                recipient: pending.recipient,
                command_said: pending.command_said,
                disposition,
            })
            .await;
    })
}

/// Pure Bombay behavior executing bounded concurrent [`DispatchPushWake`] operations
/// through a [`crate::PushTransport`] `Service` interpreter, with bounded automatic
/// retries on transient [`Outcome::Uncertain`] faults.
pub struct PushDispatchWorker {
    in_flight: MailboxCapacity,
    max_retries: u8,
    tickets: PushTicketCounter,
    awaiting: BTreeMap<PushTicket, PendingDispatch>,
}

impl PushDispatchWorker {
    /// Create a worker allowing at most `in_flight` concurrent outbound push dispatches
    /// and retrying transient uncertain transport faults up to `max_retries` times.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity, max_retries: u8) -> Self {
        Self {
            in_flight,
            max_retries,
            tickets: PushTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, request: PushDispatchOrderRequest) -> Result<DispatchPushWake, Answer> {
        let PushDispatchOrderRequest {
            recipient,
            command_said,
            order,
            pacer,
            reservation,
            collector,
        } = request;
        let pending = PendingDispatch {
            recipient,
            command_said,
            order: order.clone(),
            pacer,
            reservation,
            collector,
            retries_remaining: self.max_retries,
            retry_attempt: 0,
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
        Ok(DispatchPushWake {
            ticket,
            order,
            retry_backoff: Duration::ZERO,
        })
    }

    fn handle_settled(
        &mut self,
        settled: PushSettled,
    ) -> Actions<MailAddr, Never, PushWorkerSends, NoBirths> {
        let actions = Actions::cont();
        match settled {
            Outcome::Completed(receipt) => {
                let Some(pending) = self.awaiting.remove(&receipt.ticket) else {
                    return actions;
                };
                actions.with_send(settle_effect(
                    pending,
                    PushDispatchSettlement::Delivered(receipt),
                ))
            }
            Outcome::Rejected { operation, reason } => {
                let Some(pending) = self.awaiting.remove(&operation.ticket) else {
                    return actions;
                };
                actions.with_send(settle_effect(
                    pending,
                    PushDispatchSettlement::Refused(reason),
                ))
            }
            Outcome::Uncertain { operation, reason } => {
                let Some(mut pending) = self.awaiting.remove(&operation.ticket) else {
                    return actions;
                };
                if let Some(next_retries) = pending.retries_remaining.checked_sub(1)
                    && let Some(next_ticket) = self.tickets.issue()
                {
                    let shift = u32::from(pending.retry_attempt.min(6));
                    let backoff_ms = BASE_RETRY_BACKOFF_MS
                        .checked_shl(shift)
                        .unwrap_or(BASE_RETRY_BACKOFF_MS);
                    pending.retries_remaining = next_retries;
                    if let Some(next_attempt) = pending.retry_attempt.checked_add(1) {
                        pending.retry_attempt = next_attempt;
                    }
                    let retry_order = pending.order.clone();
                    drop(self.awaiting.insert(next_ticket, pending));
                    return actions.with_send(AsyncRequest::new(DispatchPushWake {
                        ticket: next_ticket,
                        order: retry_order,
                        retry_backoff: Duration::from_millis(backoff_ms),
                    }));
                }
                actions.with_send(settle_effect(
                    pending,
                    PushDispatchSettlement::Uncertain {
                        reason: reason.to_string(),
                    },
                ))
            }
        }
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
            EventLayer::Owned(settled) => self.handle_settled(settled),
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

/// Pure Bombay coordinator actor that atomically reserves a slot in the device's
/// [`DevicePushPacer`] and forwards accepted orders to [`PushDispatchWorker`] (or records
/// immediate suppressions into [`PushOutcomeCollector`]) inside the Bombay actor runtime,
/// insulating admission from caller-side `tokio::select!` / timeout cancellations.
pub struct PushAdmissionActor {
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    dispatcher: ActorRef<StopOnShutdown<PushDispatchWorker>>,
    collector: ActorRef<PushOutcomeCollector>,
    last_admitted: Option<u64>,
}

impl PushAdmissionActor {
    /// Wire the admission actor to the keyed `pacers`, outbound `dispatcher`, and `collector`.
    #[must_use]
    pub const fn new(
        pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
        dispatcher: ActorRef<StopOnShutdown<PushDispatchWorker>>,
        collector: ActorRef<PushOutcomeCollector>,
    ) -> Self {
        Self {
            pacers,
            dispatcher,
            collector,
            last_admitted: None,
        }
    }
}

#[bombay::actor]
impl PushAdmissionActor {
    /// Admit one `RelayWakeSignal` exactly once (idempotent by monotonic `admission_seq`
    /// so caller-side `select!` / timeout cancellation never duplicates or drops a wake).
    pub fn admit(
        &mut self,
        admission_seq: u64,
        signal: RelayWakeSignal,
        reply: ReplyHandle<()>,
    ) -> Answer {
        if self.last_admitted.is_some_and(|last| admission_seq <= last) {
            return reply.stage(());
        }
        self.last_admitted = Some(admission_seq);
        let recipient = signal.recipient_node_aid.clone();
        let command_said = signal.command_said.clone();
        let pacer = self.pacers.for_key(&recipient);
        let dispatcher = self.dispatcher.clone();
        let collector = self.collector.clone();
        Answer::batch(vec![
            reply.stage(()),
            Answer::effect(async move {
                let outcome = match pacer.reserve(signal).await {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        let _ = collector
                            .record(SettledPushWake {
                                recipient,
                                command_said,
                                disposition: PushDisposition::DeliveryUncertain {
                                    reason: format!(
                                        "device pacer unavailable before reserve: {err}"
                                    ),
                                },
                            })
                            .await;
                        return;
                    }
                };
                match outcome {
                    PacingReservationOutcome::Reserved { reservation, order } => {
                        let request = PushDispatchOrderRequest {
                            recipient: recipient.clone(),
                            command_said: command_said.clone(),
                            order: *order,
                            pacer: pacer.clone(),
                            reservation,
                            collector: collector.clone(),
                        };
                        if let Err(err) = ActorRef::local(&dispatcher).send(request).await {
                            let disposition = pacer
                                .settle(
                                    reservation,
                                    PushDispatchSettlement::Uncertain {
                                        reason: format!("push dispatch worker unavailable: {err}"),
                                    },
                                )
                                .await
                                .unwrap_or_else(|_| PushDisposition::DeliveryUncertain {
                                    reason: String::from("push dispatch worker unavailable"),
                                });
                            let _ = collector
                                .record(SettledPushWake {
                                    recipient,
                                    command_said,
                                    disposition,
                                })
                                .await;
                        }
                    }
                    PacingReservationOutcome::DuplicateSuppressed => {
                        let _ = collector
                            .record(SettledPushWake {
                                recipient,
                                command_said,
                                disposition: PushDisposition::DuplicateSuppressed,
                            })
                            .await;
                    }
                    PacingReservationOutcome::RateLimitedBackgroundSync => {
                        let _ = collector
                            .record(SettledPushWake {
                                recipient,
                                command_said,
                                disposition: PushDisposition::RateLimitedBackgroundSync,
                            })
                            .await;
                    }
                    PacingReservationOutcome::ClockUnavailable => {
                        let _ = collector
                            .record(SettledPushWake {
                                recipient,
                                command_said,
                                disposition: PushDisposition::ClockUnavailable,
                            })
                            .await;
                    }
                }
            }),
        ])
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
