//! Direct key-routed device mailbox actor (`selo.relay`), its non-blocking worker, and
//! fail-safe owner/allowlist resolution.
//!
//! One [`DeviceMailboxActor`] runs per active [`DeviceNodeAid`] via Bombay's
//! `VirtualActorsSpec::with_factory(..).expose_keyed()` with zero intermediary ingress hop.
//! Every inbound call authenticates its verified [`CallContext`] before handing the
//! operation and its [`ReplyHandle`] to [`MailboxWorker`]:
//! - `enqueue` refuses misrouted envelopes (`recipient != envelope.recipient_node`) and
//!   sender-identifier spoofing (`ctx.caller().principal != envelope.sender_aid`);
//! - `enqueue_external` refuses misrouted envelopes and hands the verified caller on with the
//!   request, because its caller is a gateway and its sender is proven by a signed message;
//! - `fetch_batch` and `ack_up_to` refuse any caller whose verified principal is not the
//!   routed `recipient` device.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::Arc;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::ports::identity::{CallContext, PrincipalAid};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use bombay::remote::{MeshIdentity, TopicPublisher};
use selo_bombay::{
    ExternalMailboxEnqueue, MailboxBatch, MailboxEnqueue, MailboxFetch, MailboxSeq,
    RelayAckReceipt, RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal, caller_device_node,
};
use selo_core::{ControllerAid, DeviceNodeAid, InfraNodeAid};

use crate::backend_call::asked;
use crate::bada_directory::TrustedMailboxSenders;
use crate::external_mailbox::{ExternalMailboxBackend, admit_gateway};
use crate::mailbox_delivery::{
    AnnounceWake, DeliverEnvelope, MailboxDelivery, MailboxOwnerRefusal, MailboxOwnership,
    ResolveMailboxOwner,
};
use crate::relay_queue::{AckEnvelopes, EnqueueEnvelope, FetchEnvelopes};
use crate::store_fault::StoreFault;

/// Answer to [`DeviceMailboxActor::enqueue`].
pub type MailboxEnqueueAnswer = Result<RelayEnqueueReceipt, RelayRefusal>;

/// Answer to [`DeviceMailboxActor::fetch_batch`].
pub type MailboxFetchAnswer = Result<MailboxBatch, RelayRefusal>;

/// Answer to [`DeviceMailboxActor::ack_up_to`].
pub type MailboxAckAnswer = Result<RelayAckReceipt, RelayRefusal>;

/// Distinguishes one in-flight mailbox operation from the others held by [`MailboxWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MailboxTicket(u64);

impl MailboxTicket {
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

/// One externally proven delivery, with the mesh caller that forwarded it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliverExternalEnvelope {
    /// Verified principal of the call, which must be a gateway and is not the sender.
    pub caller: PrincipalAid,
    /// The envelope and the proof of its sender.
    pub request: ExternalMailboxEnqueue,
}

/// Which relay backend operation [`MailboxWorker`] starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MailboxOperationKind {
    /// Deliver an envelope to its recipient's mailbox and announce its wake after queueing.
    Deliver(Box<DeliverEnvelope>),
    /// Deliver an envelope whose sender is proven by a signed message rather than by the call.
    DeliverExternal(Box<DeliverExternalEnvelope>),
    /// Read a bounded batch of queued envelopes for a device.
    Fetch(FetchEnvelopes),
    /// Delete every queued envelope at or before a mailbox position.
    Ack(AckEnvelopes),
}

/// One ticketed mailbox operation started by [`MailboxWorker`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxOperation {
    /// Identifies the awaiting caller.
    pub ticket: MailboxTicket,
    /// The operation to run.
    pub kind: MailboxOperationKind,
}

/// Typed wire-ready answer produced when a [`MailboxOperation`] settles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MailboxOutcome {
    /// Result of an enqueue delivery.
    Enqueued(MailboxEnqueueAnswer),
    /// Result of a batch fetch.
    Fetched(MailboxFetchAnswer),
    /// Result of an acknowledgement.
    Acked(MailboxAckAnswer),
}

/// A settled [`MailboxOperation`] paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxSettlement {
    /// Identifies the awaiting caller.
    pub ticket: MailboxTicket,
    /// Wire-ready answer for that caller.
    pub outcome: MailboxOutcome,
}

impl OwnedItem for MailboxOperation {
    type Accepted = MailboxSettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// Look up which controller owns a device (without querying its allowlist).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveDeviceController {
    /// The device whose controlling root identifier is requested.
    pub device: DeviceNodeAid,
}

impl OwnedItem for ResolveDeviceController {
    type Accepted = ControllerAid;
    type Rejection = MailboxOwnerRefusal;
    type Prerequisite = Never;
}

/// Read the trusted mailbox senders currently allowlisted by a controller's directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadTrustedSenders {
    /// Controller whose root-signed allowlist is requested.
    pub controller: ControllerAid,
}

impl OwnedItem for ReadTrustedSenders {
    type Accepted = TrustedMailboxSenders;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Resolves a device's mailbox ownership and allowlist with fail-safe degradation.
///
/// If the device's owner is known but the trusted-senders directory is unavailable or
/// uncertain, this resolver degrades fail-safe to [`TrustedMailboxSenders::empty()`] so the
/// owner still reaches its reserved slice while every other sender falls back to the open
/// slice—never failing open into the trusted slice.
#[derive(Clone, Debug)]
pub struct FailSafeOwnershipResolver<Controllers, Allowlists> {
    /// Maps each registered device to its controlling root identifier.
    pub controllers: Controllers,
    /// Reads each controller's root-signed trusted mailbox senders.
    pub allowlists: Allowlists,
}

impl<Controllers, Allowlists> Service<ResolveMailboxOwner, StoreFault>
    for FailSafeOwnershipResolver<Controllers, Allowlists>
where
    Controllers: Service<ResolveDeviceController, StoreFault> + Clone + 'static,
    Allowlists: Service<ReadTrustedSenders, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut resolver: Self,
        operation: ResolveMailboxOwner,
    ) -> Outcome<ResolveMailboxOwner, StoreFault> {
        let lookup = ResolveDeviceController {
            device: operation.device.clone(),
        };
        let owner = match asked(&mut resolver.controllers, lookup).await {
            Outcome::Completed(owner) => owner,
            Outcome::Rejected { reason, .. } => {
                return Outcome::Rejected { operation, reason };
            }
            Outcome::Uncertain { reason, .. } => {
                return Outcome::Rejected {
                    operation,
                    reason: MailboxOwnerRefusal::Unavailable(reason),
                };
            }
        };
        let trusted_senders = match asked(
            &mut resolver.allowlists,
            ReadTrustedSenders {
                controller: owner.clone(),
            },
        )
        .await
        {
            Outcome::Completed(senders) => senders,
            // Fail-safe downgrade: an unavailable registrar never grants trusted quota.
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => TrustedMailboxSenders::empty(),
        };
        Outcome::Completed(MailboxOwnership {
            owner,
            trusted_senders,
        })
    }
}

/// Publishes [`RelayWakeSignal`] announcements onto a Bombay mesh [`TopicPublisher`].
#[derive(Debug)]
pub struct TopicWakeAnnouncer<Id: MeshIdentity> {
    publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>,
}

impl<Id: MeshIdentity> Clone for TopicWakeAnnouncer<Id> {
    fn clone(&self) -> Self {
        Self {
            publisher: Arc::clone(&self.publisher),
        }
    }
}

impl<Id: MeshIdentity> TopicWakeAnnouncer<Id> {
    /// Announce wakes through `publisher`.
    #[must_use]
    pub const fn new(publisher: Arc<TopicPublisher<RelayWakeSignal, Id>>) -> Self {
        Self { publisher }
    }
}

impl<Id: MeshIdentity + 'static> Service<AnnounceWake, StoreFault> for TopicWakeAnnouncer<Id> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(announcer: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        match announcer.publisher.publish(&operation.signal).await {
            Ok(_receipt) => Outcome::Completed(()),
            Err(fault) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(fault),
            },
        }
    }
}

/// The backends serving every operation of [`DeviceMailboxActor`].
#[derive(Clone, Debug)]
pub struct MailboxBackend<Owners, Queue, Wakes> {
    /// Names the owner of each device and the senders it trusts.
    pub owners: Owners,
    /// Persists device mailboxes.
    pub queue: Queue,
    /// Announces wakes once envelopes are durably queued.
    pub wakes: Wakes,
}

impl<Owners, Queue, Wakes> MailboxBackend<Owners, Queue, Wakes> {
    /// This backend also serving externally proven deliveries, whose senders `external`
    /// admits.
    ///
    /// Without it every such delivery is refused [`RelayRefusal::UnauthorizedCaller`].
    #[must_use]
    pub const fn with_external<External>(
        self,
        external: External,
    ) -> ExternalMailboxBackend<Owners, Queue, Wakes, External> {
        ExternalMailboxBackend {
            mailbox: self,
            external,
        }
    }
}

impl<Owners, Queue, Wakes> Service<MailboxOperation, Infallible>
    for MailboxBackend<Owners, Queue, Wakes>
where
    Owners: Service<ResolveMailboxOwner, StoreFault> + Clone + 'static,
    Queue: Service<EnqueueEnvelope, StoreFault>
        + Service<FetchEnvelopes, StoreFault>
        + Service<AckEnvelopes, StoreFault>
        + Clone
        + 'static,
    Wakes: Service<AnnounceWake, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut backend: Self,
        operation: MailboxOperation,
    ) -> Outcome<MailboxOperation, Infallible> {
        let ticket = operation.ticket;
        let outcome = match operation.kind {
            MailboxOperationKind::Deliver(deliver) => {
                let mut delivery = MailboxDelivery {
                    owners: backend.owners,
                    queue: backend.queue,
                    wakes: backend.wakes,
                };
                let answer = match asked(&mut delivery, *deliver).await {
                    Outcome::Completed(delivered) => Ok(delivered.receipt),
                    Outcome::Rejected { reason, .. } => Err(reason.to_wire()),
                    Outcome::Uncertain { .. } => Err(RelayRefusal::CommitUncertain),
                };
                MailboxOutcome::Enqueued(answer)
            }
            // This backend pins no gateway, so no caller may vouch for another sender.
            MailboxOperationKind::DeliverExternal(_undeliverable) => {
                MailboxOutcome::Enqueued(Err(RelayRefusal::UnauthorizedCaller))
            }
            MailboxOperationKind::Fetch(fetch) => {
                let answer = match asked(&mut backend.queue, fetch).await {
                    Outcome::Completed(batch) => Ok(batch),
                    Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                        Err(RelayRefusal::Unavailable)
                    }
                };
                MailboxOutcome::Fetched(answer)
            }
            MailboxOperationKind::Ack(ack) => {
                let answer = match asked(&mut backend.queue, ack).await {
                    Outcome::Completed(receipt) => Ok(receipt),
                    Outcome::Rejected { .. } => Err(RelayRefusal::Unavailable),
                    Outcome::Uncertain { .. } => Err(RelayRefusal::CommitUncertain),
                };
                MailboxOutcome::Acked(answer)
            }
        };
        Outcome::Completed(MailboxSettlement { ticket, outcome })
    }
}

/// One validated mailbox call forwarded from [`DeviceMailboxActor`] to [`MailboxWorker`].
#[derive(Debug)]
pub enum MailboxCommand {
    /// Deliver an envelope to its device's mailbox.
    Enqueue {
        /// Validated envelope and routing context.
        envelope: Box<MailboxEnqueue>,
        /// Answers the sender.
        reply: CallReply<MailboxEnqueueAnswer>,
    },
    /// Deliver an envelope a gateway forwarded with the proof of its sender.
    EnqueueExternal {
        /// The delivery and its verified caller.
        delivery: Box<DeliverExternalEnvelope>,
        /// Answers the gateway.
        reply: CallReply<MailboxEnqueueAnswer>,
    },
    /// Read a batch of queued envelopes for a verified device caller.
    Fetch {
        /// Device whose mailbox is read.
        recipient: DeviceNodeAid,
        /// Cursor and limit.
        fetch: MailboxFetch,
        /// Answers the device.
        reply: CallReply<MailboxFetchAnswer>,
    },
    /// Acknowledge queued envelopes through a mailbox position for a verified device caller.
    Ack {
        /// Device whose mailbox is acknowledged.
        recipient: DeviceNodeAid,
        /// Last acknowledged position.
        through: MailboxSeq,
        /// Answers the device.
        reply: CallReply<MailboxAckAnswer>,
    },
}

#[derive(Debug)]
enum PendingMailboxReply {
    Enqueue(CallReply<MailboxEnqueueAnswer>),
    Fetch(CallReply<MailboxFetchAnswer>),
    Ack(CallReply<MailboxAckAnswer>),
}

impl PendingMailboxReply {
    fn refuse_unavailable(self) -> Answer {
        match self {
            Self::Enqueue(reply) => reply.respond(Err(RelayRefusal::Unavailable)),
            Self::Fetch(reply) => reply.respond(Err(RelayRefusal::Unavailable)),
            Self::Ack(reply) => reply.respond(Err(RelayRefusal::Unavailable)),
        }
    }

    fn settle(self, outcome: MailboxOutcome) -> Answer {
        match (self, outcome) {
            (Self::Enqueue(reply), MailboxOutcome::Enqueued(answer)) => reply.respond(answer),
            (Self::Fetch(reply), MailboxOutcome::Fetched(answer)) => reply.respond(answer),
            (Self::Ack(reply), MailboxOutcome::Acked(answer)) => reply.respond(answer),
            // A mismatched settlement variant cannot arise from `MailboxBackend`; fail closed.
            (pending, _) => pending.refuse_unavailable(),
        }
    }
}

#[derive(Debug)]
struct TicketCounter {
    next: Option<MailboxTicket>,
}

impl TicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(MailboxTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<MailboxTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(MailboxTicket::new);
        Some(issued)
    }
}

type MailboxSettled = Outcome<MailboxOperation, Infallible>;
type MailboxWorkerEvent = EventLayer<MailboxSettled, User<MailAddr, MailboxCommand>>;

/// Runs bounded concurrent relay operations for every virtual [`DeviceMailboxActor`].
///
/// Register as `MailboxWorker::new(capacity).stop_on_shutdown().with_interpreter(..)` with
/// a [`Service`] for [`MailboxOperation`] (such as [`MailboxBackend`]).
#[derive(Debug)]
pub struct MailboxWorker {
    in_flight: MailboxCapacity,
    tickets: TicketCounter,
    awaiting: BTreeMap<MailboxTicket, PendingMailboxReply>,
}

impl MailboxWorker {
    /// A worker running at most `in_flight` concurrent mailbox operations.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: TicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, command: MailboxCommand) -> Result<MailboxOperation, Answer> {
        let (kind, pending) = match command {
            MailboxCommand::Enqueue { envelope, reply } => (
                MailboxOperationKind::Deliver(Box::new(DeliverEnvelope {
                    envelope: *envelope,
                })),
                PendingMailboxReply::Enqueue(reply),
            ),
            MailboxCommand::EnqueueExternal { delivery, reply } => (
                MailboxOperationKind::DeliverExternal(delivery),
                PendingMailboxReply::Enqueue(reply),
            ),
            MailboxCommand::Fetch {
                recipient,
                fetch,
                reply,
            } => (
                MailboxOperationKind::Fetch(FetchEnvelopes { recipient, fetch }),
                PendingMailboxReply::Fetch(reply),
            ),
            MailboxCommand::Ack {
                recipient,
                through,
                reply,
            } => (
                MailboxOperationKind::Ack(AckEnvelopes { recipient, through }),
                PendingMailboxReply::Ack(reply),
            ),
        };
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(pending.refuse_unavailable());
        };
        drop(self.awaiting.insert(ticket, pending));
        Ok(MailboxOperation { ticket, kind })
    }

    fn answer(&mut self, settled: MailboxSettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|pending| pending.settle(settlement.outcome))
    }
}

impl BehaviorBase for MailboxWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for MailboxWorker {
    type Protocol = MessageProtocol<MailAddr, MailboxCommand>;
    type Event = MailboxWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<MailboxOperation, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: MailboxWorkerEvent) -> BehaviorActed<Self> {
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

/// Direct key-routed remote device mailbox actor serving `selo.relay` over `wire = "binary"`.
///
/// Exposed directly through `VirtualActorsSpec::<DeviceMailboxActor, DeviceNodeAid, _>::with_factory(..).expose_keyed()`
/// with zero intermediary ingress actor.
#[derive(Debug)]
pub struct DeviceMailboxActor {
    worker: ActorRef<StopOnShutdown<MailboxWorker>>,
    gateway_aids: Option<Arc<BTreeSet<InfraNodeAid>>>,
}

impl DeviceMailboxActor {
    /// Construct one per-device virtual mailbox actor backed by `worker`.
    #[must_use]
    pub const fn new(worker: ActorRef<StopOnShutdown<MailboxWorker>>) -> Self {
        Self {
            worker,
            gateway_aids: None,
        }
    }

    /// Refuse externally proven deliveries from callers outside `gateway_aids` in this actor's
    /// own turn, so that they take none of the worker's capacity.
    ///
    /// Without it the worker's backend still judges every such caller.
    #[must_use]
    pub fn with_gateway_aids(mut self, gateway_aids: Arc<BTreeSet<InfraNodeAid>>) -> Self {
        self.gateway_aids = Some(gateway_aids);
        self
    }
}

#[bombay::actor(remote = "selo.relay", wire = "binary")]
impl DeviceMailboxActor {
    /// Enqueue a sealed envelope into `recipient`'s mailbox.
    ///
    /// Refuses misrouted envelopes (`envelope.recipient_node != recipient`) and spoofed
    /// sender claims (`ctx.caller().principal != envelope.sender_aid`) before touching the
    /// quota or store.
    pub fn enqueue(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient: DeviceNodeAid,
        envelope: MailboxEnqueue,
        reply: ReplyHandle<MailboxEnqueueAnswer>,
    ) -> Answer {
        if envelope.recipient_node != recipient {
            return reply.stage(Err(RelayRefusal::MisroutedEnvelope));
        }
        if ctx.caller().principal.to_qb64() != envelope.sender_aid.to_qb64() {
            return reply.stage(Err(RelayRefusal::UnauthorizedCaller));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            MailboxCommand::Enqueue {
                envelope: Box::new(envelope),
                reply,
            }
        })
    }

    /// Enqueue a sealed envelope a gateway forwards for a sender outside the mesh.
    ///
    /// Refuses misrouted envelopes here, and callers outside the gateways given to
    /// [`DeviceMailboxActor::with_gateway_aids`]. Whether `request.proof` proves the sender is
    /// for the backend [`MailboxBackend::with_external`] builds to judge.
    pub fn enqueue_external(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient: DeviceNodeAid,
        request: ExternalMailboxEnqueue,
        reply: ReplyHandle<MailboxEnqueueAnswer>,
    ) -> Answer {
        if let Some(gateway_aids) = &self.gateway_aids
            && let Err(refusal) = admit_gateway(gateway_aids, &ctx.caller().principal)
        {
            return reply.stage(Err(refusal));
        }
        if request.envelope.recipient_node != recipient {
            return reply.stage(Err(RelayRefusal::MisroutedEnvelope));
        }
        let delivery = Box::new(DeliverExternalEnvelope {
            caller: ctx.caller().principal.clone(),
            request,
        });
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            MailboxCommand::EnqueueExternal { delivery, reply }
        })
    }

    /// Fetch queued envelopes for `recipient`.
    ///
    /// Admits only calls whose verified [`CallContext`] principal equals `recipient`.
    pub fn fetch_batch(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient: DeviceNodeAid,
        fetch: MailboxFetch,
        reply: ReplyHandle<MailboxFetchAnswer>,
    ) -> Answer {
        if caller_device_node(&ctx).ok().as_ref() != Some(&recipient) {
            return reply.stage(Err(RelayRefusal::UnauthorizedCaller));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            MailboxCommand::Fetch {
                recipient,
                fetch,
                reply,
            }
        })
    }

    /// Delete every queued envelope for `recipient` at or before `through`.
    ///
    /// Admits only calls whose verified [`CallContext`] principal equals `recipient`.
    pub fn ack_up_to(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient: DeviceNodeAid,
        through: MailboxSeq,
        reply: ReplyHandle<MailboxAckAnswer>,
    ) -> Answer {
        if caller_device_node(&ctx).ok().as_ref() != Some(&recipient) {
            return reply.stage(Err(RelayRefusal::UnauthorizedCaller));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| MailboxCommand::Ack {
            recipient,
            through,
            reply,
        })
    }
}
