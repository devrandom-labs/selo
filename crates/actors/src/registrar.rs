//! Registrar role actors (`RegistrarIngress`, `RegistrarWorker`, `RegistrarBackend`) and
//! direct [`HostedDirectoryAllowlists`] lookup over [`BadaDirectoryEntity`].
//!
//! `RegistrarIngress` serves `selo.registrar` over `wire = "binary"`:
//! - `claim_handle` and `publish_directory` fetch the controller's current verified
//!   [`KeyStateSnapshot`] via [`ResolveControllerKeyState`] (backed by single-hub
//!   [`crate::KelReadKeyStates`] on personal hubs or multi-witness
//!   [`crate::WitnessQuorumKeyStates`] on cloud registrars, refusing delegated controllers
//!   and stale/rotated keys), then commit through [`HandleEntity`] or [`BadaDirectoryEntity`]
//!   with automatic [`EntityError::Uncertain`] recovery;
//! - `resolve_handle` and `resolve_trusted_senders` take `&self`, giving `OperationMutability::ReadOnly`
//!   so `RemoteFanOutRef<RegistrarIngress>` works natively.

use std::collections::BTreeMap;
use std::convert::Infallible;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::durable::{Decision, Entities, EntityError, EntityRef};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use keri::KeyStateSnapshot;
use mnesis_store::inbox::PolicyInbox;
use selo_bombay::{
    BadaRevisionReceipt, DeviceDirectoryPublication, HandleClaim, HandleClaimReceipt,
    HandleResolution, NormalizedHandle, RegistrarRefusal, VerifiedHandleRecord,
};
use selo_core::{ControllerAid, SenderAid, SequenceNo};

use crate::backend_call::asked;
use crate::bada_directory::{
    BadaDirectoryEntity, BadaDirectoryId, BadaRejection, DirectoryEntryLimit, PublishDirectoryGrant,
};
use crate::cbor::KelCborCodec;
use crate::device_mailbox::ReadTrustedSenders;
use crate::handle_entity::{
    ClaimHandleCommand, HandleAggregateId, HandleEntity, HandleRejection, HandleStanding,
};
use crate::store_fault::StoreFault;

/// Answer to [`RegistrarIngress::claim_handle`].
pub type HandleClaimAnswer = Result<HandleClaimReceipt, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::publish_directory`].
pub type DirectoryPublishAnswer = Result<BadaRevisionReceipt, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::resolve_handle`].
pub type HandleResolutionAnswer = Result<HandleResolution, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::resolve_trusted_senders`].
pub type TrustedSendersAnswer = Result<Vec<SenderAid>, RegistrarRefusal>;

/// Look up the current verified [`KeyStateSnapshot`] of a controller from the configured
/// key-state backend (single-hub local log or multi-witness quorum pool).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveControllerKeyState {
    /// Controller whose witness-attested current key state is required.
    pub controller: ControllerAid,
}

impl OwnedItem for ResolveControllerKeyState {
    type Accepted = KeyStateSnapshot;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Reads [`crate::TrustedMailboxSenders`] directly from hosted [`BadaDirectoryEntity`] aggregates.
///
/// Plugs directly into [`crate::FailSafeOwnershipResolver`] when Registrar and Relay share
/// one process (e.g. single-box or Desktop hub).
#[derive(Debug)]
pub struct HostedDirectoryAllowlists<Store>
where
    Store: PolicyInbox + 'static,
{
    directories: Entities<BadaDirectoryEntity, Store, KelCborCodec>,
}

impl<Store: PolicyInbox + 'static> Clone for HostedDirectoryAllowlists<Store> {
    fn clone(&self) -> Self {
        Self {
            directories: self.directories.clone(),
        }
    }
}

impl<Store> HostedDirectoryAllowlists<Store>
where
    Store: PolicyInbox + 'static,
{
    /// Read allowlists from `directories`.
    #[must_use]
    pub const fn new(directories: Entities<BadaDirectoryEntity, Store, KelCborCodec>) -> Self {
        Self { directories }
    }
}

impl<Store> Service<ReadTrustedSenders, StoreFault> for HostedDirectoryAllowlists<Store>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: ReadTrustedSenders,
    ) -> Outcome<ReadTrustedSenders, StoreFault> {
        let id = BadaDirectoryId::from(operation.controller.clone());
        match service.directories.get(id).state().await {
            Ok(state) => Outcome::Completed(state.trusted_mailbox_senders()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

/// Distinguishes one in-flight registrar operation held by [`RegistrarWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RegistrarTicket(u64);

impl RegistrarTicket {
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

/// Which registrar operation [`RegistrarWorker`] runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistrarOperationKind {
    /// Claim an unclaimed handle with a root-signed reply.
    ClaimHandle(Box<HandleClaim>),
    /// Publish a root-signed BADA endpoint-role reply to a controller's directory.
    PublishDirectory(Box<DeviceDirectoryPublication>),
    /// Resolve current handle ownership.
    ResolveHandle(NormalizedHandle),
    /// Read a controller's currently allowlisted trusted mailbox senders.
    ResolveTrustedSenders(ControllerAid),
}

/// One ticketed registrar operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrarOperation {
    /// Identifies the awaiting caller.
    pub ticket: RegistrarTicket,
    /// Operation to run.
    pub kind: RegistrarOperationKind,
}

/// Wire-ready answer produced when a [`RegistrarOperation`] settles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistrarOutcome {
    /// Outcome of [`RegistrarOperationKind::ClaimHandle`].
    HandleClaimed(HandleClaimAnswer),
    /// Outcome of [`RegistrarOperationKind::PublishDirectory`].
    DirectoryPublished(DirectoryPublishAnswer),
    /// Outcome of [`RegistrarOperationKind::ResolveHandle`].
    HandleResolved(HandleResolutionAnswer),
    /// Outcome of [`RegistrarOperationKind::ResolveTrustedSenders`].
    TrustedSendersResolved(TrustedSendersAnswer),
}

/// Settled [`RegistrarOperation`] paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrarSettlement {
    /// Identifies the awaiting caller.
    pub ticket: RegistrarTicket,
    /// Wire-ready answer for that caller.
    pub outcome: RegistrarOutcome,
}

impl OwnedItem for RegistrarOperation {
    type Accepted = RegistrarSettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// Hosted aggregate backend serving every operation of [`RegistrarIngress`].
#[derive(Debug)]
pub struct RegistrarBackend<Store, KeyStates>
where
    Store: PolicyInbox + 'static,
{
    /// Hosted [`HandleEntity`] aggregates.
    pub handles: Entities<HandleEntity, Store, KelCborCodec>,
    /// Hosted [`BadaDirectoryEntity`] aggregates.
    pub directories: Entities<BadaDirectoryEntity, Store, KelCborCodec>,
    /// Fetches live witness-quorum key states for controllers.
    pub key_states: KeyStates,
    /// Maximum directory entries kept per controller.
    pub entry_limit: DirectoryEntryLimit,
}

impl<Store, KeyStates> Clone for RegistrarBackend<Store, KeyStates>
where
    Store: PolicyInbox + 'static,
    KeyStates: Clone,
{
    fn clone(&self) -> Self {
        Self {
            handles: self.handles.clone(),
            directories: self.directories.clone(),
            key_states: self.key_states.clone(),
            entry_limit: self.entry_limit,
        }
    }
}

impl<Store, KeyStates> Service<RegistrarOperation, Infallible>
    for RegistrarBackend<Store, KeyStates>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
    KeyStates: Service<ResolveControllerKeyState, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut backend: Self,
        operation: RegistrarOperation,
    ) -> Outcome<RegistrarOperation, Infallible> {
        let ticket = operation.ticket;
        let outcome = match operation.kind {
            RegistrarOperationKind::ClaimHandle(claim) => {
                RegistrarOutcome::HandleClaimed(backend.claim_handle(*claim).await)
            }
            RegistrarOperationKind::PublishDirectory(publication) => {
                RegistrarOutcome::DirectoryPublished(backend.publish_directory(*publication).await)
            }
            RegistrarOperationKind::ResolveHandle(handle) => {
                RegistrarOutcome::HandleResolved(backend.resolve_handle(handle).await)
            }
            RegistrarOperationKind::ResolveTrustedSenders(controller) => {
                RegistrarOutcome::TrustedSendersResolved(
                    backend.resolve_trusted_senders(controller).await,
                )
            }
        };
        Outcome::Completed(RegistrarSettlement { ticket, outcome })
    }
}

fn handle_rejection_to_wire(rejection: HandleRejection) -> RegistrarRefusal {
    match rejection {
        HandleRejection::AlreadyTaken { holder } => RegistrarRefusal::HandleTaken { holder },
        HandleRejection::AlreadyClaimedDifferently => RegistrarRefusal::StaleOrReplayedClaim,
        HandleRejection::InvalidReplyFrame
        | HandleRejection::RouteMismatch
        | HandleRejection::BindingMismatch => RegistrarRefusal::InvalidClaimBinding,
        HandleRejection::DelegatedControllerNotRoot | HandleRejection::UnauthorizedSignature => {
            RegistrarRefusal::UnauthorizedController
        }
    }
}

fn bada_rejection_to_wire(rejection: &BadaRejection) -> RegistrarRefusal {
    match rejection {
        BadaRejection::StaleOrReplayed => RegistrarRefusal::StaleOrReplayedClaim,
        BadaRejection::OtherController { .. }
        | BadaRejection::UnknownRole { .. }
        | BadaRejection::Endpoint(_) => RegistrarRefusal::InvalidClaimBinding,
        BadaRejection::EntryLimitReached { .. } => RegistrarRefusal::QuotaExceeded,
        BadaRejection::Reply(_) => RegistrarRefusal::UnauthorizedController,
    }
}

impl<Store, KeyStates> RegistrarBackend<Store, KeyStates>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
    KeyStates: Service<ResolveControllerKeyState, StoreFault>,
{
    async fn fetch_root_key_state(
        &mut self,
        controller: &ControllerAid,
    ) -> Result<KeyStateSnapshot, RegistrarRefusal> {
        let lookup = ResolveControllerKeyState {
            controller: controller.clone(),
        };
        let state = match asked(&mut self.key_states, lookup).await {
            Outcome::Completed(snapshot) => snapshot,
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                return Err(RegistrarRefusal::Unavailable);
            }
        };
        if state.view().delegator().is_some() {
            return Err(RegistrarRefusal::UnauthorizedController);
        }
        Ok(state)
    }

    async fn claim_handle(&mut self, claim: HandleClaim) -> HandleClaimAnswer {
        let controller_state = self.fetch_root_key_state(&claim.controller).await?;
        let receipt = HandleClaimReceipt {
            handle: claim.handle.clone(),
            controller: claim.controller.clone(),
        };
        let entity = self
            .handles
            .get(HandleAggregateId::from(claim.handle.clone()));
        let command = ClaimHandleCommand {
            claim: claim.clone(),
            controller_state,
        };
        match entity.handle(command).await {
            Ok(Decision::Changed(_) | Decision::NoOp(_)) => Ok(receipt),
            Ok(Decision::Rejected(rejection)) => Err(handle_rejection_to_wire(rejection)),
            Err(EntityError::Uncertain { .. }) => {
                self.recover_handle_claim(&entity, &claim, receipt).await
            }
            Err(_) => Err(RegistrarRefusal::Unavailable),
        }
    }

    async fn recover_handle_claim(
        &mut self,
        entity: &EntityRef<HandleEntity, Store, KelCborCodec>,
        claim: &HandleClaim,
        receipt: HandleClaimReceipt,
    ) -> HandleClaimAnswer {
        match entity.state().await {
            Ok(HandleStanding::Claimed(held))
                if held.controller == claim.controller
                    && held.root_signed_reply == claim.root_signed_reply =>
            {
                Ok(receipt)
            }
            Ok(HandleStanding::Claimed(held)) if held.controller != claim.controller => {
                Err(RegistrarRefusal::HandleTaken {
                    holder: held.controller,
                })
            }
            Ok(_) | Err(_) => Err(RegistrarRefusal::CommitUncertain),
        }
    }

    async fn publish_directory(
        &mut self,
        publication: DeviceDirectoryPublication,
    ) -> DirectoryPublishAnswer {
        let controller_state = self.fetch_root_key_state(&publication.controller).await?;
        let kel_sn = SequenceNo::from(controller_state.view().last_establishment().sn);
        let receipt = BadaRevisionReceipt {
            controller: publication.controller.clone(),
            kel_sn,
        };
        let entity = self
            .directories
            .get(BadaDirectoryId::from(publication.controller.clone()));
        let command = PublishDirectoryGrant {
            controller: publication.controller.clone(),
            root_signed_reply: publication.root_signed_reply.clone(),
            controller_state,
            entry_limit: self.entry_limit,
        };
        match entity.handle(command).await {
            Ok(Decision::Changed(_) | Decision::NoOp(_)) => Ok(receipt),
            Ok(Decision::Rejected(rejection)) => Err(bada_rejection_to_wire(&rejection)),
            Err(EntityError::Uncertain { .. }) => {
                self.recover_directory_publish(&entity, &publication, receipt)
                    .await
            }
            Err(_) => Err(RegistrarRefusal::Unavailable),
        }
    }

    async fn recover_directory_publish(
        &mut self,
        entity: &EntityRef<BadaDirectoryEntity, Store, KelCborCodec>,
        publication: &DeviceDirectoryPublication,
        receipt: BadaRevisionReceipt,
    ) -> DirectoryPublishAnswer {
        match entity.state().await {
            Ok(state)
                if state
                    .records()
                    .any(|record| record.root_signed_reply == publication.root_signed_reply) =>
            {
                Ok(receipt)
            }
            Ok(_) | Err(_) => Err(RegistrarRefusal::CommitUncertain),
        }
    }

    async fn resolve_handle(&mut self, handle: NormalizedHandle) -> HandleResolutionAnswer {
        let entity = self.handles.get(HandleAggregateId::from(handle));
        match entity.state().await {
            Ok(HandleStanding::Available) => Ok(HandleResolution::Unclaimed),
            Ok(HandleStanding::Claimed(record)) => Ok(HandleResolution::Claimed {
                record: Box::new(VerifiedHandleRecord {
                    handle: record.handle,
                    controller: record.controller,
                    root_signed_reply: record.root_signed_reply,
                }),
            }),
            Err(_) => Err(RegistrarRefusal::Unavailable),
        }
    }

    async fn resolve_trusted_senders(&mut self, controller: ControllerAid) -> TrustedSendersAnswer {
        let entity = self.directories.get(BadaDirectoryId::from(controller));
        match entity.state().await {
            Ok(state) => Ok(state.trusted_mailbox_senders().iter().cloned().collect()),
            Err(_) => Err(RegistrarRefusal::Unavailable),
        }
    }
}

/// Validated registrar call forwarded from [`RegistrarIngress`] to [`RegistrarWorker`].
#[derive(Debug)]
pub enum RegistrarCommand {
    /// Claim an unclaimed handle.
    ClaimHandle {
        /// Handle claim and root-signed reply.
        claim: Box<HandleClaim>,
        /// Answers the claimant.
        reply: CallReply<HandleClaimAnswer>,
    },
    /// Publish a root-signed BADA directory update.
    PublishDirectory {
        /// Directory publication and root-signed reply.
        publication: Box<DeviceDirectoryPublication>,
        /// Answers the publisher.
        reply: CallReply<DirectoryPublishAnswer>,
    },
    /// Resolve current ownership of a handle.
    ResolveHandle {
        /// Canonical handle.
        handle: NormalizedHandle,
        /// Answers the resolver.
        reply: CallReply<HandleResolutionAnswer>,
    },
    /// Resolve the controller's currently allowlisted trusted mailbox senders.
    ResolveTrustedSenders {
        /// Controller identifier.
        controller: ControllerAid,
        /// Answers the resolver.
        reply: CallReply<TrustedSendersAnswer>,
    },
}

#[derive(Debug)]
enum PendingRegistrarReply {
    ClaimHandle(CallReply<HandleClaimAnswer>),
    PublishDirectory(CallReply<DirectoryPublishAnswer>),
    ResolveHandle(CallReply<HandleResolutionAnswer>),
    ResolveTrustedSenders(CallReply<TrustedSendersAnswer>),
}

impl PendingRegistrarReply {
    fn refuse_unavailable(self) -> Answer {
        match self {
            Self::ClaimHandle(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::PublishDirectory(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::ResolveHandle(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::ResolveTrustedSenders(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
        }
    }

    fn settle(self, outcome: RegistrarOutcome) -> Answer {
        match (self, outcome) {
            (Self::ClaimHandle(reply), RegistrarOutcome::HandleClaimed(answer)) => {
                reply.respond(answer)
            }
            (Self::PublishDirectory(reply), RegistrarOutcome::DirectoryPublished(answer)) => {
                reply.respond(answer)
            }
            (Self::ResolveHandle(reply), RegistrarOutcome::HandleResolved(answer)) => {
                reply.respond(answer)
            }
            (
                Self::ResolveTrustedSenders(reply),
                RegistrarOutcome::TrustedSendersResolved(answer),
            ) => reply.respond(answer),
            (pending, _) => pending.refuse_unavailable(),
        }
    }
}

#[derive(Debug)]
struct RegistrarTicketCounter {
    next: Option<RegistrarTicket>,
}

impl RegistrarTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(RegistrarTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<RegistrarTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(RegistrarTicket::new);
        Some(issued)
    }
}

type RegistrarSettled = Outcome<RegistrarOperation, Infallible>;
type RegistrarWorkerEvent = EventLayer<RegistrarSettled, User<MailAddr, RegistrarCommand>>;

/// Runs bounded concurrent registrar operations for [`RegistrarIngress`].
#[derive(Debug)]
pub struct RegistrarWorker {
    in_flight: MailboxCapacity,
    tickets: RegistrarTicketCounter,
    awaiting: BTreeMap<RegistrarTicket, PendingRegistrarReply>,
}

impl RegistrarWorker {
    /// A worker running at most `in_flight` concurrent registrar operations.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: RegistrarTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, command: RegistrarCommand) -> Result<RegistrarOperation, Answer> {
        let (kind, pending) = match command {
            RegistrarCommand::ClaimHandle { claim, reply } => (
                RegistrarOperationKind::ClaimHandle(claim),
                PendingRegistrarReply::ClaimHandle(reply),
            ),
            RegistrarCommand::PublishDirectory { publication, reply } => (
                RegistrarOperationKind::PublishDirectory(publication),
                PendingRegistrarReply::PublishDirectory(reply),
            ),
            RegistrarCommand::ResolveHandle { handle, reply } => (
                RegistrarOperationKind::ResolveHandle(handle),
                PendingRegistrarReply::ResolveHandle(reply),
            ),
            RegistrarCommand::ResolveTrustedSenders { controller, reply } => (
                RegistrarOperationKind::ResolveTrustedSenders(controller),
                PendingRegistrarReply::ResolveTrustedSenders(reply),
            ),
        };
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(pending.refuse_unavailable());
        };
        drop(self.awaiting.insert(ticket, pending));
        Ok(RegistrarOperation { ticket, kind })
    }

    fn answer(&mut self, settled: RegistrarSettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|pending| pending.settle(settlement.outcome))
    }
}

impl BehaviorBase for RegistrarWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for RegistrarWorker {
    type Protocol = MessageProtocol<MailAddr, RegistrarCommand>;
    type Event = RegistrarWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<RegistrarOperation, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: RegistrarWorkerEvent) -> BehaviorActed<Self> {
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

/// Remote ingress actor serving `selo.registrar` over `wire = "binary"`.
#[derive(Debug)]
pub struct RegistrarIngress {
    worker: ActorRef<StopOnShutdown<RegistrarWorker>>,
}

impl RegistrarIngress {
    /// Construct a registrar ingress backed by `worker`.
    #[must_use]
    pub const fn new(worker: ActorRef<StopOnShutdown<RegistrarWorker>>) -> Self {
        Self { worker }
    }
}

#[bombay::actor(remote = "selo.registrar", wire = "binary")]
impl RegistrarIngress {
    /// Claim an unclaimed handle using a root-signed `/selo/handle/claim` reply.
    pub fn claim_handle(
        &mut self,
        claim: HandleClaim,
        reply: ReplyHandle<HandleClaimAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            RegistrarCommand::ClaimHandle {
                claim: Box::new(claim),
                reply,
            }
        })
    }

    /// Publish a root-signed BADA endpoint-role reply to a controller's directory.
    pub fn publish_directory(
        &mut self,
        publication: DeviceDirectoryPublication,
        reply: ReplyHandle<DirectoryPublishAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            RegistrarCommand::PublishDirectory {
                publication: Box::new(publication),
                reply,
            }
        })
    }

    /// Read-only resolution of a handle's current owner and signed proof.
    pub fn resolve_handle(
        &self,
        handle: NormalizedHandle,
        reply: ReplyHandle<HandleResolutionAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            RegistrarCommand::ResolveHandle { handle, reply }
        })
    }

    /// Read-only resolution of a controller's currently allowlisted trusted mailbox senders.
    pub fn resolve_trusted_senders(
        &self,
        controller: ControllerAid,
        reply: ReplyHandle<TrustedSendersAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            RegistrarCommand::ResolveTrustedSenders { controller, reply }
        })
    }
}
