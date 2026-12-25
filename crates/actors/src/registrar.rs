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
use std::future::ready;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::durable::{
    Decision, Entities, EntityError, EntityRef, OrdinaryCommandId, ReadOnlyEntities,
};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use keri::KeyStateSnapshot;
use mnesis_store::inbox::PolicyInbox;
use selo_bombay::{
    BadaRevisionReceipt, DeviceDirectoryPublication, DeviceStanding, DeviceStandingQuery,
    HandleClaim, HandleClaimReceipt, HandleResolution, NormalizedHandle, RegistrarCutNotice,
    RegistrarRefusal, VerifiedHandleRecord,
};
use selo_core::{ControllerAid, DeviceNodeAid, SenderAid, SequenceNo};
use selo_verify::{EndpointRoleStanding, VerificationPolicy, Verifier};

use crate::backend_call::asked;
use crate::bada_directory::{
    BadaDirectoryEntity, BadaDirectoryId, BadaDirectoryState, BadaRejection, DirectoryEntryLimit,
    DirectoryGrant, DirectoryStanding, PublishDirectoryGrant,
};
use crate::cbor::KelCborCodec;
use crate::device_mailbox::ReadTrustedSenders;
use crate::handle_entity::{
    ClaimHandleCommand, HandleAggregateId, HandleEntity, HandleRejection, HandleStanding,
};
use crate::registrar_cut::{AnnounceRegistrarCut, NoOpCutAnnouncer, RegistrarCutAnnouncer};
use crate::store_fault::StoreFault;
use crate::witness_quorum::WitnessTailStatus;

/// Answer to [`RegistrarIngress::claim_handle`].
pub type HandleClaimAnswer = Result<HandleClaimReceipt, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::publish_directory`].
pub type DirectoryPublishAnswer = Result<BadaRevisionReceipt, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::resolve_handle`].
pub type HandleResolutionAnswer = Result<HandleResolution, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::resolve_trusted_senders`].
pub type TrustedSendersAnswer = Result<Vec<SenderAid>, RegistrarRefusal>;

/// Answer to [`RegistrarIngress::device_standing`].
pub type DeviceStandingAnswer = Result<DeviceStanding, RegistrarRefusal>;

/// Verified controller key state paired with its witness-pool tail status (`R3-H2`).
#[derive(Clone, Debug)]
pub struct ResolvedControllerState {
    /// Verified controller key state at the longest `toad`-satisfied prefix.
    pub snapshot: KeyStateSnapshot,
    /// Whether an authenticated under-`toad` tail exists past `snapshot`.
    pub tail_status: WitnessTailStatus,
}

impl ResolvedControllerState {
    /// Wrap a clean, fully witnessed [`KeyStateSnapshot`].
    #[must_use]
    pub const fn clean(snapshot: KeyStateSnapshot) -> Self {
        Self {
            snapshot,
            tail_status: WitnessTailStatus::Clean,
        }
    }
}

/// Look up the current verified [`ResolvedControllerState`] of a controller from the
/// configured key-state backend (single-hub local log or multi-witness quorum pool).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveControllerKeyState {
    /// Controller whose witness-attested current key state is required.
    pub controller: ControllerAid,
}

impl OwnedItem for ResolveControllerKeyState {
    type Accepted = ResolvedControllerState;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Persist and enforce a root-signed `/end/role/cut` withdrawal of `device` by `controller`
/// (`R2-H3`, `R2-M1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordDeviceWithdrawal {
    /// Root controller that signed the `/end/role/cut` reply.
    pub controller: ControllerAid,
    /// Device endpoint named in the cut reply.
    pub device: DeviceNodeAid,
}

impl OwnedItem for RecordDeviceWithdrawal {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Default no-op revocation sink for local/non-meshed registrars without a mesh directory.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoOpRevocationSink;

impl Service<RecordDeviceWithdrawal, StoreFault> for NoOpRevocationSink {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _sink: Self,
        _operation: RecordDeviceWithdrawal,
    ) -> impl std::future::Future<Output = Outcome<RecordDeviceWithdrawal, StoreFault>> + Send + 'static
    {
        ready(Outcome::Completed(()))
    }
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
    directories: ReadOnlyEntities<BadaDirectoryEntity, Store, KelCborCodec>,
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
    pub const fn new(
        directories: ReadOnlyEntities<BadaDirectoryEntity, Store, KelCborCodec>,
    ) -> Self {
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
    /// Read a delegated device's current BADA directory standing under its root controller.
    DeviceStanding(DeviceStandingQuery),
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
    /// Outcome of [`RegistrarOperationKind::DeviceStanding`].
    DeviceStandingResolved(DeviceStandingAnswer),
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
pub struct RegistrarBackend<
    Store,
    KeyStates,
    Revocations = NoOpRevocationSink,
    CutAnnouncer = NoOpCutAnnouncer,
> where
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
    /// Post-commit sink enforcing durable device revocation and mesh eviction (`R2-M1`).
    pub revocations: Revocations,
    /// Announces device withdrawals once they are recorded.
    pub cut_announcer: CutAnnouncer,
}

impl<Store, KeyStates> RegistrarBackend<Store, KeyStates>
where
    Store: PolicyInbox + 'static,
{
    /// Construct a registrar backend with the default no-op revocation sink and announcer.
    #[must_use]
    pub const fn new(
        handles: Entities<HandleEntity, Store, KelCborCodec>,
        directories: Entities<BadaDirectoryEntity, Store, KelCborCodec>,
        key_states: KeyStates,
        entry_limit: DirectoryEntryLimit,
    ) -> Self {
        Self {
            handles,
            directories,
            key_states,
            entry_limit,
            revocations: NoOpRevocationSink,
            cut_announcer: NoOpCutAnnouncer,
        }
    }
}

impl<Store, KeyStates, CutAnnouncer>
    RegistrarBackend<Store, KeyStates, NoOpRevocationSink, CutAnnouncer>
where
    Store: PolicyInbox + 'static,
{
    /// Attach a durable mesh revocation sink enforced on every device `/end/role/cut`
    /// across `Changed`, `NoOp`, and recovered outcomes (`R2-M1`).
    #[must_use]
    pub fn with_revocations<R>(
        self,
        revocations: R,
    ) -> RegistrarBackend<Store, KeyStates, R, CutAnnouncer> {
        RegistrarBackend {
            handles: self.handles,
            directories: self.directories,
            key_states: self.key_states,
            entry_limit: self.entry_limit,
            revocations,
            cut_announcer: self.cut_announcer,
        }
    }
}

impl<Store, KeyStates, Revocations> RegistrarBackend<Store, KeyStates, Revocations>
where
    Store: PolicyInbox + 'static,
{
    /// Attach an announcer of device withdrawals.
    ///
    /// It is asked after each withdrawal is recorded. A withdrawal it could not announce stays
    /// recorded, and publishing the same cut again announces it again.
    #[must_use]
    pub fn with_cut_announcer<Announcer>(
        self,
        cut_announcer: Announcer,
    ) -> RegistrarBackend<Store, KeyStates, Revocations, Announcer> {
        RegistrarBackend {
            handles: self.handles,
            directories: self.directories,
            key_states: self.key_states,
            entry_limit: self.entry_limit,
            revocations: self.revocations,
            cut_announcer,
        }
    }
}

impl<Store, KeyStates, Revocations, CutAnnouncer> Clone
    for RegistrarBackend<Store, KeyStates, Revocations, CutAnnouncer>
where
    Store: PolicyInbox + 'static,
    KeyStates: Clone,
    Revocations: Clone,
    CutAnnouncer: Clone,
{
    fn clone(&self) -> Self {
        Self {
            handles: self.handles.clone(),
            directories: self.directories.clone(),
            key_states: self.key_states.clone(),
            entry_limit: self.entry_limit,
            revocations: self.revocations.clone(),
            cut_announcer: self.cut_announcer.clone(),
        }
    }
}

impl<Store, KeyStates, Revocations, CutAnnouncer> Service<RegistrarOperation, Infallible>
    for RegistrarBackend<Store, KeyStates, Revocations, CutAnnouncer>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
    KeyStates: Service<ResolveControllerKeyState, StoreFault> + Clone + 'static,
    Revocations: Service<RecordDeviceWithdrawal, StoreFault> + Clone + 'static,
    CutAnnouncer: RegistrarCutAnnouncer + Clone + 'static,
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
            RegistrarOperationKind::DeviceStanding(query) => {
                RegistrarOutcome::DeviceStandingResolved(backend.device_standing(query).await)
            }
        };
        Outcome::Completed(RegistrarSettlement { ticket, outcome })
    }
}

fn is_authenticated_withdrawal(
    publication: &DeviceDirectoryPublication,
    controller_state: &KeyStateSnapshot,
) -> bool {
    Verifier::new(VerificationPolicy::standard())
        .judge_endpoint_role_reply(
            publication.root_signed_reply.as_bytes(),
            Some(controller_state),
            |_claim| None,
        )
        .is_ok_and(|auth| auth.standing() == EndpointRoleStanding::Withdrawn)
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

impl<Store, KeyStates, Revocations, CutAnnouncer>
    RegistrarBackend<Store, KeyStates, Revocations, CutAnnouncer>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
    KeyStates: Service<ResolveControllerKeyState, StoreFault>,
    Revocations: Service<RecordDeviceWithdrawal, StoreFault>,
    CutAnnouncer: RegistrarCutAnnouncer,
{
    async fn fetch_root_key_state(
        &mut self,
        controller: &ControllerAid,
    ) -> Result<ResolvedControllerState, RegistrarRefusal> {
        let lookup = ResolveControllerKeyState {
            controller: controller.clone(),
        };
        let resolved = match asked(&mut self.key_states, lookup).await {
            Outcome::Completed(state) => state,
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                return Err(RegistrarRefusal::Unavailable);
            }
        };
        if resolved.snapshot.view().delegator().is_some() {
            return Err(RegistrarRefusal::UnauthorizedController);
        }
        Ok(resolved)
    }

    async fn claim_handle(&mut self, claim: HandleClaim) -> HandleClaimAnswer {
        let resolved = self.fetch_root_key_state(&claim.controller).await?;
        // R3-H2: Refuse handle claims while an authenticated rotation tail is pending.
        if resolved.tail_status != WitnessTailStatus::Clean {
            return Err(RegistrarRefusal::Unavailable);
        }
        let receipt = HandleClaimReceipt {
            handle: claim.handle.clone(),
            controller: claim.controller.clone(),
        };
        let entity = self
            .handles
            .get(HandleAggregateId::from(claim.handle.clone()));
        let command = ClaimHandleCommand {
            claim: claim.clone(),
            controller_state: resolved.snapshot,
        };
        match entity.handle(command).await {
            Ok(Decision::Changed(_) | Decision::NoOp(_)) => Ok(receipt),
            Ok(Decision::Rejected(rejection)) => Err(handle_rejection_to_wire(rejection)),
            Err(EntityError::Uncertain { command, .. }) => {
                self.recover_handle_claim(&entity, command, &claim, receipt)
                    .await
            }
            Err(_) => Err(RegistrarRefusal::Unavailable),
        }
    }

    async fn recover_handle_claim(
        &mut self,
        entity: &EntityRef<HandleEntity, Store, KelCborCodec>,
        command: OrdinaryCommandId,
        claim: &HandleClaim,
        receipt: HandleClaimReceipt,
    ) -> HandleClaimAnswer {
        if let Ok(Some(_recorded)) = entity.recover(command, &[]).await {
            return Ok(receipt);
        }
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
        let resolved = self.fetch_root_key_state(&publication.controller).await?;
        // R3-H2: Under PendingTail, allow ONLY `/end/role/cut` (Withdrawn) signed by the
        // last fully witnessed key; refuse `/end/role/add` fail-closed.
        if resolved.tail_status != WitnessTailStatus::Clean
            && !is_authenticated_withdrawal(&publication, &resolved.snapshot)
        {
            return Err(RegistrarRefusal::Unavailable);
        }
        let kel_sn = SequenceNo::from(resolved.snapshot.view().last_establishment().sn);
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
            controller_state: resolved.snapshot,
            entry_limit: self.entry_limit,
        };
        let committed_state = match entity.handle(command).await {
            Ok(Decision::Changed(state) | Decision::NoOp(state)) => state,
            Ok(Decision::Rejected(rejection)) => return Err(bada_rejection_to_wire(&rejection)),
            Err(EntityError::Uncertain { command, .. }) => {
                self.recover_directory_publish(&entity, command, &publication)
                    .await?
            }
            Err(_) => return Err(RegistrarRefusal::Unavailable),
        };
        // R2-M1: Enforce idempotent revocation on Changed, NoOp, AND recovered outcomes
        // before acknowledging success to the caller.
        self.enforce_device_withdrawal(&publication, &committed_state, kel_sn)
            .await?;
        Ok(receipt)
    }

    async fn recover_directory_publish(
        &mut self,
        entity: &EntityRef<BadaDirectoryEntity, Store, KelCborCodec>,
        command: OrdinaryCommandId,
        publication: &DeviceDirectoryPublication,
    ) -> Result<BadaDirectoryState, RegistrarRefusal> {
        if let Ok(Some(_recorded)) = entity.recover(command, &[]).await
            && let Ok(state) = entity.state().await
        {
            return Ok(state);
        }
        match entity.state().await {
            Ok(state)
                if state
                    .records()
                    .any(|record| record.root_signed_reply == publication.root_signed_reply) =>
            {
                Ok(state)
            }
            Ok(_) | Err(_) => Err(RegistrarRefusal::CommitUncertain),
        }
    }

    async fn enforce_device_withdrawal(
        &mut self,
        publication: &DeviceDirectoryPublication,
        state: &BadaDirectoryState,
        kel_sn: SequenceNo,
    ) -> Result<(), RegistrarRefusal> {
        let withdrawn_device = state.records().find_map(|record| {
            if record.root_signed_reply == publication.root_signed_reply
                && record.standing == DirectoryStanding::Withdrawn
                && let DirectoryGrant::Device(device) = &record.grant
            {
                Some(device.clone())
            } else {
                None
            }
        });
        let Some(device) = withdrawn_device else {
            return Ok(());
        };
        match asked(
            &mut self.revocations,
            RecordDeviceWithdrawal {
                controller: publication.controller.clone(),
                device: device.clone(),
            },
        )
        .await
        {
            Outcome::Completed(()) => {
                let notice =
                    RegistrarCutNotice::new(publication.controller.clone(), device, kel_sn);
                self.announce_cut(notice).await;
                Ok(())
            }
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                Err(RegistrarRefusal::Unavailable)
            }
        }
    }

    /// Announce a recorded withdrawal.
    ///
    /// The announcement carries no authority, so a lost one does not fail the withdrawal it
    /// follows: the directory already answers that the device is withdrawn.
    async fn announce_cut(&mut self, notice: RegistrarCutNotice) {
        match asked(&mut self.cut_announcer, AnnounceRegistrarCut { notice }).await {
            Outcome::Completed(()) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {}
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

    async fn device_standing(&mut self, query: DeviceStandingQuery) -> DeviceStandingAnswer {
        let entity = self
            .directories
            .get(BadaDirectoryId::from(query.controller));
        match entity.state().await {
            Ok(state) => match state.record_of(&DirectoryGrant::Device(query.device)) {
                Some(record) => Ok(match record.standing {
                    DirectoryStanding::Listed => DeviceStanding::Listed,
                    DirectoryStanding::Withdrawn => DeviceStanding::Withdrawn,
                }),
                None => Ok(DeviceStanding::Unlisted),
            },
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
    /// Query a delegated device's current BADA directory standing.
    DeviceStanding {
        /// Root controller and device to check.
        query: DeviceStandingQuery,
        /// Answers the caller.
        reply: CallReply<DeviceStandingAnswer>,
    },
}

#[derive(Debug)]
enum PendingRegistrarReply {
    ClaimHandle(CallReply<HandleClaimAnswer>),
    PublishDirectory(CallReply<DirectoryPublishAnswer>),
    ResolveHandle(CallReply<HandleResolutionAnswer>),
    ResolveTrustedSenders(CallReply<TrustedSendersAnswer>),
    DeviceStanding(CallReply<DeviceStandingAnswer>),
}

impl PendingRegistrarReply {
    fn refuse_unavailable(self) -> Answer {
        match self {
            Self::ClaimHandle(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::PublishDirectory(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::ResolveHandle(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::ResolveTrustedSenders(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
            Self::DeviceStanding(reply) => reply.respond(Err(RegistrarRefusal::Unavailable)),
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
            (Self::DeviceStanding(reply), RegistrarOutcome::DeviceStandingResolved(answer)) => {
                reply.respond(answer)
            }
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
            RegistrarCommand::DeviceStanding { query, reply } => (
                RegistrarOperationKind::DeviceStanding(query),
                PendingRegistrarReply::DeviceStanding(reply),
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

    /// Read-only lookup of a delegated device's current BADA directory standing (`OperationMutability::ReadOnly`).
    pub fn device_standing(
        &self,
        query: DeviceStandingQuery,
        reply: ReplyHandle<DeviceStandingAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            RegistrarCommand::DeviceStanding { query, reply }
        })
    }
}
