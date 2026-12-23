//! Watcher role (`WatcherIngress`, `WatcherWorker`, `WitnessSyncCoordinator`) and
//! Verified-Signature Duplicity Discrimination (`LLD §4.2.4`).
//!
//! When two witnesses serve differing frames at `(subject, sn)`:
//! - A frame that fails controller signature authentication is classified as
//!   [`WitnessFault::InvalidFrameServed`] and NEVER convicts or evicts the controller;
//! - A legal KERI recovery rotation is classified as [`FrameComparisonVerdict::SupersedingRecovery`]
//!   and NEVER convicts or evicts the controller;
//! - ONLY two cryptographically verified controller-signed conflicting frames commit to
//!   [`DuplicityEntity`] and trigger [`EvictController`] (`MeshControl::evict_principal`).

use std::collections::BTreeMap;
use std::convert::Infallible;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, OwnedItem, SendLayer, User,
};
use bombay::durable::{Decision, Entities};
use bombay::prelude::{ActorRef, Answer, CallReply, MailAddr, ReplyHandle, StopOnShutdown};
use bombay::remote::{MeshControl, MeshIdentity};
use keri::KeyStateSnapshot;
use mnesis_store::inbox::PolicyInbox;
use selo_bombay::{
    DuplicityEvidence, DuplicityStanding, WatcherRefusal, controller_mesh_principal,
};
use selo_core::{CesrFrame, ControllerAid, InfraNodeAid, SequenceNo};
use selo_verify::ServedFrameSlot;

use crate::backend_call::asked;
use crate::cbor::KelCborCodec;
use crate::duplicity_entity::{
    DuplicityAggregateId, DuplicityEntity, DuplicityRejection, RecordVerifiedDuplicity,
};
use crate::store_fault::StoreFault;

/// Answer to [`WatcherIngress::query_standing`].
pub type DuplicityStandingAnswer = Result<DuplicityStanding, WatcherRefusal>;

/// Evict an equivocating controller's sessions and cached routes from the mesh.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvictController {
    /// Controller proven duplicitous.
    pub controller: ControllerAid,
    /// Minimum authority revision fenced on eviction.
    pub min_authority_revision: u64,
}

impl OwnedItem for EvictController {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Evicts duplicitous controllers through Bombay's runtime [`MeshControl`].
#[derive(Debug)]
pub struct MeshPrincipalEvictor<Id: MeshIdentity> {
    control: MeshControl<Id>,
}

impl<Id: MeshIdentity> Clone for MeshPrincipalEvictor<Id> {
    fn clone(&self) -> Self {
        Self {
            control: self.control.clone(),
        }
    }
}

impl<Id: MeshIdentity> MeshPrincipalEvictor<Id> {
    /// Evict duplicitous principals using `control`.
    #[must_use]
    pub const fn new(control: MeshControl<Id>) -> Self {
        Self { control }
    }
}

impl<Id: MeshIdentity + 'static> Service<EvictController, StoreFault> for MeshPrincipalEvictor<Id> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        evictor: Self,
        operation: EvictController,
    ) -> Outcome<EvictController, StoreFault> {
        let principal = match controller_mesh_principal(&operation.controller) {
            Ok(principal) => principal,
            Err(err) => {
                return Outcome::Rejected {
                    operation,
                    reason: StoreFault::new(err),
                };
            }
        };
        let _report = evictor
            .control
            .evict_principal(principal, operation.min_authority_revision)
            .await;
        Outcome::Completed(())
    }
}

/// Fault attributed to a witness that served an invalid or malformed frame, never to the controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WitnessFault {
    /// One named witness served a malformed or invalidly signed frame.
    InvalidFrameServed {
        /// Witness that served the faulty frame.
        witness: InfraNodeAid,
        /// Controller the frame claimed to belong to.
        subject: ControllerAid,
        /// Sequence number at which the faulty frame was served.
        sn: SequenceNo,
    },
    /// Both witnesses served malformed or invalidly signed frames.
    BothFramesInvalid {
        /// First witness.
        first_witness: InfraNodeAid,
        /// Second witness.
        second_witness: InfraNodeAid,
        /// Controller named.
        subject: ControllerAid,
        /// Sequence number at which the faulty frames were served.
        sn: SequenceNo,
    },
}

/// Compare two frames served by two witnesses for the same successor position of `prior_state`.
#[derive(Clone, Debug)]
pub struct CompareServedFrames {
    /// Controller whose successor event is compared.
    pub subject: ControllerAid,
    /// Accepted key state immediately preceding both frames.
    pub prior_state: KeyStateSnapshot,
    /// Witness that served `first_frame`.
    pub first_witness: InfraNodeAid,
    /// Frame served by `first_witness`.
    pub first_frame: CesrFrame,
    /// Witness that served `second_frame`.
    pub second_witness: InfraNodeAid,
    /// Frame served by `second_witness`.
    pub second_frame: CesrFrame,
}

/// Adjudicated result of comparing two witness-served frames at the same `(subject, sn)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrameComparisonVerdict {
    /// Both witnesses served the same authenticated event.
    Consistent,
    /// One witness served a legal KERI superseding recovery rotation; no duplicity occurred.
    SupersedingRecovery {
        /// Witness that served the winning recovery frame.
        winner_witness: InfraNodeAid,
        /// The winning recovery frame.
        winning_frame: CesrFrame,
    },
    /// One or both witnesses served a forged/corrupt frame; controller is NOT evicted.
    WitnessFaulted(WitnessFault),
    /// Both frames are controller-signed and conflicting; committed to [`DuplicityEntity`] and
    /// evicted via [`EvictController`].
    ControllerDuplicitous {
        /// Durable duplicity evidence recorded.
        evidence: Box<DuplicityEvidence>,
        /// Whether mesh principal eviction completed cleanly.
        eviction_confirmed: bool,
    },
    /// A delegated rotation contest needs delegator chain evidence before adjudicating.
    DelegationEvidenceRequired,
}

impl OwnedItem for CompareServedFrames {
    type Accepted = FrameComparisonVerdict;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Coordinates witness-served frame comparison, durable [`DuplicityEntity`] recording, and
/// controller eviction strictly under the Verified-Signature Duplicity Discrimination Law.
#[derive(Debug)]
pub struct WitnessSyncCoordinator<Store, Evictor>
where
    Store: PolicyInbox + 'static,
{
    /// Hosted [`DuplicityEntity`] aggregates.
    pub duplicity: Entities<DuplicityEntity, Store, KelCborCodec>,
    /// Evicts principals proven duplicitous.
    pub evictor: Evictor,
}

impl<Store, Evictor> Clone for WitnessSyncCoordinator<Store, Evictor>
where
    Store: PolicyInbox + 'static,
    Evictor: Clone,
{
    fn clone(&self) -> Self {
        Self {
            duplicity: self.duplicity.clone(),
            evictor: self.evictor.clone(),
        }
    }
}

impl<Store, Evictor> Service<CompareServedFrames, Infallible>
    for WitnessSyncCoordinator<Store, Evictor>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
    Evictor: Service<EvictController, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut coordinator: Self,
        operation: CompareServedFrames,
    ) -> Outcome<CompareServedFrames, Infallible> {
        let next_sn = operation
            .prior_state
            .view()
            .sn()
            .value()
            .checked_add(1)
            .map_or(SequenceNo::new(u128::MAX), SequenceNo::new);
        let entity = coordinator
            .duplicity
            .get(DuplicityAggregateId::from(operation.subject.clone()));
        let command = RecordVerifiedDuplicity {
            subject: operation.subject.clone(),
            prior_state: operation.prior_state.clone(),
            first: operation.first_frame.clone(),
            second: operation.second_frame.clone(),
        };
        match entity.handle(command).await {
            Ok(Decision::Changed(state) | Decision::NoOp(state)) => {
                let DuplicityStanding::Duplicitous { evidence } = state.standing().clone() else {
                    return Outcome::Rejected {
                        operation,
                        reason: StoreFault::new(std::io::Error::other(
                            "duplicity aggregate accepted without recording evidence",
                        )),
                    };
                };
                let Some(min_authority_revision) = u64::try_from(evidence.sn.value())
                    .ok()
                    .and_then(|sn| sn.checked_add(1))
                else {
                    return Outcome::Rejected {
                        operation,
                        reason: StoreFault::new(std::io::Error::other(
                            "duplicity sequence number exceeds eviction authority revision range",
                        )),
                    };
                };
                let eviction = asked(
                    &mut coordinator.evictor,
                    EvictController {
                        controller: operation.subject,
                        min_authority_revision,
                    },
                )
                .await;
                let eviction_confirmed = matches!(eviction, Outcome::Completed(()));
                Outcome::Completed(FrameComparisonVerdict::ControllerDuplicitous {
                    evidence,
                    eviction_confirmed,
                })
            }
            Ok(Decision::Rejected(rejection)) => classify_rejection(operation, next_sn, rejection),
            Err(err) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

fn classify_rejection(
    operation: CompareServedFrames,
    sn: SequenceNo,
    rejection: DuplicityRejection,
) -> Outcome<CompareServedFrames, Infallible> {
    match rejection {
        DuplicityRejection::Consistent => Outcome::Completed(FrameComparisonVerdict::Consistent),
        DuplicityRejection::SupersedingRecovery { superseding } => {
            let (winner_witness, winning_frame) = match superseding {
                ServedFrameSlot::First => (operation.first_witness, operation.first_frame),
                ServedFrameSlot::Second => (operation.second_witness, operation.second_frame),
            };
            Outcome::Completed(FrameComparisonVerdict::SupersedingRecovery {
                winner_witness,
                winning_frame,
            })
        }
        DuplicityRejection::MalformedFrame { faulty }
        | DuplicityRejection::InvalidFrameServed { faulty } => {
            let witness = match faulty {
                ServedFrameSlot::First => operation.first_witness,
                ServedFrameSlot::Second => operation.second_witness,
            };
            Outcome::Completed(FrameComparisonVerdict::WitnessFaulted(
                WitnessFault::InvalidFrameServed {
                    witness,
                    subject: operation.subject,
                    sn,
                },
            ))
        }
        DuplicityRejection::BothFramesMalformed | DuplicityRejection::BothFramesInvalid => {
            Outcome::Completed(FrameComparisonVerdict::WitnessFaulted(
                WitnessFault::BothFramesInvalid {
                    first_witness: operation.first_witness,
                    second_witness: operation.second_witness,
                    subject: operation.subject,
                    sn,
                },
            ))
        }
        DuplicityRejection::DelegationEvidenceRequired => {
            Outcome::Completed(FrameComparisonVerdict::DelegationEvidenceRequired)
        }
        other @ (DuplicityRejection::PriorStateMismatch
        | DuplicityRejection::VerificationFailed
        | DuplicityRejection::EvidenceDigestUnavailable) => Outcome::Rejected {
            operation,
            reason: StoreFault::new(other),
        },
    }
}

/// Distinguishes one in-flight watcher query held by [`WatcherWorker`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WatcherTicket(u64);

impl WatcherTicket {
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

/// Ticketed read-only query for a controller's duplicity standing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryDuplicityStanding {
    /// Identifies the awaiting caller.
    pub ticket: WatcherTicket,
    /// Controller whose standing is queried.
    pub subject: ControllerAid,
}

/// Settled watcher query paired with its caller ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatcherSettlement {
    /// Identifies the awaiting caller.
    pub ticket: WatcherTicket,
    /// Wire-ready standing or refusal.
    pub answer: DuplicityStandingAnswer,
}

impl OwnedItem for QueryDuplicityStanding {
    type Accepted = WatcherSettlement;
    type Rejection = Infallible;
    type Prerequisite = Never;
}

/// Serves read-only [`DuplicityStanding`] queries from hosted [`DuplicityEntity`] aggregates.
#[derive(Debug)]
pub struct WatcherBackend<Store>
where
    Store: PolicyInbox + 'static,
{
    duplicity: Entities<DuplicityEntity, Store, KelCborCodec>,
}

impl<Store: PolicyInbox + 'static> Clone for WatcherBackend<Store> {
    fn clone(&self) -> Self {
        Self {
            duplicity: self.duplicity.clone(),
        }
    }
}

impl<Store: PolicyInbox + 'static> WatcherBackend<Store> {
    /// Serve watcher queries from `duplicity`.
    #[must_use]
    pub const fn new(duplicity: Entities<DuplicityEntity, Store, KelCborCodec>) -> Self {
        Self { duplicity }
    }
}

impl<Store> Service<QueryDuplicityStanding, Infallible> for WatcherBackend<Store>
where
    Store: PolicyInbox + Send + Sync + 'static,
    Store::Error: std::error::Error + Send + Sync,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        backend: Self,
        operation: QueryDuplicityStanding,
    ) -> Outcome<QueryDuplicityStanding, Infallible> {
        let ticket = operation.ticket;
        let entity = backend
            .duplicity
            .get(DuplicityAggregateId::from(operation.subject));
        let answer = match entity.state().await {
            Ok(state) => Ok(state.standing().clone()),
            Err(_) => Err(WatcherRefusal::Unavailable),
        };
        Outcome::Completed(WatcherSettlement { ticket, answer })
    }
}

/// One read-only standing query forwarded from [`WatcherIngress`] to [`WatcherWorker`].
#[derive(Debug)]
pub struct WatcherQueryCommand {
    /// Controller queried.
    pub subject: ControllerAid,
    /// Answers the caller.
    pub reply: CallReply<DuplicityStandingAnswer>,
}

#[derive(Debug)]
struct WatcherTicketCounter {
    next: Option<WatcherTicket>,
}

impl WatcherTicketCounter {
    const fn starting_at(first: u64) -> Self {
        Self {
            next: Some(WatcherTicket::new(first)),
        }
    }

    fn issue(&mut self) -> Option<WatcherTicket> {
        let issued = self.next?;
        self.next = issued.number().checked_add(1).map(WatcherTicket::new);
        Some(issued)
    }
}

type WatcherSettled = Outcome<QueryDuplicityStanding, Infallible>;
type WatcherWorkerEvent = EventLayer<WatcherSettled, User<MailAddr, WatcherQueryCommand>>;

/// Runs bounded concurrent read-only standing queries for [`WatcherIngress`].
#[derive(Debug)]
pub struct WatcherWorker {
    in_flight: MailboxCapacity,
    tickets: WatcherTicketCounter,
    awaiting: BTreeMap<WatcherTicket, CallReply<DuplicityStandingAnswer>>,
}

impl WatcherWorker {
    /// A worker running at most `in_flight` concurrent watcher standing queries.
    #[must_use]
    pub const fn new(in_flight: MailboxCapacity) -> Self {
        Self {
            in_flight,
            tickets: WatcherTicketCounter::starting_at(0),
            awaiting: BTreeMap::new(),
        }
    }

    fn admit(&mut self, command: WatcherQueryCommand) -> Result<QueryDuplicityStanding, Answer> {
        let WatcherQueryCommand { subject, reply } = command;
        let ticket = (self.awaiting.len() < self.in_flight.get())
            .then(|| self.tickets.issue())
            .flatten();
        let Some(ticket) = ticket else {
            return Err(reply.respond(Err(WatcherRefusal::Unavailable)));
        };
        drop(self.awaiting.insert(ticket, reply));
        Ok(QueryDuplicityStanding { ticket, subject })
    }

    fn answer(&mut self, settled: WatcherSettled) -> Option<Answer> {
        let settlement = match settled {
            Outcome::Completed(settlement) => settlement,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => match reason {},
        };
        self.awaiting
            .remove(&settlement.ticket)
            .map(|reply| reply.respond(settlement.answer))
    }
}

impl BehaviorBase for WatcherWorker {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for WatcherWorker {
    type Protocol = MessageProtocol<MailAddr, WatcherQueryCommand>;
    type Event = WatcherWorkerEvent;
    type Sends = SendLayer<
        InterpreterRequests<AsyncRequest<QueryDuplicityStanding, Infallible>>,
        InterpreterRequests<Answer>,
    >;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: WatcherWorkerEvent) -> BehaviorActed<Self> {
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

/// Remote ingress actor serving `selo.watcher` over `wire = "binary"`.
#[derive(Debug)]
pub struct WatcherIngress {
    worker: ActorRef<StopOnShutdown<WatcherWorker>>,
}

impl WatcherIngress {
    /// Construct a watcher ingress backed by `worker`.
    #[must_use]
    pub const fn new(worker: ActorRef<StopOnShutdown<WatcherWorker>>) -> Self {
        Self { worker }
    }
}

#[bombay::actor(remote = "selo.watcher", wire = "binary")]
impl WatcherIngress {
    /// Read-only lookup of a controller's current duplicity standing (`OperationMutability::ReadOnly`).
    pub fn query_standing(
        &self,
        subject: ControllerAid,
        reply: ReplyHandle<DuplicityStandingAnswer>,
    ) -> Answer {
        ActorRef::local(&self.worker)
            .deliver_with_reply(reply, move |reply| WatcherQueryCommand { subject, reply })
    }
}
