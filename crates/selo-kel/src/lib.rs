//! Authenticated KEL facts as a Mnesis aggregate.

use keri::{Disposition, EvidenceKind, KeyState, KeyStateSnapshot, Rejection, Signed};
use keri_codec::{CodecError, Deserialize, EventMessage, EventMessageError};
use keri_events::{Identifier, KeriEvent, Said};
use mnesis::{
    Aggregate, AggregateRoot, AggregateState, DomainEvent, Events, Handle, Message, events,
};
use selo_naming::Aid;

mod controller;
mod delivery;
mod escrow;
mod load;
mod service;
mod shares;
mod transaction;

pub use controller::{
    PrepareRotationError, PrepareWorkflowError, PreparedRotation, PromotionFailure,
    PromotionIntent, PromotionSink, RotationError, RotationPreparer, RotationRequest,
    prepare_rotation, promote_rotation, submit_rotation,
};
pub use delivery::{DeliveryError, DeliveryOutcome, deliver_intent, receipt_stream};
pub use escrow::{
    EscrowError, EscrowOutcome, PriorIndexError, PriorLogWorker, PriorWakeIndex, RedriveOutcome,
    observed_request_ids, pending_stream, receive_or_park, recover_request, redrive_prior,
};
pub use load::{LoadKelError, load_kel};
pub use service::{ReceiveError, ReceiveOutcome, accept_candidate};
pub use shares::{ShareAssemblyError, assemble_controller_shares};
pub use transaction::{
    AppendAcceptanceError, CommandId, CommandResolution, acceptance_streams, append_acceptance,
    candidate_stream, reconcile_command, record_candidate,
};

/// A candidate KEL frame addressed to a specific AID stream. The host must
/// route this command to the aggregate with the same AID.
#[derive(Debug)]
struct IngestEvent {
    aid: Aid,
    wire: Vec<u8>,
}

/// The owned KEL projection used while Mnesis rehydrates a stream.
#[derive(Debug)]
pub enum KelState {
    /// No accepted inception event.
    Empty,
    /// Trusted fold of accepted event facts. Boxed to keep an empty or
    /// corrupt aggregate root small; a fresh snapshot is allocated per
    /// accepted KEL event while rehydrating.
    Live(Box<KeyStateSnapshot>),
    /// The persisted accepted-fact sequence violates the KEL shape.
    Corrupt,
}

impl AggregateState for KelState {
    type Event = AcceptedKelEvent;

    fn initial() -> Self {
        Self::Empty
    }

    fn apply(self, accepted: &Self::Event) -> Self {
        match (self, &accepted.event) {
            (Self::Empty, KeriEvent::Inception(icp)) => {
                Self::Live(Box::new(KeyStateSnapshot::genesis(icp)))
            }
            (Self::Live(snapshot), KeriEvent::Rotation(_) | KeriEvent::Interaction(_)) => {
                let view = snapshot.view();
                let expected = view.sn().value().checked_add(1);
                let sn_matches = expected == Some(accepted.event.sn().value());
                let prefix_matches = view.prefix() == accepted.event.prefix();
                let prior_matches = event_prior(&accepted.event) == Some(view.latest_said());
                if sn_matches && prefix_matches && prior_matches {
                    Self::Live(Box::new((*snapshot).advance(&accepted.event)))
                } else {
                    Self::Corrupt
                }
            }
            _ => Self::Corrupt,
        }
    }
}

/// An authenticated event fact; construction is limited to the decision.
pub struct AcceptedKelEvent {
    event: KeriEvent<'static>,
    wire: Vec<u8>,
}

impl std::fmt::Debug for AcceptedKelEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedKelEvent")
            .field("said", &self.event.said().to_qb64())
            .field("wire_len", &self.wire.len())
            .finish()
    }
}

impl AcceptedKelEvent {
    /// The exact signed frame accepted before append.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// The parsed accepted event.
    #[must_use]
    pub const fn event(&self) -> &KeriEvent<'static> {
        &self.event
    }
}

impl Message for AcceptedKelEvent {}

impl DomainEvent for AcceptedKelEvent {
    fn name(&self) -> &'static str {
        "keri.kel.accepted"
    }
}

/// Mnesis marker for one AID's accepted KEL.
pub struct KelAggregate;

impl KelAggregate {
    /// Authenticate a candidate against this loaded aggregate's AID and
    /// accepted KEL state. The host appends the returned fact only under the
    /// same root's stream key with optimistic version checking.
    ///
    /// # Errors
    /// Returns a typed wire, identity, missing-evidence or KEL rejection.
    pub fn decide(
        root: &AggregateRoot<Self>,
        wire: Vec<u8>,
    ) -> Result<Events<AcceptedKelEvent>, KelError> {
        if wire.is_empty() || wire.len() > 1_048_576 {
            return Err(KelError::ResourceLimit);
        }
        let command = IngestEvent {
            aid: root.id().clone(),
            wire,
        };
        root.handle(command)?.ok_or(KelError::Corrupt)
    }
}

impl Aggregate for KelAggregate {
    type State = KelState;
    type Error = KelError;
    type Id = Aid;
}

/// Candidate validation and rehydration failure domains.
#[derive(Debug, thiserror::Error)]
pub enum KelError {
    /// Signed frame failed canonical decoding or attachment extraction.
    #[error(transparent)]
    Wire(#[from] EventMessageError),
    /// The exact verified body could not be detached into an owned event.
    #[error(transparent)]
    Body(#[from] CodecError),
    /// Authenticated KEL transition failed.
    #[error(transparent)]
    Rejected(#[from] Rejection),
    /// Candidate prefix differs from its requested AID stream.
    #[error("candidate prefix differs from addressed AID")]
    WrongAid,
    /// A stream cannot begin with a non-inception event.
    #[error("KEL stream has no inception")]
    MissingInception,
    /// Delegated events need accepted delegator evidence.
    #[error("delegated KEL event needs separate delegator evidence")]
    MissingDelegator,
    /// Accepted-fact replay found a corrupted sequence.
    #[error("persisted KEL accepted-fact sequence is corrupt")]
    Corrupt,
    /// A frame must contain exactly one event.
    #[error("KEL frame has trailing bytes")]
    TrailingBytes,
    /// The selected direct profile bounds one exact signed frame.
    #[error("KEL frame is empty or exceeds one mebibyte")]
    ResourceLimit,
}

impl KelError {
    /// The pure host action class for a rejected KEL candidate. Storage,
    /// deadlines and evidence retrieval remain application policy.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::Rejected(rejection) => rejection.disposition(),
            Self::MissingInception => {
                Disposition::Awaiting(EvidenceKind::PriorEvents { expected_sn: 0 })
            }
            Self::MissingDelegator => Disposition::Awaiting(EvidenceKind::DelegationEvidence),
            Self::Wire(_)
            | Self::Body(_)
            | Self::WrongAid
            | Self::Corrupt
            | Self::TrailingBytes
            | Self::ResourceLimit => Disposition::Terminal,
        }
    }
}

impl Handle<IngestEvent> for KelAggregate {
    fn handle(
        state: &KelState,
        command: IngestEvent,
    ) -> Result<Option<Events<AcceptedKelEvent>>, KelError> {
        let (message, rest) = EventMessage::parse(&command.wire)?;
        if !rest.is_empty() {
            return Err(KelError::TrailingBytes);
        }
        if identifier_qb64(message.event().prefix()) != command.aid.as_str() {
            return Err(KelError::WrongAid);
        }
        let signed = Signed::from(&message);
        match state {
            KelState::Empty => match message.event() {
                KeriEvent::Inception(_) => {
                    KeyState::incept(&signed)?;
                }
                KeriEvent::DelegatedInception(_) => return Err(KelError::MissingDelegator),
                _ => return Err(KelError::MissingInception),
            },
            KelState::Live(snapshot) => {
                if matches!(message.event(), KeriEvent::DelegatedRotation(_)) {
                    return Err(KelError::MissingDelegator);
                }
                snapshot.view().ingest(&signed)?;
            }
            KelState::Corrupt => return Err(KelError::Corrupt),
        }
        let accepted = AcceptedKelEvent {
            event: KeriEvent::deserialize(message.body())?.into_static(),
            wire: command.wire,
        };
        Ok(Some(events![accepted]))
    }
}

fn identifier_qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn event_prior<'a, 'e>(event: &'a KeriEvent<'e>) -> Option<&'a Said<'e>> {
    match event {
        KeriEvent::Rotation(rot) => Some(rot.prior_event_said()),
        KeriEvent::Interaction(ixn) => Some(ixn.prior_event_said()),
        KeriEvent::DelegatedRotation(drt) => Some(drt.rotation().prior_event_said()),
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => None,
    }
}
