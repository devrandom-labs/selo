//! The key event log of one identifier as one witness keeps it: a durable aggregate that decides
//! each submitted event against the committed log and writes nothing on a refusal.

mod admission;
mod aggregate_id;
mod contest;
mod decision;
mod delegation;
mod event_frame;
mod ledger;
mod log_state;
mod rejection;
mod snapshot;

use mnesis::{Events, Handle, aggregate};
use selo_core::{CesrFrame, ControllerAid, InfraNodeAid};

pub use admission::{KelEventLimit, WitnessAdmissionPolicy};
pub use aggregate_id::KelAggregateId;
pub use delegation::DelegationAnchor;
pub(crate) use event_frame::parse_key_event;
pub use ledger::{CommittedKelRecord, KelLedgerEvent, SupersededKelTransition};
pub use log_state::{KelAggregateState, KelLogHealth};
pub use rejection::KelRejection;
pub use snapshot::KelSnapshotFault;

/// One signed key event submitted to the log of `subject`.
#[derive(Clone, Debug)]
pub struct SubmitKelEvent {
    /// Identifier whose log decides the event.
    pub subject: ControllerAid,
    /// The event with its controller signatures and any witness receipts.
    pub frame: CesrFrame,
    /// The witness keeping this log.
    pub witness: InfraNodeAid,
    /// Which valid events this witness commits.
    pub admission: WitnessAdmissionPolicy,
    /// Most events this witness keeps for one identifier.
    pub event_limit: KelEventLimit,
    /// What this witness holds of the delegator's log, for an event of a delegated identifier.
    pub delegation_anchor: Option<DelegationAnchor>,
}

/// The key event log of one identifier, kept by one witness.
///
/// A submitted event is committed only after its controller signatures verify against the
/// committed log. Witness receipts are not a precondition for a witness the event names: that
/// witness is the party the event is waiting on.
#[aggregate(state = KelAggregateState, error = KelRejection, id = KelAggregateId)]
pub struct KelEntity;

impl Handle<SubmitKelEvent> for KelEntity {
    fn handle(
        state: &KelAggregateState,
        submission: SubmitKelEvent,
    ) -> Result<Option<Events<KelLedgerEvent>>, KelRejection> {
        decision::decide(state, &submission)
    }
}
