//! The durable events of one identifier's key event log.

use mnesis::DomainEvent;
use selo_core::{CesrFrame, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

/// One key event a witness committed, with the exact signed frame it accepted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedKelRecord {
    /// Sequence number of the event.
    pub sn: SequenceNo,
    /// SAID of the event.
    pub event_said: EventSaid,
    /// The event with the signatures and receipts it was accepted with.
    pub frame: CesrFrame,
}

/// A recovery rotation replacing every committed event from its sequence number on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersededKelTransition {
    /// First sequence number whose committed event is superseded.
    pub from_sn: SequenceNo,
    /// The rotation now committed at `from_sn`.
    pub replacement: CommittedKelRecord,
}

/// What a key event log durably records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum KelLedgerEvent {
    /// The next event in sequence was committed.
    EventCommitted(CommittedKelRecord),
    /// A recovery rotation superseded the committed events from its sequence number on.
    EventSuperseded(SupersededKelTransition),
}
