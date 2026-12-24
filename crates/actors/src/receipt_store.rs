//! The witness's own receipts: at most one live receipt for each position of each KEL.
//!
//! A witness receipts the first event it sees at a position and never a second one, so a
//! position holds one receipt until a superseding recovery replaces the event it covers.

mod in_memory;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::KelRangeLimit;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};

pub use self::in_memory::{InMemoryReceiptStore, InMemoryReceiptTable, ReceiptTableCall};
use crate::store_fault::StoreFault;

/// The event a receipt covers: a position in a controller's KEL and the event committed there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptCoordinate {
    /// The controller whose KEL holds the event.
    pub subject: ControllerAid,
    /// The event's sequence number.
    pub sn: SequenceNo,
    /// The event's SAID.
    pub event_said: EventSaid,
}

/// Keep `receipt` as the live receipt of its position, unless the position already holds one
/// or the subject has moved to a newer supersession branch generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaceReceipt {
    /// The event the receipt covers.
    pub coordinate: ReceiptCoordinate,
    /// Commit-time supersession branch generation of this specific record; labels the stored
    /// receipt and bounds which older-branch later receipts may be discarded.
    pub branch_generation: u64,
    /// Subject-wide log branch generation observed when the event was proved live; used
    /// strictly as the staleness fence against concurrent supersessions.
    pub observed_log_generation: u64,
    /// The witness's signed receipt.
    pub receipt: CesrFrame,
}

/// What placing a receipt found at the position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptPlacement {
    /// The position was empty and now holds the receipt.
    Stored,
    /// The position already held a receipt for the same event; that first receipt stands.
    AlreadyStored {
        /// The receipt stored first.
        receipt: CesrFrame,
    },
}

/// Why a receipt was not placed.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptPlacementRefusal {
    /// The position holds a receipt for another event.
    #[error("the position already holds a receipt for event {recorded}")]
    OtherEventRecorded {
        /// The event the position's receipt covers.
        recorded: EventSaid,
    },
    /// The subject's KEL has advanced to a newer supersession branch generation.
    #[error("receipt branch generation {offered} is behind current generation {current}")]
    StaleBranchGeneration {
        /// Current supersession branch generation recorded for the subject.
        current: u64,
        /// Stale branch generation carried by the delayed receipt.
        offered: u64,
    },
    /// The backend failed before placing anything.
    #[error("the receipt store failed before placing the receipt")]
    Unavailable(#[source] StoreFault),
}

impl From<StoreFault> for ReceiptPlacementRefusal {
    fn from(fault: StoreFault) -> Self {
        Self::Unavailable(fault)
    }
}

impl OwnedItem for PlaceReceipt {
    type Accepted = ReceiptPlacement;
    type Rejection = ReceiptPlacementRefusal;
    type Prerequisite = Never;
}

/// Replace the receipt of a superseded event with the receipt of the event that superseded
/// it, and discard the receipts of every later position of the same KEL.
///
/// The later positions held events of the superseded branch, which the recovery removed from
/// the KEL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupersedeReceipt {
    /// The superseding event.
    pub coordinate: ReceiptCoordinate,
    /// Supersession branch generation of the superseding recovery.
    pub branch_generation: u64,
    /// The event it supersedes at the same position.
    pub superseded: EventSaid,
    /// The witness's signed receipt of the superseding event.
    pub receipt: CesrFrame,
}

/// What superseding a receipt found at the position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptSupersession {
    /// The position held the superseded event's receipt and now holds the superseding one.
    Superseded,
    /// The position already held a receipt for the superseding event; that receipt stands.
    AlreadySuperseding {
        /// The receipt stored first for the superseding event.
        receipt: CesrFrame,
    },
}

/// Why a receipt was not superseded.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptSupersessionRefusal {
    /// The position holds no receipt.
    #[error("the position holds no receipt to supersede")]
    NothingRecorded,
    /// The position holds a receipt for an event that is neither the superseded nor the
    /// superseding one.
    #[error("the position holds a receipt for event {recorded}")]
    OtherEventRecorded {
        /// The event the position's receipt covers.
        recorded: EventSaid,
    },
    /// The subject's KEL has advanced past `offered` to a newer supersession generation.
    #[error("supersession branch generation {offered} is behind current generation {current}")]
    StaleBranchGeneration {
        /// Current supersession branch generation recorded for the subject.
        current: u64,
        /// Stale branch generation carried by the delayed supersession.
        offered: u64,
    },
    /// The backend failed before superseding anything.
    #[error("the receipt store failed before superseding the receipt")]
    Unavailable(#[source] StoreFault),
}

impl From<StoreFault> for ReceiptSupersessionRefusal {
    fn from(fault: StoreFault) -> Self {
        Self::Unavailable(fault)
    }
}

impl OwnedItem for SupersedeReceipt {
    type Accepted = ReceiptSupersession;
    type Rejection = ReceiptSupersessionRefusal;
    type Prerequisite = Never;
}

/// Read the receipt of one event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadReceipt {
    /// The event whose receipt is asked for.
    pub coordinate: ReceiptCoordinate,
}

/// What a position holds for the event asked about.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptLookup {
    /// The position holds this event's receipt.
    Present {
        /// The stored receipt.
        receipt: CesrFrame,
    },
    /// The position holds a receipt for another event.
    OtherEventRecorded {
        /// The event the position's receipt covers.
        recorded: EventSaid,
    },
    /// The position holds no receipt.
    Absent,
}

impl OwnedItem for ReadReceipt {
    type Accepted = ReceiptLookup;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Read the receipts of one KEL in ascending sequence-number order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadReceiptRange {
    /// The controller whose receipts are read.
    pub subject: ControllerAid,
    /// The first sequence number read, inclusive.
    pub from_sn: SequenceNo,
    /// The most receipts returned.
    pub limit: KelRangeLimit,
}

/// One stored receipt and the event it covers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedReceipt {
    /// The event's sequence number.
    pub sn: SequenceNo,
    /// The event's SAID.
    pub event_said: EventSaid,
    /// The stored receipt.
    pub receipt: CesrFrame,
}

/// The receipts a range read found, in ascending sequence-number order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptRange {
    /// The receipts, at most the limit asked for.
    pub receipts: Vec<RecordedReceipt>,
}

impl OwnedItem for ReadReceiptRange {
    type Accepted = ReceiptRange;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// A backend of the witness's receipts.
///
/// A completed operation is durable. A rejected one changed nothing. An uncertain one may
/// have taken effect, and repeating it is safe: every write is idempotent.
pub trait ReceiptStore:
    Service<PlaceReceipt, StoreFault>
    + Service<SupersedeReceipt, StoreFault>
    + Service<ReadReceipt, StoreFault>
    + Service<ReadReceiptRange, StoreFault>
{
}

impl<Backend> ReceiptStore for Backend where
    Backend: Service<PlaceReceipt, StoreFault>
        + Service<SupersedeReceipt, StoreFault>
        + Service<ReadReceipt, StoreFault>
        + Service<ReadReceiptRange, StoreFault>
{
}
