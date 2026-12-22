//! Events a witness cannot process yet, parked under the controller whose next commit may
//! release them.
//!
//! Whoever submits an event chooses what gets parked, so the escrow is bounded three ways:
//! a quota for each awaited controller, a cap on the whole escrow, and a time to live.

mod in_memory;

use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};

pub use self::in_memory::{EscrowTableCall, InMemoryEscrowStore, InMemoryEscrowTable};
use crate::store_fault::StoreFault;
use crate::store_instant::StoreInstant;

/// How much an escrow holds, and for how long.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EscrowLimits {
    /// The most events parked under one awaited controller.
    pub per_controller: NonZeroU32,
    /// The most events parked in all.
    pub total: NonZeroU32,
    /// How long an event stays parked before it has expired.
    pub time_to_live: Duration,
}

/// Where an event is parked: the controller it waits on, and the event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowSlot {
    /// The controller whose next commit may release the event.
    pub awaited: ControllerAid,
    /// The parked event's sequence number.
    pub sn: SequenceNo,
    /// The parked event's SAID.
    pub event_said: EventSaid,
}

/// An event held back, and why.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParkedEvent {
    /// Where the event is parked.
    pub slot: EscrowSlot,
    /// Why the event could not be processed.
    pub cause: EscrowCause,
    /// The event as it was submitted.
    pub frame: CesrFrame,
}

/// Park an event, unless it is parked already.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParkEvent {
    /// The event to park.
    pub event: ParkedEvent,
    /// When the event is parked; its time to live runs from here.
    pub parked_at: StoreInstant,
}

/// What parking an event found in its slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowParking {
    /// The slot was empty and now holds the event.
    Parked,
    /// The slot already held the event; it keeps the time it was first parked at.
    AlreadyParked,
}

/// Why an event was not parked.
#[derive(Debug, thiserror::Error)]
pub enum EscrowParkRefusal {
    /// The awaited controller already has its quota of parked events.
    #[error("the awaited controller already has its {limit} parked events")]
    ControllerQuotaExceeded {
        /// The quota of one awaited controller.
        limit: NonZeroU32,
    },
    /// The escrow already holds its cap of parked events, and the awaited controller is
    /// under its own quota.
    #[error("the escrow already holds its {limit} parked events")]
    EscrowFull {
        /// The cap on the whole escrow.
        limit: NonZeroU32,
    },
    /// The backend failed before parking anything.
    #[error("the escrow store failed before parking the event")]
    Unavailable(#[source] StoreFault),
}

impl From<StoreFault> for EscrowParkRefusal {
    fn from(fault: StoreFault) -> Self {
        Self::Unavailable(fault)
    }
}

impl OwnedItem for ParkEvent {
    type Accepted = EscrowParking;
    type Rejection = EscrowParkRefusal;
    type Prerequisite = Never;
}

/// Read the events parked under one controller, by ascending sequence number, then SAID.
///
/// The controller's quota bounds how many there are.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadParked {
    /// The controller the events wait on.
    pub awaited: ControllerAid,
}

/// The events parked under one controller, by ascending sequence number, then SAID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParkedEvents {
    /// The parked events.
    pub events: Vec<ParkedEvent>,
}

impl OwnedItem for ReadParked {
    type Accepted = ParkedEvents;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Let a parked event go: it was processed, or it never will be.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseParked {
    /// Where the event is parked.
    pub slot: EscrowSlot,
}

/// What releasing an event found in its slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowRelease {
    /// The slot held the event and is now empty.
    Released,
    /// The slot was already empty.
    NotParked,
}

impl OwnedItem for ReleaseParked {
    type Accepted = EscrowRelease;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Evict every event that has been parked for its time to live or longer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictExpired {
    /// The time the eviction is made at.
    pub now: StoreInstant,
}

/// What an eviction removed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EscrowEviction {
    /// How many events it evicted.
    pub evicted: usize,
}

impl OwnedItem for EvictExpired {
    type Accepted = EscrowEviction;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// A backend of the witness's escrow.
///
/// A completed operation is durable. A rejected one changed nothing. An uncertain one may
/// have taken effect, and repeating it is safe: every write is idempotent.
pub trait EscrowStore:
    Service<ParkEvent, StoreFault>
    + Service<ReadParked, StoreFault>
    + Service<ReleaseParked, StoreFault>
    + Service<EvictExpired, StoreFault>
{
}

impl<Backend> EscrowStore for Backend where
    Backend: Service<ParkEvent, StoreFault>
        + Service<ReadParked, StoreFault>
        + Service<ReleaseParked, StoreFault>
        + Service<EvictExpired, StoreFault>
{
}
