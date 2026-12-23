//! The in-memory escrow backend: one actor owns the table, and the store asks it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests};
use bombay::{Answer, CallReply, EndpointRef};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};

use super::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EvictExpired, ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;
use crate::store_instant::StoreInstant;

/// A parked event's place under its awaited controller. Places order by sequence number,
/// then by SAID.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ParkedPlace {
    sn: SequenceNo,
    event_said: EventSaid,
}

impl ParkedPlace {
    fn of(slot: &EscrowSlot) -> Self {
        Self {
            sn: slot.sn,
            event_said: slot.event_said.clone(),
        }
    }
}

/// What a place holds: the event, why it waits, and since when.
#[derive(Clone, Debug)]
struct ParkedRecord {
    cause: EscrowCause,
    frame: CesrFrame,
    parked_at: StoreInstant,
}

impl ParkedRecord {
    /// Whether the event has been parked for `time_to_live` or longer at `now`.
    fn has_expired(&self, now: StoreInstant, time_to_live: Duration) -> bool {
        now.elapsed_since(self.parked_at)
            .is_some_and(|parked_for| parked_for >= time_to_live)
    }
}

/// Whether `held` events are `limit` events or more.
fn reaches(held: usize, limit: NonZeroU32) -> bool {
    // A count too large for the limit's type is above every limit.
    u32::try_from(held).map_or(true, |held| held >= limit.get())
}

/// Cap on [`EscrowCause::UnanchoredDelegation`] entries parked under one awaited controller,
/// reserving at least half of `per_controller` for the controller's own out-of-order events.
fn unanchored_delegation_cap(per_controller: NonZeroU32) -> NonZeroU32 {
    NonZeroU32::new(per_controller.get() / 2).unwrap_or(NonZeroU32::MIN)
}

/// The escrow of one witness, held in the memory of the actor that runs this table.
#[derive(Debug)]
pub struct InMemoryEscrowTable {
    limits: EscrowLimits,
    parked: BTreeMap<ControllerAid, BTreeMap<ParkedPlace, ParkedRecord>>,
}

impl InMemoryEscrowTable {
    /// An empty escrow bounded by `limits`.
    #[must_use]
    pub const fn new(limits: EscrowLimits) -> Self {
        Self {
            limits,
            parked: BTreeMap::new(),
        }
    }

    /// How many events are parked in all. Every counted event is a live entry of this
    /// table, so the sum of the counts fits the type that counts one map's entries.
    fn parked_in_all(&self) -> usize {
        self.parked.values().map(BTreeMap::len).sum()
    }

    fn park(&mut self, parking: &ParkEvent) -> TableVerdict<ParkEvent> {
        let slot = &parking.event.slot;
        let place = ParkedPlace::of(slot);
        let under_controller = self.parked.get(&slot.awaited);
        if under_controller.is_some_and(|under| under.contains_key(&place)) {
            return Ok(EscrowParking::AlreadyParked);
        }
        if reaches(
            under_controller.map_or(0, BTreeMap::len),
            self.limits.per_controller,
        ) {
            return Err(EscrowParkRefusal::ControllerQuotaExceeded {
                limit: self.limits.per_controller,
            });
        }
        if parking.event.cause == EscrowCause::UnanchoredDelegation {
            let cap = unanchored_delegation_cap(self.limits.per_controller);
            let delegated_count = under_controller.map_or(0, |under| {
                under
                    .values()
                    .filter(|record| record.cause == EscrowCause::UnanchoredDelegation)
                    .count()
            });
            if reaches(delegated_count, cap) {
                return Err(EscrowParkRefusal::ControllerQuotaExceeded { limit: cap });
            }
        }
        if reaches(self.parked_in_all(), self.limits.total) {
            return Err(EscrowParkRefusal::EscrowFull {
                limit: self.limits.total,
            });
        }
        self.parked.entry(slot.awaited.clone()).or_default().insert(
            place,
            ParkedRecord {
                cause: parking.event.cause,
                frame: parking.event.frame.clone(),
                parked_at: parking.parked_at,
            },
        );
        Ok(EscrowParking::Parked)
    }

    fn read(&self, read: &ReadParked) -> ParkedEvents {
        let events = self
            .parked
            .get(&read.awaited)
            .into_iter()
            .flatten()
            .map(|(place, record)| ParkedEvent {
                slot: EscrowSlot {
                    awaited: read.awaited.clone(),
                    sn: place.sn,
                    event_said: place.event_said.clone(),
                },
                cause: record.cause,
                frame: record.frame.clone(),
            })
            .collect();
        ParkedEvents { events }
    }

    fn release(&mut self, release: &ReleaseParked) -> EscrowRelease {
        let slot = &release.slot;
        let Entry::Occupied(mut under_controller) = self.parked.entry(slot.awaited.clone()) else {
            return EscrowRelease::NotParked;
        };
        if under_controller
            .get_mut()
            .remove(&ParkedPlace::of(slot))
            .is_none()
        {
            return EscrowRelease::NotParked;
        }
        if under_controller.get().is_empty() {
            under_controller.remove();
        }
        EscrowRelease::Released
    }

    fn evict(&mut self, eviction: EvictExpired) -> EscrowEviction {
        let time_to_live = self.limits.time_to_live;
        let evicted = self
            .parked
            .values()
            .flat_map(BTreeMap::values)
            .filter(|record| record.has_expired(eviction.now, time_to_live))
            .count();
        self.parked.retain(|_, under_controller| {
            under_controller.retain(|_, record| !record.has_expired(eviction.now, time_to_live));
            !under_controller.is_empty()
        });
        EscrowEviction { evicted }
    }
}

/// One operation asked of an [`InMemoryEscrowTable`], and where its answer goes.
pub enum EscrowTableCall {
    /// Park an event.
    Park {
        /// The parking asked for.
        parking: ParkEvent,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<ParkEvent>>,
    },
    /// Read the events parked under one controller.
    Read {
        /// The read asked for.
        read: ReadParked,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<ReadParked>>,
    },
    /// Release a parked event.
    Release {
        /// The release asked for.
        release: ReleaseParked,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<ReleaseParked>>,
    },
    /// Evict the expired events.
    Evict {
        /// The eviction asked for.
        eviction: EvictExpired,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<EvictExpired>>,
    },
}

#[bombay::actor(sends = InterpreterRequests<Answer>)]
impl InMemoryEscrowTable {
    fn receive(&mut self, call: EscrowTableCall) -> BehaviorActed<Self> {
        let answer = match call {
            EscrowTableCall::Park { parking, reply } => reply.respond(self.park(&parking)),
            EscrowTableCall::Read { read, reply } => reply.respond(Ok(self.read(&read))),
            EscrowTableCall::Release { release, reply } => {
                reply.respond(Ok(self.release(&release)))
            }
            EscrowTableCall::Evict { eviction, reply } => reply.respond(Ok(self.evict(eviction))),
        };
        Ok(Actions::send(InterpreterRequests::one(answer)))
    }
}

/// The escrow store whose table lives in one actor's memory.
///
/// It keeps nothing across a restart: it is the reference the durable backends are held to,
/// and the store of a node that is told to forget.
#[derive(Clone, Debug)]
pub struct InMemoryEscrowStore {
    table: EndpointRef<InMemoryEscrowTable>,
}

impl InMemoryEscrowStore {
    /// The store over the table the actor behind `table` owns.
    #[must_use]
    pub const fn new(table: EndpointRef<InMemoryEscrowTable>) -> Self {
        Self { table }
    }
}

impl Service<ParkEvent, StoreFault> for InMemoryEscrowStore {
    type Runner = EndpointRef<InMemoryEscrowTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(table: Self::Runner, operation: ParkEvent) -> Outcome<ParkEvent, StoreFault> {
        settle_on_table(table, operation, |parking, reply| EscrowTableCall::Park {
            parking,
            reply,
        })
        .await
    }
}

impl Service<ReadParked, StoreFault> for InMemoryEscrowStore {
    type Runner = EndpointRef<InMemoryEscrowTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(table: Self::Runner, operation: ReadParked) -> Outcome<ReadParked, StoreFault> {
        settle_on_table(table, operation, |read, reply| EscrowTableCall::Read {
            read,
            reply,
        })
        .await
    }
}

impl Service<ReleaseParked, StoreFault> for InMemoryEscrowStore {
    type Runner = EndpointRef<InMemoryEscrowTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: ReleaseParked,
    ) -> Outcome<ReleaseParked, StoreFault> {
        settle_on_table(table, operation, |release, reply| {
            EscrowTableCall::Release { release, reply }
        })
        .await
    }
}

impl Service<EvictExpired, StoreFault> for InMemoryEscrowStore {
    type Runner = EndpointRef<InMemoryEscrowTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: EvictExpired,
    ) -> Outcome<EvictExpired, StoreFault> {
        settle_on_table(table, operation, |eviction, reply| EscrowTableCall::Evict {
            eviction,
            reply,
        })
        .await
    }
}
