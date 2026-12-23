//! The witness's escrow, kept in a Fjall side table.

use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace, SingleWriterWriteTx};
use selo_actors::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EvictExpired, ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked, StoreFault,
    StoreInstant,
};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, identifier_prefix, position_key, read_record,
    read_stored, refused_before_writing, settle_read, settle_write, written_record,
};

/// Where the escrow keeps its count of parked events. Every parked event's key begins with
/// an identifier, which is Base64 text, so no event's key is this one or sorts before it.
const COUNT_KEY: &[u8] = &[0];

/// The least key a parked event can have.
const FIRST_PARKED_KEY: &[u8] = &[1];

/// The key of the event parked in `slot`: under its awaited controller by sequence number,
/// then by SAID.
fn parked_key(slot: &EscrowSlot) -> Vec<u8> {
    position_key(&slot.awaited, slot.sn)
        .into_iter()
        .chain(slot.event_said.to_qb64().into_bytes())
        .collect()
}

/// Cap on [`EscrowCause::UnanchoredDelegation`] entries parked under one awaited controller,
/// reserving at least half of `per_controller` for the controller's own out-of-order events.
fn unanchored_delegation_cap(per_controller: NonZeroU32) -> NonZeroU32 {
    NonZeroU32::new(per_controller.get() / 2).unwrap_or(NonZeroU32::MIN)
}

/// Whether `held` events are `limit` events or more.
fn reaches(held: u64, limit: NonZeroU32) -> bool {
    held >= u64::from(limit.get())
}

/// A parked event as the escrow stores it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredParked {
    awaited: ControllerAid,
    sn: SequenceNo,
    event_said: EventSaid,
    cause: EscrowCause,
    frame: CesrFrame,
    parked_at_millis: u64,
}

impl StoredParked {
    fn of(parking: &ParkEvent) -> Self {
        let ParkedEvent { slot, cause, frame } = &parking.event;
        Self {
            awaited: slot.awaited.clone(),
            sn: slot.sn,
            event_said: slot.event_said.clone(),
            cause: *cause,
            frame: frame.clone(),
            parked_at_millis: parking.parked_at.unix_millis(),
        }
    }

    fn into_event(self) -> ParkedEvent {
        ParkedEvent {
            slot: EscrowSlot {
                awaited: self.awaited,
                sn: self.sn,
                event_said: self.event_said,
            },
            cause: self.cause,
            frame: self.frame,
        }
    }

    /// Whether the event has been parked for `time_to_live` or longer at `now`.
    fn has_expired(&self, now: StoreInstant, time_to_live: Duration) -> bool {
        now.elapsed_since(StoreInstant::from_unix_millis(self.parked_at_millis))
            .is_some_and(|parked_for| parked_for >= time_to_live)
    }
}

/// The escrow of one witness, in the node's side tables.
#[derive(Clone)]
pub struct FjallEscrowStore {
    database: SingleWriterTxDatabase,
    escrow: SingleWriterTxKeyspace,
    limits: EscrowLimits,
}

impl FjallEscrowStore {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        escrow: SingleWriterTxKeyspace,
        limits: EscrowLimits,
    ) -> Self {
        Self {
            database,
            escrow,
            limits,
        }
    }

    fn park(&self, parking: &ParkEvent) -> Result<EscrowParking, WriteHalt<EscrowParkRefusal>> {
        let slot = &parking.event.slot;
        let key = parked_key(slot);
        let mut writing = durable_write(&self.database);
        let parked_already = writing
            .contains_key(&self.escrow, &key)
            .map_err(|fault| refused_before_writing(fault.into()))?;
        if parked_already {
            return Ok(EscrowParking::AlreadyParked);
        }
        let mut under_controller: u64 = 0;
        let mut delegated_under_controller: u64 = 0;
        for entry in writing.prefix(&self.escrow, identifier_prefix(&slot.awaited.to_qb64())) {
            let raw = entry
                .value()
                .map_err(SideTableFault::Engine)
                .map_err(refused_before_writing)?;
            let stored: StoredParked = read_stored(&raw).map_err(refused_before_writing)?;
            under_controller = under_controller
                .checked_add(1)
                .ok_or(SideTableFault::EscrowCountExhausted {
                    counted: under_controller,
                })
                .map_err(refused_before_writing)?;
            if stored.cause == EscrowCause::UnanchoredDelegation {
                delegated_under_controller = delegated_under_controller
                    .checked_add(1)
                    .ok_or(SideTableFault::EscrowCountExhausted {
                        counted: delegated_under_controller,
                    })
                    .map_err(refused_before_writing)?;
            }
        }
        if reaches(under_controller, self.limits.per_controller) {
            return Err(WriteHalt::Refused(
                EscrowParkRefusal::ControllerQuotaExceeded {
                    limit: self.limits.per_controller,
                },
            ));
        }
        if parking.event.cause == EscrowCause::UnanchoredDelegation {
            let cap = unanchored_delegation_cap(self.limits.per_controller);
            if reaches(delegated_under_controller, cap) {
                return Err(WriteHalt::Refused(
                    EscrowParkRefusal::ControllerQuotaExceeded { limit: cap },
                ));
            }
        }
        let in_all = self
            .parked_in_all(&writing)
            .map_err(refused_before_writing)?;
        if reaches(in_all, self.limits.total) {
            return Err(WriteHalt::Refused(EscrowParkRefusal::EscrowFull {
                limit: self.limits.total,
            }));
        }
        let grown = in_all
            .checked_add(1)
            .ok_or(SideTableFault::EscrowCountExhausted { counted: in_all })
            .map_err(refused_before_writing)?;
        let record = written_record(&StoredParked::of(parking)).map_err(refused_before_writing)?;
        writing.insert(&self.escrow, key, record);
        self.count(&mut writing, grown)
            .map_err(refused_before_writing)?;
        commit(writing)?;
        Ok(EscrowParking::Parked)
    }

    fn read(&self, read: &ReadParked) -> Result<ParkedEvents, SideTableFault> {
        let events = self
            .database
            .read_tx()
            .prefix(&self.escrow, identifier_prefix(&read.awaited.to_qb64()))
            .map(|parked| {
                let stored = parked.value()?;
                read_stored::<StoredParked>(&stored).map(StoredParked::into_event)
            })
            .collect::<Result<Vec<_>, SideTableFault>>()?;
        Ok(ParkedEvents { events })
    }

    fn release(&self, release: &ReleaseParked) -> Result<EscrowRelease, WriteHalt<StoreFault>> {
        let key = parked_key(&release.slot);
        let mut writing = durable_write(&self.database);
        let parked = writing
            .contains_key(&self.escrow, &key)
            .map_err(|fault| refused_before_writing(fault.into()))?;
        if !parked {
            return Ok(EscrowRelease::NotParked);
        }
        let in_all = self
            .parked_in_all(&writing)
            .map_err(refused_before_writing)?;
        let shrunk = in_all
            .checked_sub(1)
            .ok_or(SideTableFault::EscrowUndercounted { counted: in_all })
            .map_err(refused_before_writing)?;
        writing.remove(&self.escrow, key);
        self.count(&mut writing, shrunk)
            .map_err(refused_before_writing)?;
        commit(writing)?;
        Ok(EscrowRelease::Released)
    }

    fn evict(&self, eviction: EvictExpired) -> Result<EscrowEviction, WriteHalt<StoreFault>> {
        let mut writing = durable_write(&self.database);
        let expired = writing
            .range(&self.escrow, FIRST_PARKED_KEY..)
            .map(|parked| {
                let (key, stored) = parked.into_inner()?;
                let record: StoredParked = read_stored(&stored)?;
                Ok(record
                    .has_expired(eviction.now, self.limits.time_to_live)
                    .then_some(key))
            })
            .filter_map(Result::transpose)
            .collect::<Result<Vec<_>, SideTableFault>>()
            .map_err(refused_before_writing)?;
        let evicted = expired.len();
        if evicted == 0 {
            return Ok(EscrowEviction { evicted });
        }
        let in_all = self
            .parked_in_all(&writing)
            .map_err(refused_before_writing)?;
        let shrunk = u64::try_from(evicted)
            .ok()
            .and_then(|gone| in_all.checked_sub(gone))
            .ok_or(SideTableFault::EscrowUndercounted { counted: in_all })
            .map_err(refused_before_writing)?;
        for key in expired {
            writing.remove(&self.escrow, key);
        }
        self.count(&mut writing, shrunk)
            .map_err(refused_before_writing)?;
        commit(writing)?;
        Ok(EscrowEviction { evicted })
    }

    /// How many events the escrow counts as parked in all.
    fn parked_in_all(&self, source: &impl Readable) -> Result<u64, SideTableFault> {
        Ok(read_record(source, &self.escrow, COUNT_KEY)?.unwrap_or(0))
    }

    /// Record, in `writing`, that the escrow holds `parked` events in all.
    fn count(
        &self,
        writing: &mut SingleWriterWriteTx<'_>,
        parked: u64,
    ) -> Result<(), SideTableFault> {
        writing.insert(&self.escrow, COUNT_KEY, written_record(&parked)?);
        Ok(())
    }
}

impl Service<ParkEvent, StoreFault> for FjallEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, parking: ParkEvent) -> Outcome<ParkEvent, StoreFault> {
        settle_write(parking, move |parking| table.park(parking)).await
    }
}

impl Service<ReadParked, StoreFault> for FjallEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadParked) -> Outcome<ReadParked, StoreFault> {
        settle_read(read, move |read| table.read(read)).await
    }
}

impl Service<ReleaseParked, StoreFault> for FjallEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, release: ReleaseParked) -> Outcome<ReleaseParked, StoreFault> {
        settle_write(release, move |release| table.release(release)).await
    }
}

impl Service<EvictExpired, StoreFault> for FjallEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, eviction: EvictExpired) -> Outcome<EvictExpired, StoreFault> {
        settle_write(eviction, move |eviction| table.evict(*eviction)).await
    }
}
