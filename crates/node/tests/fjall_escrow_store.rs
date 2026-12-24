//! The durable escrow store, held to the escrow-store laws on a database on disk, and what
//! only a durable backend can show: parked events that outlive the process that parked
//! them, a stored record that no longer reads, and parkings that race for the last place.

mod on_disk;

use std::error::Error;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use on_disk::{Folder, OnDisk};
use selo_actors::{
    CborFault, EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowSlot,
    EvictExpired, ParkEvent, ParkedEvent, ReadParked, ReleaseParked, StoreFault, StoreInstant,
};
use selo_bombay::EscrowCause;
use selo_core::SequenceNo;
use selo_node::{FjallEscrowStore, SideTableFault};
use selo_store_conformance::{
    ConformanceError, completed, controller, escrow_law_limits, event_said, frame, rejected,
};
use tokio::sync::Barrier;

type TestOutcome = Result<(), Box<dyn Error>>;

async fn fresh_escrow() -> Result<OnDisk<FjallEscrowStore>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.escrow(escrow_law_limits()?),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_escrow;

    selo_store_conformance::escrow_store_laws!(fresh_escrow());
}

fn limits(per_controller: u32, total: u32) -> Result<EscrowLimits, Box<dyn Error>> {
    Ok(EscrowLimits {
        per_controller: NonZeroU32::new(per_controller).ok_or("zero quota")?,
        total: NonZeroU32::new(total).ok_or("zero cap")?,
        time_to_live: Duration::from_secs(60),
    })
}

fn event(awaited: u8, sn: u128, said: u8) -> Result<ParkedEvent, ConformanceError> {
    Ok(ParkedEvent {
        slot: EscrowSlot {
            awaited: controller(awaited)?,
            sn: SequenceNo::new(sn),
            event_said: event_said(said)?,
        },
        cause: EscrowCause::OutOfOrder,
        frame: frame(said)?,
    })
}

fn parking(event: ParkedEvent, millis: u64) -> ParkEvent {
    ParkEvent {
        event,
        parked_at: StoreInstant::from_unix_millis(millis),
    }
}

/// The side-table fault a store fault was reported for.
fn side_table_fault(fault: &StoreFault) -> Result<&SideTableFault, Box<dyn Error>> {
    fault
        .source()
        .and_then(|cause| cause.downcast_ref::<SideTableFault>())
        .ok_or_else(|| format!("the store failed with another fault: {fault:?}").into())
}

#[tokio::test]
async fn parked_events_keep_their_place_their_time_and_their_count_when_the_tables_reopen()
-> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.escrow(limits(2, 3)?);
    let (early, late, other) = (event(1, 1, 10)?, event(1, 2, 11)?, event(2, 1, 12)?);
    completed(&mut store, parking(early.clone(), 1_000)).await?;
    completed(&mut store, parking(late.clone(), 2_000)).await?;
    completed(&mut store, parking(other, 3_000)).await?;
    drop(store);
    drop(tables);

    let reopened = folder.open().await?;
    let mut store = reopened.escrow(limits(2, 3)?);
    let third_controller = parking(event(3, 1, 13)?, 4_000);
    let read = completed(
        &mut store,
        ReadParked {
            awaited: controller(1)?,
        },
    )
    .await?;
    let past_the_cap = rejected(&mut store, third_controller.clone()).await?;
    let evicted = completed(
        &mut store,
        EvictExpired {
            now: StoreInstant::from_unix_millis(61_000),
        },
    )
    .await?;
    let under_the_cap = completed(&mut store, third_controller).await?;

    assert_eq!(read.events, [early, late]);
    assert!(
        matches!(
            &past_the_cap.reason,
            EscrowParkRefusal::EscrowFull { limit } if limit.get() == 3
        ),
        "the reopened escrow refused with {:?}",
        past_the_cap.reason
    );
    assert_eq!(evicted, EscrowEviction { evicted: 1 });
    assert_eq!(under_the_cap, EscrowParking::Parked);
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn record_that_no_longer_reads_refuses_the_read_and_the_eviction_over_it() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    completed(
        &mut tables.escrow(limits(2, 3)?),
        parking(event(1, 1, 10)?, 1_000),
    )
    .await?;
    drop(tables);
    folder.lengthen_the_last_record("escrow")?;
    let reopened = folder.open().await?;
    let mut store = reopened.escrow(limits(2, 3)?);

    let read = rejected(
        &mut store,
        ReadParked {
            awaited: controller(1)?,
        },
    )
    .await?;
    let evicted = rejected(
        &mut store,
        EvictExpired {
            now: StoreInstant::from_unix_millis(61_000),
        },
    )
    .await?;

    assert!(
        matches!(
            side_table_fault(&read.reason)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the read failed with {:?}",
        read.reason
    );
    assert!(
        matches!(
            side_table_fault(&evicted.reason)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the eviction failed with {:?}",
        evicted.reason
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn escrow_that_lost_its_count_refuses_to_release_what_it_holds() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let parked = event(1, 1, 10)?;
    completed(
        &mut tables.escrow(limits(2, 3)?),
        parking(parked.clone(), 1_000),
    )
    .await?;
    drop(tables);
    folder.remove_the_first_record("escrow")?;
    let reopened = folder.open().await?;
    let mut store = reopened.escrow(limits(2, 3)?);
    let release = ReleaseParked {
        slot: parked.slot.clone(),
    };

    let released = rejected(&mut store, release.clone()).await?;
    let still_parked = completed(
        &mut store,
        ReadParked {
            awaited: controller(1)?,
        },
    )
    .await?;

    assert_eq!(released.operation, release);
    assert!(
        matches!(
            side_table_fault(&released.reason)?,
            SideTableFault::EscrowUndercounted { counted: 0 }
        ),
        "the release failed with {:?}",
        released.reason
    );
    assert_eq!(still_parked.events, [parked]);
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parkings_racing_for_the_last_places_fill_the_escrow_and_no_more() -> TestOutcome {
    const RIVALS: u8 = 8;
    const PLACES: u32 = 4;
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let store = tables.escrow(limits(2, PLACES)?);
    let together = Arc::new(Barrier::new(usize::from(RIVALS)));

    let racing = (1..=RIVALS)
        .map(|rival| {
            let (store, together) = (store.clone(), Arc::clone(&together));
            tokio::spawn(async move {
                let parking = parking(event(rival, 1, rival)?, 1_000);
                together.wait().await;
                let parked: Outcome<ParkEvent, StoreFault> =
                    FjallEscrowStore::run(store, parking).await;
                Ok::<_, ConformanceError>(parked)
            })
        })
        .collect::<Vec<_>>();
    let mut parked = Vec::new();
    let mut turned_away = 0_u32;
    for (rival, raced) in (1..=RIVALS).zip(racing) {
        match raced.await?? {
            Outcome::Completed(EscrowParking::Parked) => parked.push(rival),
            Outcome::Rejected {
                reason: EscrowParkRefusal::EscrowFull { limit },
                ..
            } if limit.get() == PLACES => turned_away += 1,
            Outcome::Completed(other) => {
                return Err(format!("rival {rival} completed with {other:?}").into());
            }
            Outcome::Rejected { reason, .. } => {
                return Err(format!("rival {rival} was refused with {reason:?}").into());
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(format!("rival {rival} is uncertain: {reason:?}").into());
            }
        }
    }

    let mut held = Vec::new();
    for rival in 1..=RIVALS {
        let read = completed(
            &mut store.clone(),
            ReadParked {
                awaited: controller(rival)?,
            },
        )
        .await?;
        held.extend(read.events.into_iter().map(|_parked| rival));
    }
    assert_eq!(u32::try_from(parked.len())?, PLACES);
    assert_eq!(turned_away, u32::from(RIVALS) - PLACES);
    assert_eq!(held, parked);
    drop(store);
    drop(tables);
    Ok(folder.remove()?)
}
