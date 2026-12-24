//! The durable receipt store, held to the receipt-store laws on a database on disk, and
//! what only a durable backend can show: receipts that outlive the process that kept
//! them, a stored record that no longer reads, and placements that race.

mod on_disk;

use std::error::Error;
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use on_disk::{Folder, OnDisk};
use selo_actors::{
    CborFault, PlaceReceipt, ReadReceipt, ReceiptCoordinate, ReceiptLookup, ReceiptPlacement,
    ReceiptPlacementRefusal, ReceiptSupersession, StoreFault, SupersedeReceipt,
};
use selo_core::SequenceNo;
use selo_node::{FjallReceiptStore, SideTableFault};
use selo_store_conformance::{
    ConformanceError, StoreFixture, completed, controller, event_said, frame, rejected,
};
use tokio::sync::Barrier;

type TestOutcome = Result<(), Box<dyn Error>>;

async fn fresh_receipts() -> Result<OnDisk<FjallReceiptStore>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.receipts(),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_receipts;

    selo_store_conformance::receipt_store_laws!(fresh_receipts());
}

fn coordinate(sn: u128, event: u8) -> Result<ReceiptCoordinate, ConformanceError> {
    Ok(ReceiptCoordinate {
        subject: controller(1)?,
        sn: SequenceNo::new(sn),
        event_said: event_said(event)?,
    })
}

/// The side-table fault a store fault was reported for.
fn side_table_fault(fault: &StoreFault) -> Result<&SideTableFault, Box<dyn Error>> {
    fault
        .source()
        .and_then(|cause| cause.downcast_ref::<SideTableFault>())
        .ok_or_else(|| format!("the store failed with another fault: {fault:?}").into())
}

#[tokio::test]
async fn receipts_kept_before_the_tables_close_are_read_after_they_reopen() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.receipts();
    let first = PlaceReceipt {
        coordinate: coordinate(0, 10)?,
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA1)?,
    };
    let replaced = PlaceReceipt {
        coordinate: coordinate(1, 11)?,
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA2)?,
    };
    let discarded = PlaceReceipt {
        coordinate: coordinate(2, 12)?,
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA3)?,
    };
    let superseding = SupersedeReceipt {
        coordinate: coordinate(1, 21)?,
        branch_generation: 1,
        superseded: event_said(11)?,
        receipt: frame(0xB2)?,
    };
    completed(&mut store, first.clone()).await?;
    completed(&mut store, replaced).await?;
    completed(&mut store, discarded.clone()).await?;
    let superseded = completed(&mut store, superseding.clone()).await?;
    drop(store);
    drop(tables);

    let reopened = folder.open().await?;
    let mut store = reopened.receipts();
    let read = [
        completed(
            &mut store,
            ReadReceipt {
                coordinate: first.coordinate,
            },
        )
        .await?,
        completed(
            &mut store,
            ReadReceipt {
                coordinate: superseding.coordinate,
            },
        )
        .await?,
        completed(
            &mut store,
            ReadReceipt {
                coordinate: discarded.coordinate,
            },
        )
        .await?,
    ];

    assert_eq!(superseded, ReceiptSupersession::Superseded);
    assert_eq!(
        read,
        [
            ReceiptLookup::Present {
                receipt: first.receipt
            },
            ReceiptLookup::Present {
                receipt: superseding.receipt
            },
            ReceiptLookup::Absent,
        ]
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn record_that_no_longer_reads_refuses_the_read_and_the_placement_over_it() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let placement = PlaceReceipt {
        coordinate: coordinate(0, 10)?,
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA1)?,
    };
    completed(&mut tables.receipts(), placement.clone()).await?;
    drop(tables);
    folder.lengthen_the_last_record("receipts")?;
    let reopened = folder.open().await?;
    let mut store = reopened.receipts();

    let read = rejected(
        &mut store,
        ReadReceipt {
            coordinate: placement.coordinate.clone(),
        },
    )
    .await?;
    let placed = rejected(&mut store, placement.clone()).await?;

    assert!(
        matches!(
            side_table_fault(&read.reason)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the read failed with {:?}",
        read.reason
    );
    assert_eq!(placed.operation, placement);
    let ReceiptPlacementRefusal::Unavailable(fault) = &placed.reason else {
        return Err(format!("the placement was refused with {:?}", placed.reason).into());
    };
    assert!(
        matches!(
            side_table_fault(fault)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the placement failed with {fault:?}"
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn placements_racing_for_one_position_keep_exactly_one_event() -> TestOutcome {
    const RIVALS: u8 = 8;
    let mut fixture = fresh_receipts().await?;
    let together = Arc::new(Barrier::new(usize::from(RIVALS)));

    let racing = (0..RIVALS)
        .map(|rival| {
            let (store, together) = (fixture.store().clone(), Arc::clone(&together));
            tokio::spawn(async move {
                let placement = PlaceReceipt {
                    coordinate: coordinate(0, rival)?,
                    branch_generation: 0,
                    observed_log_generation: 0,
                    receipt: frame(rival)?,
                };
                together.wait().await;
                let placed: Outcome<PlaceReceipt, StoreFault> =
                    FjallReceiptStore::run(store, placement).await;
                Ok::<_, ConformanceError>(placed)
            })
        })
        .collect::<Vec<_>>();
    let mut stored = Vec::new();
    let mut refused_for = Vec::new();
    for (rival, placed) in (0..RIVALS).zip(racing) {
        match placed.await?? {
            Outcome::Completed(ReceiptPlacement::Stored) => stored.push(rival),
            Outcome::Rejected {
                reason: ReceiptPlacementRefusal::OtherEventRecorded { recorded },
                ..
            } => refused_for.push(recorded),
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

    let [winner] = stored.as_slice() else {
        return Err(format!("the position was stored by {stored:?}").into());
    };
    let kept = completed(
        fixture.store(),
        ReadReceipt {
            coordinate: coordinate(0, *winner)?,
        },
    )
    .await?;
    assert_eq!(
        refused_for,
        vec![event_said(*winner)?; usize::from(RIVALS) - 1]
    );
    assert_eq!(
        kept,
        ReceiptLookup::Present {
            receipt: frame(*winner)?
        }
    );
    Ok(fixture.retire().await?)
}
