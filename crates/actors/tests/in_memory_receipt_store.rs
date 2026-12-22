//! The in-memory receipt store, held to the receipt-store laws on a running `App`, and the
//! refusals only this backend gives: a store whose table actor retired.

use std::error::Error;
use std::future::Future;

use bombay::ShutdownError;
use bombay::prelude::*;
use selo_actors::{
    InMemoryReceiptStore, InMemoryReceiptTable, PlaceReceipt, ReadReceipt, ReceiptCoordinate,
    ReceiptPlacementRefusal,
};
use selo_core::SequenceNo;
use selo_store_conformance::{StoreFixture, controller, event_said, frame, rejected};

type TestOutcome = Result<(), Box<dyn Error>>;

/// The table actor's endpoint was not there to project.
#[derive(Debug, thiserror::Error)]
#[error("the receipt table was not registered as a single actor")]
struct TableNotRegistered;

/// A receipt store and the application that runs its table.
struct RunningTable<Retire> {
    store: InMemoryReceiptStore,
    retire: Retire,
}

impl<Retire, Retiring> StoreFixture for RunningTable<Retire>
where
    Retire: FnOnce() -> Retiring,
    Retiring: Future<Output = Result<(), ShutdownError>>,
{
    type Store = InMemoryReceiptStore;
    type Failure = ShutdownError;

    fn store(&mut self) -> &mut InMemoryReceiptStore {
        &mut self.store
    }

    fn retire(self) -> impl Future<Output = Result<(), ShutdownError>> {
        (self.retire)()
    }
}

async fn running_table()
-> Result<impl StoreFixture<Store = InMemoryReceiptStore, Failure = ShutdownError>, Box<dyn Error>>
{
    let app = App::new()
        .actor(InMemoryReceiptTable::default().stop_on_shutdown())
        .start()
        .await?;
    let table = app
        .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
        .ok_or(TableNotRegistered)?;
    Ok(RunningTable {
        store: InMemoryReceiptStore::new(table),
        retire: move || app.shutdown(),
    })
}

mod laws {
    use super::running_table;

    selo_store_conformance::receipt_store_laws!(running_table());
}

#[tokio::test]
async fn retired_table_refuses_a_placement_as_unavailable_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let placement = PlaceReceipt {
        coordinate: ReceiptCoordinate {
            subject: controller(1)?,
            sn: SequenceNo::new(0),
            event_said: event_said(10)?,
        },
        receipt: frame(0xA1)?,
    };

    let refused = rejected(&mut store, placement.clone()).await?;

    assert!(
        matches!(refused.reason, ReceiptPlacementRefusal::Unavailable(_)),
        "a retired table must refuse as unavailable, and refused with {:?}",
        refused.reason
    );
    assert_eq!(refused.operation, placement);
    Ok(())
}

#[tokio::test]
async fn retired_table_refuses_a_read_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let read = ReadReceipt {
        coordinate: ReceiptCoordinate {
            subject: controller(1)?,
            sn: SequenceNo::new(0),
            event_said: event_said(10)?,
        },
    };

    let refused = rejected(&mut store, read.clone()).await?;

    assert_eq!(refused.operation, read);
    Ok(())
}
