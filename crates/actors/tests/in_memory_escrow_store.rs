//! The in-memory escrow store, held to the escrow-store laws on a running `App`, and the
//! refusal only this backend gives: a store whose table actor retired.

mod table_app;

use std::error::Error;

use bombay::ShutdownError;
use bombay::prelude::*;
use selo_actors::{
    EscrowParkRefusal, EscrowSlot, InMemoryEscrowStore, InMemoryEscrowTable, ParkEvent,
    ParkedEvent, StoreInstant,
};
use selo_bombay::EscrowCause;
use selo_core::SequenceNo;
use selo_store_conformance::{
    StoreFixture, controller, escrow_law_limits, event_said, frame, rejected,
};
use table_app::{RunningTable, TableNotRegistered, undelivered_call};

type TestOutcome = Result<(), Box<dyn Error>>;

async fn running_table()
-> Result<impl StoreFixture<Store = InMemoryEscrowStore, Failure = ShutdownError>, Box<dyn Error>> {
    let app = App::new()
        .actor(InMemoryEscrowTable::new(escrow_law_limits()?).stop_on_shutdown())
        .start()
        .await?;
    let table = app
        .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
        .ok_or(TableNotRegistered)?;
    Ok(RunningTable {
        store: InMemoryEscrowStore::new(table),
        retire: move || app.shutdown(),
    })
}

mod laws {
    use super::running_table;

    selo_store_conformance::escrow_store_laws!(running_table());
}

#[tokio::test]
async fn retired_table_refuses_a_parking_as_unavailable_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let parking = ParkEvent {
        event: ParkedEvent {
            slot: EscrowSlot {
                awaited: controller(1)?,
                sn: SequenceNo::new(4),
                event_said: event_said(10)?,
            },
            cause: EscrowCause::OutOfOrder,
            frame: frame(0xA1)?,
        },
        parked_at: StoreInstant::from_unix_millis(1_000),
    };

    let refused = rejected(&mut store, parking.clone()).await?;

    let EscrowParkRefusal::Unavailable(fault) = &refused.reason else {
        return Err(refused.reason.into());
    };
    assert!(
        matches!(undelivered_call(fault), Some(LocalCallError::Closed)),
        "a retired table closes its mailbox, and the parking failed with {fault:?}"
    );
    assert_eq!(refused.operation, parking);
    Ok(())
}
