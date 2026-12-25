//! The in-memory mesh directory store, held to the mesh-directory-store laws on a running
//! `App`, and the refusal only this backend gives: a store whose table actor retired.

mod table_app;

use std::error::Error;

use bombay::ShutdownError;
use bombay::prelude::*;
use selo_actors::{
    InMemoryMeshDirectoryStore, InMemoryMeshDirectoryTable, LoadDirectoryState,
    PendingDeviceTombstone, PutPendingTombstone,
};
use selo_store_conformance::{StoreFixture, controller, device, rejected};
use table_app::{RunningTable, TableNotRegistered, undelivered_call};

type TestOutcome = Result<(), Box<dyn Error>>;

async fn running_table() -> Result<
    impl StoreFixture<Store = InMemoryMeshDirectoryStore, Failure = ShutdownError>,
    Box<dyn Error>,
> {
    let app = App::new()
        .actor(InMemoryMeshDirectoryTable::new().stop_on_shutdown())
        .start()
        .await?;
    let table = app
        .endpoint::<StopOnShutdown<InMemoryMeshDirectoryTable>, _>()
        .ok_or(TableNotRegistered)?;
    Ok(RunningTable {
        store: InMemoryMeshDirectoryStore::new(table),
        retire: move || app.shutdown(),
    })
}

mod laws {
    use super::running_table;

    selo_store_conformance::mesh_directory_store_laws!(running_table());
}

#[tokio::test]
async fn retired_table_refuses_a_tombstone_write_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let write = PutPendingTombstone {
        tombstone: PendingDeviceTombstone {
            controller: controller(1)?,
            device: device(10)?,
        },
    };

    let refused = rejected(&mut store, write.clone()).await?;

    assert!(
        matches!(
            undelivered_call(&refused.reason),
            Some(LocalCallError::Closed)
        ),
        "a retired table closes its mailbox, and the tombstone write failed with {:?}",
        refused.reason
    );
    assert_eq!(refused.operation, write);
    Ok(())
}

#[tokio::test]
async fn retired_table_refuses_a_directory_load_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;

    let refused = rejected(&mut store, LoadDirectoryState).await?;

    assert!(
        matches!(
            undelivered_call(&refused.reason),
            Some(LocalCallError::Closed)
        ),
        "a retired table closes its mailbox, and the load failed with {:?}",
        refused.reason
    );
    assert_eq!(refused.operation, LoadDirectoryState);
    Ok(())
}
