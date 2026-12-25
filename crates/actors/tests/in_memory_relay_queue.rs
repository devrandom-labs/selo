//! The in-memory relay queue, held to the relay-queue laws on a running `App`, and the
//! refusal only this backend gives: a queue whose table actor retired.

mod table_app;

use std::error::Error;

use bombay::ShutdownError;
use bombay::prelude::*;
use selo_actors::{
    EnqueueEnvelope, InMemoryRelayQueue, InMemoryRelayTable, MailboxSenderClass,
    RelayEnqueueRefusal,
};
use selo_store_conformance::{StoreFixture, mailbox_envelope, rejected, relay_law_policy};
use table_app::{RunningTable, TableNotRegistered, undelivered_call};

type TestOutcome = Result<(), Box<dyn Error>>;

async fn running_table()
-> Result<impl StoreFixture<Store = InMemoryRelayQueue, Failure = ShutdownError>, Box<dyn Error>> {
    let app = App::new()
        .actor(InMemoryRelayTable::new(relay_law_policy()).stop_on_shutdown())
        .start()
        .await?;
    let table = app
        .endpoint::<StopOnShutdown<InMemoryRelayTable>, _>()
        .ok_or(TableNotRegistered)?;
    Ok(RunningTable {
        store: InMemoryRelayQueue::new(table),
        retire: move || app.shutdown(),
    })
}

mod laws {
    use super::running_table;

    selo_store_conformance::relay_queue_laws!(running_table());
}

mod external_laws {
    use super::running_table;

    selo_store_conformance::external_relay_queue_laws!(running_table());
}

#[tokio::test]
async fn retired_table_refuses_an_enqueue_as_unavailable_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let enqueue = EnqueueEnvelope {
        envelope: mailbox_envelope(1, 10)?,
        sender_class: MailboxSenderClass::OpenExternal,
    };

    let refused = rejected(&mut store, enqueue.clone()).await?;

    let RelayEnqueueRefusal::Unavailable(fault) = &refused.reason else {
        return Err(refused.reason.into());
    };
    assert!(
        matches!(undelivered_call(fault), Some(LocalCallError::Closed)),
        "a retired table closes its mailbox, and the enqueue failed with {fault:?}"
    );
    assert_eq!(refused.operation, enqueue);
    Ok(())
}
