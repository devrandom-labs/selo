//! The in-memory OAuth grant store, held to the OAuth grant-store laws on a running `App`,
//! and the refusals only this backend gives: a store whose table actor retired.

mod table_app;

use std::error::Error;

use bombay::ShutdownError;
use bombay::prelude::*;
use selo_actors::{
    BurnChallengeOnce, InMemoryOAuthGrantStore, InMemoryOAuthGrantTable, OAuthGrantStoreRefusal,
    ReadVleiPresentationBySaid,
};
use selo_store_conformance::{StoreFixture, event_said, oauth_law_limits, rejected};
use table_app::{RunningTable, TableNotRegistered, undelivered_call};

type TestOutcome = Result<(), Box<dyn Error>>;

async fn running_table() -> Result<
    impl StoreFixture<Store = InMemoryOAuthGrantStore, Failure = ShutdownError>,
    Box<dyn Error>,
> {
    let app = App::new()
        .actor(InMemoryOAuthGrantTable::new(oauth_law_limits()).stop_on_shutdown())
        .start()
        .await?;
    let table = app
        .endpoint::<StopOnShutdown<InMemoryOAuthGrantTable>, _>()
        .ok_or(TableNotRegistered)?;
    Ok(RunningTable {
        store: InMemoryOAuthGrantStore::new(table),
        retire: move || app.shutdown(),
    })
}

mod laws {
    use super::running_table;

    selo_store_conformance::oauth_grant_store_laws!(running_table());
}

#[tokio::test]
async fn retired_table_refuses_a_challenge_burn_as_unavailable_and_hands_it_back() -> TestOutcome {
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let burn = BurnChallengeOnce {
        challenge_hash_b64: "retired-challenge".to_owned(),
        expires_at_unix_s: 1_060,
        evaluated_at_unix_s: 1_000,
    };

    let refused = rejected(&mut store, burn.clone()).await?;

    let OAuthGrantStoreRefusal::Unavailable(fault) = &refused.reason else {
        return Err(format!("expected Unavailable, got {:?}", refused.reason).into());
    };
    assert!(
        matches!(undelivered_call(fault), Some(LocalCallError::Closed)),
        "a retired table closes its mailbox, and the operation failed with {fault:?}"
    );
    assert_eq!(refused.operation, burn);
    Ok(())
}

#[tokio::test]
async fn retired_table_refuses_a_presentation_read_as_unavailable_and_hands_it_back() -> TestOutcome
{
    let mut fixture = running_table().await?;
    let mut store = fixture.store().clone();
    fixture.retire().await?;
    let read = ReadVleiPresentationBySaid {
        presentation_said: event_said(10)?,
        evaluated_at_unix_s: 2_000,
    };

    let refused = rejected(&mut store, read.clone()).await?;

    let OAuthGrantStoreRefusal::Unavailable(fault) = &refused.reason else {
        return Err(format!("expected Unavailable, got {:?}", refused.reason).into());
    };
    assert!(
        matches!(undelivered_call(fault), Some(LocalCallError::Closed)),
        "a retired table closes its mailbox, and the read failed with {fault:?}"
    );
    assert_eq!(refused.operation, read);
    Ok(())
}
