//! A store over an in-memory table, and the application that runs the table.

use std::error::Error;
use std::future::Future;

use bombay::{LocalCallError, ShutdownError};
use selo_actors::StoreFault;
use selo_store_conformance::StoreFixture;

/// The table actor's endpoint was not there to project.
#[derive(Debug, thiserror::Error)]
#[error("the table was not registered as a single actor")]
pub(crate) struct TableNotRegistered;

/// A store and what retires the application that runs its table.
pub(crate) struct RunningTable<Store, Retire> {
    pub(crate) store: Store,
    pub(crate) retire: Retire,
}

impl<Store, Retire, Retiring> StoreFixture for RunningTable<Store, Retire>
where
    Retire: FnOnce() -> Retiring,
    Retiring: Future<Output = Result<(), ShutdownError>>,
{
    type Store = Store;
    type Failure = ShutdownError;

    fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    fn retire(self) -> impl Future<Output = Result<(), ShutdownError>> {
        (self.retire)()
    }
}

/// Why the call behind `fault` never reached a table, when that is what `fault` reports.
pub(crate) fn undelivered_call(fault: &StoreFault) -> Option<&LocalCallError> {
    fault
        .source()
        .and_then(|cause| cause.downcast_ref::<LocalCallError>())
}
