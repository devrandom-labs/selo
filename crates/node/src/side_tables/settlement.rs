//! Running one table operation on the blocking pool and settling it as an outcome.

use bombay::actors::external::Outcome;
use bombay::behavior::OwnedItem;
use fjall::{PersistMode, SingleWriterTxDatabase, SingleWriterWriteTx};
use selo_actors::StoreFault;
use tokio::task::spawn_blocking;

use super::SideTableFault;

/// Why a write stopped.
pub(crate) enum WriteHalt<Refusal> {
    /// Nothing was written.
    Refused(Refusal),
    /// The write may have been applied.
    Unsure(StoreFault),
}

/// The refusal of a write whose table failed before anything was written.
pub(crate) fn refused_before_writing<Refusal: From<StoreFault>>(
    fault: SideTableFault,
) -> WriteHalt<Refusal> {
    WriteHalt::Refused(Refusal::from(StoreFault::new(fault)))
}

/// A transaction on `database` that is on disk before its commit returns.
pub(crate) fn durable_write(database: &SingleWriterTxDatabase) -> SingleWriterWriteTx<'_> {
    database.write_tx().durability(Some(PersistMode::SyncAll))
}

/// Commit `transaction`. A commit that fails may have reached the disk.
pub(crate) fn commit<Refusal>(
    transaction: SingleWriterWriteTx<'_>,
) -> Result<(), WriteHalt<Refusal>> {
    transaction
        .commit()
        .map_err(|fault| WriteHalt::Unsure(StoreFault::new(SideTableFault::Engine(fault))))
}

/// Run the read `work` of `operation` off the actor's thread.
pub(crate) async fn settle_read<Operation, Work>(
    operation: Operation,
    work: Work,
) -> Outcome<Operation, StoreFault>
where
    Operation: OwnedItem<Rejection = StoreFault> + Clone + Send + 'static,
    Operation::Accepted: Send + 'static,
    Work: FnOnce(&Operation) -> Result<Operation::Accepted, SideTableFault> + Send + 'static,
{
    let asked = operation.clone();
    match spawn_blocking(move || work(&asked)).await {
        Ok(Ok(read)) => Outcome::Completed(read),
        Ok(Err(fault)) => Outcome::Rejected {
            operation,
            reason: StoreFault::new(fault),
        },
        Err(abandoned) => Outcome::Rejected {
            operation,
            reason: StoreFault::new(SideTableFault::Abandoned(abandoned)),
        },
    }
}

/// Run the write `work` of `operation` off the actor's thread.
///
/// A write whose task did not finish may have been applied.
pub(crate) async fn settle_write<Operation, Work>(
    operation: Operation,
    work: Work,
) -> Outcome<Operation, StoreFault>
where
    Operation: OwnedItem + Clone + Send + 'static,
    Operation::Accepted: Send + 'static,
    Operation::Rejection: Send + 'static,
    Work: FnOnce(&Operation) -> Result<Operation::Accepted, WriteHalt<Operation::Rejection>>
        + Send
        + 'static,
{
    let asked = operation.clone();
    match spawn_blocking(move || work(&asked)).await {
        Ok(Ok(applied)) => Outcome::Completed(applied),
        Ok(Err(WriteHalt::Refused(reason))) => Outcome::Rejected { operation, reason },
        Ok(Err(WriteHalt::Unsure(reason))) => Outcome::Uncertain { operation, reason },
        Err(abandoned) => Outcome::Uncertain {
            operation,
            reason: StoreFault::new(SideTableFault::Abandoned(abandoned)),
        },
    }
}
