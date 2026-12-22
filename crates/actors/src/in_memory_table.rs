//! How an in-memory store asks the actor that owns its table.
//!
//! One actor owns each in-memory table, so a table needs no lock: its mailbox orders the
//! operations, and every operation applies whole.

use bombay::actors::external::Outcome;
use bombay::behavior::{OwnedItem, Protocol};
use bombay::prelude::MailAddr;
use bombay::{CallReply, EndpointRef, LocalCallError};

use crate::store_fault::StoreFault;

/// What a table answers an operation with.
pub(crate) type TableVerdict<Operation> =
    Result<<Operation as OwnedItem>::Accepted, <Operation as OwnedItem>::Rejection>;

/// Ask `table` to apply `operation`, and settle the answer as the operation's outcome.
///
/// A table that ended the call without answering leaves the operation uncertain. A call the
/// table never read is a refusal: nothing was applied.
pub(crate) async fn settle_on_table<Table, Operation>(
    table: EndpointRef<Table>,
    operation: Operation,
    call: fn(Operation, CallReply<TableVerdict<Operation>>) -> Table::Msg,
) -> Outcome<Operation, StoreFault>
where
    Table: Protocol<Addr = MailAddr>,
    Table::Msg: Send + 'static,
    Operation: OwnedItem + Clone + 'static,
    <Operation as OwnedItem>::Accepted: 'static,
    <Operation as OwnedItem>::Rejection: From<StoreFault> + 'static,
{
    // The outcome hands the operation back on every failure, and a failed delivery drops the
    // copy it carried.
    let sent = operation.clone();
    match table.call_method(move |reply| call(sent, reply)).await {
        Ok(Ok(accepted)) => Outcome::Completed(accepted),
        Ok(Err(reason)) => Outcome::Rejected { operation, reason },
        Err(LocalCallError::Unanswered) => Outcome::Uncertain {
            operation,
            reason: StoreFault::new(LocalCallError::Unanswered),
        },
        Err(undelivered) => Outcome::Rejected {
            operation,
            reason: StoreFault::new(undelivered).into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use bombay::actors::external::Outcome;
    use bombay::behavior::{Actions, BehaviorActed, Never, OwnedItem};
    use bombay::prelude::*;

    use super::{TableVerdict, settle_on_table};
    use crate::store_fault::StoreFault;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Probe(u8);

    impl OwnedItem for Probe {
        type Accepted = u8;
        type Rejection = StoreFault;
        type Prerequisite = Never;
    }

    enum ProbeCall {
        Ask {
            probe: Probe,
            reply: CallReply<TableVerdict<Probe>>,
        },
    }

    fn ask(probe: Probe, reply: CallReply<TableVerdict<Probe>>) -> ProbeCall {
        ProbeCall::Ask { probe, reply }
    }

    /// A table that reads every call and ends it without an answer.
    struct SilentTable;

    #[bombay::actor]
    impl SilentTable {
        fn receive(&mut self, call: ProbeCall) -> BehaviorActed<Self> {
            let ProbeCall::Ask {
                probe: _unapplied,
                reply: _unanswered,
            } = call;
            Ok(Actions::cont())
        }
    }

    #[derive(Debug, thiserror::Error)]
    enum ProbeFailure {
        #[error("the silent table was not registered as a single actor")]
        TableNotRegistered,
        #[error("the call settled, and it must stay uncertain")]
        Settled,
    }

    #[tokio::test]
    async fn unanswered_call_leaves_the_operation_uncertain_and_hands_it_back()
    -> Result<(), Box<dyn Error>> {
        let app = App::new()
            .actor(SilentTable.stop_on_shutdown())
            .start()
            .await?;
        let table = app
            .endpoint::<StopOnShutdown<SilentTable>, _>()
            .ok_or(ProbeFailure::TableNotRegistered)?;

        let outcome = settle_on_table(table, Probe(7), ask).await;

        let Outcome::Uncertain { operation, reason } = outcome else {
            return Err(ProbeFailure::Settled.into());
        };
        assert_eq!(operation, Probe(7));
        assert!(
            matches!(
                reason
                    .source()
                    .and_then(|cause| cause.downcast_ref::<LocalCallError>()),
                Some(LocalCallError::Unanswered)
            ),
            "an unanswered call is the uncertainty's cause, and it was {reason:?}"
        );
        app.shutdown().await?;
        Ok(())
    }
}
