//! Running one operation on a store and requiring the outcome a law names.

use std::fmt::Debug;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use selo_actors::StoreFault;
use std::convert::Infallible;

use selo_bombay::{MailboxBatchError, WireBoundError};
use selo_core::{FrameValidationError, RelayCryptoError, RoleIdentifierError};

/// A store broke a law, or a law could not build its scenario.
#[derive(Debug, thiserror::Error)]
pub enum ConformanceError {
    /// An operation the law requires to complete was rejected.
    #[error("the operation must complete, and was rejected: {reason}")]
    Rejected {
        /// The rejection, as the store reported it.
        reason: String,
    },
    /// An operation the law requires to settle was left uncertain.
    #[error("the operation must settle, and is uncertain")]
    Uncertain(#[source] StoreFault),
    /// An operation the law requires to be rejected completed.
    #[error("the operation must be rejected, and completed with {accepted}")]
    Completed {
        /// What the operation completed with.
        accepted: String,
    },
    /// An operation was rejected for a reason other than the one the law names.
    #[error("the operation was rejected for another reason: {reason}")]
    OtherRefusal {
        /// The rejection, as the store reported it.
        reason: String,
    },
    /// A sample identifier or SAID is not well formed.
    #[error("a sample identifier is not well formed")]
    Sample(#[from] RoleIdentifierError),
    /// A sample frame was refused.
    #[error("a sample frame was refused")]
    SampleFrame(#[from] FrameValidationError),
    /// A sample limit is out of bounds.
    #[error("a sample limit is out of bounds")]
    SampleLimit(#[from] WireBoundError),
    /// A sample quota is zero.
    #[error("a sample quota is zero")]
    SampleQuota,
    /// A sample mailbox position is zero.
    #[error("a sample mailbox position is zero")]
    SamplePosition,
    /// A sample sealed envelope was refused.
    #[error("a sample sealed envelope was refused")]
    SampleEnvelope(#[from] RelayCryptoError<Infallible>),
    /// A sample mailbox batch is not one a relay may send.
    #[error("a sample mailbox batch is not one a relay may send")]
    SampleBatch(#[from] MailboxBatchError),
}

/// A rejected operation: the operation handed back, and why it was rejected.
pub struct Refused<Operation: OwnedItem> {
    /// The operation the store handed back.
    pub operation: Operation,
    /// Why the store rejected it.
    pub reason: <Operation as OwnedItem>::Rejection,
}

/// Run `operation` on `store` and require it to complete.
///
/// # Errors
/// Returns [`ConformanceError::Rejected`] or [`ConformanceError::Uncertain`] when it does
/// not.
pub async fn completed<Store, Operation>(
    store: &mut Store,
    operation: Operation,
) -> Result<<Operation as OwnedItem>::Accepted, ConformanceError>
where
    Store: Service<Operation, StoreFault>,
    Operation: OwnedItem,
    <Operation as OwnedItem>::Rejection: Debug,
{
    match Store::run(store.prepare(), operation).await {
        Outcome::Completed(accepted) => Ok(accepted),
        Outcome::Rejected { reason, .. } => Err(ConformanceError::Rejected {
            reason: format!("{reason:?}"),
        }),
        Outcome::Uncertain { reason, .. } => Err(ConformanceError::Uncertain(reason)),
    }
}

/// Run `operation` on `store` and require it to be rejected.
///
/// # Errors
/// Returns [`ConformanceError::Completed`] or [`ConformanceError::Uncertain`] when it is
/// not.
pub async fn rejected<Store, Operation>(
    store: &mut Store,
    operation: Operation,
) -> Result<Refused<Operation>, ConformanceError>
where
    Store: Service<Operation, StoreFault>,
    Operation: OwnedItem,
    <Operation as OwnedItem>::Accepted: Debug,
{
    match Store::run(store.prepare(), operation).await {
        Outcome::Rejected { operation, reason } => Ok(Refused { operation, reason }),
        Outcome::Completed(accepted) => Err(ConformanceError::Completed {
            accepted: format!("{accepted:?}"),
        }),
        Outcome::Uncertain { reason, .. } => Err(ConformanceError::Uncertain(reason)),
    }
}
