//! The failure every storage backend reports the same way.

/// A storage backend failed, and this is the backend's own error.
///
/// As an operation's uncertainty it means the backend cannot say whether the operation took
/// effect. Inside a refusal it means the backend failed before applying anything.
#[derive(Debug, thiserror::Error)]
#[error("the storage backend failed")]
pub struct StoreFault(#[source] Box<dyn std::error::Error + Send + Sync>);

impl StoreFault {
    /// Report `cause` as the backend's failure.
    pub fn new(cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(cause))
    }

    /// Report that the backend does not serve `operation`, and so applied nothing.
    #[must_use]
    pub fn unserved(operation: &'static str) -> Self {
        Self::new(UnservedOperation { operation })
    }
}

/// The backend has no implementation of an operation its contract names.
#[derive(Debug, thiserror::Error)]
#[error("the backend does not serve {operation}")]
struct UnservedOperation {
    operation: &'static str,
}
