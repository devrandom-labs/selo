//! Running one operation on a backend from inside another backend's composition.

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;

/// Run `operation` on `backend`.
pub(crate) async fn asked<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Outcome<Operation, Uncertainty>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    Backend::run(backend.prepare(), operation).await
}
