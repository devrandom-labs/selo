//! Typed Bombay `Service` contract for outbound mobile push delivery (APNs / FCM),
//! including deadline-bounded transport execution ([`TimedPushTransport`]).

use std::future::{Future, ready};
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use tokio::time::timeout;

use crate::policy::PushDispatchOrder;

/// One outbound push notification dispatch submitted to a [`PushTransport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchPushWake {
    /// Ticket correlating this in-flight dispatch inside [`crate::PushDispatchWorker`].
    pub ticket: crate::pacer::PushTicket,
    /// Validated priority, collapse key, context, and optional E2EE teaser.
    pub order: PushDispatchOrder,
    /// Bounded backoff delay applied outside the actor before executing a retry attempt.
    pub retry_backoff: Duration,
}

/// Receipt returned by APNs/FCM when a push notification is accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushDeliveryReceipt {
    /// Ticket of the settled dispatch.
    pub ticket: crate::pacer::PushTicket,
    /// Provider-assigned notification ID (e.g. `apns-id` or FCM message name).
    pub provider_message_id: String,
}

/// Authoritative provider refusal that will not succeed by blind retry.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PushDeliveryRefusal {
    /// The device has no active APNs/FCM registration token or the token was invalidated.
    #[error("device push token is unregistered or invalidated")]
    DeviceTokenUnregistered,
    /// The push payload exceeded the provider's wire budget.
    #[error("push payload exceeded provider wire limit")]
    PayloadTooLarge,
    /// Push service credentials (`.p8` JWT or FCM OAuth token) were rejected.
    #[error("push provider rejected worker credentials")]
    UnauthorizedCredentials,
    /// Provider rejected the request with a terminal reason.
    #[error("push provider rejected dispatch: {reason}")]
    ProviderRejected {
        /// Diagnostic description returned by the provider.
        reason: String,
    },
}

/// Outbound provider dispatch exceeded its configured deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("outbound push provider timed out after {timeout:?}")]
pub struct PushTimeoutError {
    /// Deadline that elapsed before the provider answered.
    pub timeout: Duration,
}

/// Transient transport fault leaving push delivery uncertain (network drop, timeout, 5xx).
#[derive(Debug, thiserror::Error)]
#[error("outbound push transport fault: {0}")]
pub struct PushTransportFault(#[source] Box<dyn std::error::Error + Send + Sync>);

impl PushTransportFault {
    /// Wrap a provider transport failure without losing its source error.
    pub fn new(cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(cause))
    }
}

impl OwnedItem for DispatchPushWake {
    type Accepted = PushDeliveryReceipt;
    type Rejection = PushDeliveryRefusal;
    type Prerequisite = Never;
}

/// Outbound push provider contract interpreted strictly outside actor turns.
pub trait PushTransport:
    Service<DispatchPushWake, PushTransportFault> + Clone + Sync + 'static
{
}

impl<T> PushTransport for T where
    T: Service<DispatchPushWake, PushTransportFault> + Clone + Sync + 'static
{
}

/// Transport decorator bounding every outbound provider call with `deadline` so a hung
/// APNs/FCM connection settles cleanly as [`Outcome::Uncertain`] and releases its slot.
#[derive(Clone, Debug)]
pub struct TimedPushTransport<T> {
    inner: T,
    deadline: Duration,
}

impl<T> TimedPushTransport<T> {
    /// Wrap `inner` with an upper-bound per-request `deadline`.
    #[must_use]
    pub const fn new(inner: T, deadline: Duration) -> Self {
        Self { inner, deadline }
    }
}

/// Prepared runner for [`TimedPushTransport`].
pub struct TimedPushRunner<R> {
    inner: R,
    deadline: Duration,
}

impl<T: PushTransport> Service<DispatchPushWake, PushTransportFault> for TimedPushTransport<T> {
    type Runner = TimedPushRunner<T::Runner>;

    fn prepare(&mut self) -> Self::Runner {
        TimedPushRunner {
            inner: self.inner.prepare(),
            deadline: self.deadline,
        }
    }

    async fn run(
        runner: Self::Runner,
        operation: DispatchPushWake,
    ) -> Outcome<DispatchPushWake, PushTransportFault> {
        if !operation.retry_backoff.is_zero() {
            tokio::time::sleep(operation.retry_backoff).await;
        }
        let deadline = runner.deadline;
        let fallback_op = operation.clone();
        match timeout(deadline, T::run(runner.inner, operation)).await {
            Ok(outcome) => outcome,
            Err(_elapsed) => Outcome::Uncertain {
                operation: fallback_op,
                reason: PushTransportFault::new(PushTimeoutError { timeout: deadline }),
            },
        }
    }
}

/// Silent no-op push transport for local dry-runs and development smoke tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct SilentPushTransport;

impl Service<DispatchPushWake, PushTransportFault> for SilentPushTransport {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _service: Self,
        operation: DispatchPushWake,
    ) -> impl Future<Output = Outcome<DispatchPushWake, PushTransportFault>> + Send + 'static {
        let id = format!(
            "noop:{}:{}",
            operation.order.recipient_node_aid.to_qb64(),
            operation.ticket.number()
        );
        ready(Outcome::Completed(PushDeliveryReceipt {
            ticket: operation.ticket,
            provider_message_id: id,
        }))
    }
}
