//! Typed Bombay `Service` contract for outbound mobile push delivery (APNs / FCM).

use std::future::{Future, ready};

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};

use crate::policy::PushDispatchOrder;

/// One outbound push notification dispatch submitted to a [`PushTransport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchPushWake {
    /// Ticket correlating this in-flight dispatch inside [`crate::PushDispatchWorker`].
    pub ticket: crate::pacer::PushTicket,
    /// Validated priority, collapse key, context, and optional E2EE teaser.
    pub order: PushDispatchOrder,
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
