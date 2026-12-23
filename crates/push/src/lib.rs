//! Stateless pure-Bombay mobile wake worker (`selo-push`, HLD §5.3 & LLD §4.3.4).
//!
//! Subscribes to `selo/relay/wake` over the mTLS Zenoh mesh with startup and runtime
//! gap/overflow replay catch-up and per-session provenance filtering, enforces per-device
//! [`selo_core::WakeClass`] pacing via keyed virtual [`DevicePushPacer`] actors (`<= 2/hr`
//! rolling cap on `BackgroundSync` while forwarding `UserActionRequired` immediately with
//! two-phase reserve/commit), preserves each [`selo_core::SealedPushTeaser`]'s
//! cross-envelope [`selo_core::PushTeaserContext`], and delegates deadline-bounded outbound
//! APNs/FCM delivery strictly through the typed [`PushTransport`] `Service` contract.
//!
//! Holds zero local databases (`fjall`/`postgres` forbidden) and exposes zero mesh actors.

mod pacer;
mod policy;
mod transport;
mod worker;

pub use pacer::{
    DEFAULT_MAX_DISPATCH_RETRIES, DevicePushPacer, PacingReservationOutcome, PushAdmissionActor,
    PushClock, PushDispatchOrderRequest, PushDispatchSettlement, PushDispatchWorker,
    PushDisposition, PushOutcomeCollector, PushTicket, SequencedSettlement, SettledPushWake,
};
pub use policy::{
    DEFAULT_BACKGROUND_CAP_PER_HOUR, DEFAULT_BACKGROUND_WINDOW, DEFAULT_DEDUP_RING_CAPACITY,
    DevicePacingWindow, PacingVerdict, PushDispatchOrder, PushPacerPolicy, PushPriorityProfile,
    PushReservationId,
};
pub use transport::{
    DispatchPushWake, PushDeliveryReceipt, PushDeliveryRefusal, PushTimeoutError, PushTransport,
    PushTransportFault, SilentPushTransport, TimedPushRunner, TimedPushTransport,
};
pub use worker::{
    DEFAULT_ADMISSION_TIMEOUT, DEFAULT_DISPATCH_TIMEOUT, DEFAULT_PACER_CAPACITY,
    DEFAULT_PACER_IDLE_PASSIVATION, DEFAULT_PUSH_IN_FLIGHT, PushLifecycle, PushReceiveError,
    PushShutdownError, PushStartupError, PushWorkerConfig, PushWorkerMetrics, PushWorkerNode,
    WakeSubscriberAnchor, should_admit_provenance, start_push_worker,
};
