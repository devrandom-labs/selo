//! Stateless pure-Bombay mobile wake worker (`selo-push`, HLD §5.3 & LLD §4.3.4).
//!
//! Subscribes to `selo/relay/wake` over the mTLS Zenoh mesh, enforces per-device
//! [`selo_core::WakeClass`] pacing via keyed virtual [`DevicePushPacer`] actors (`<= 2/hr` rolling
//! cap on `BackgroundSync` while forwarding `UserActionRequired` immediately), preserves
//! each [`selo_core::SealedPushTeaser`]'s cross-envelope [`selo_core::PushTeaserContext`],
//! and delegates outbound APNs/FCM HTTP delivery strictly through the typed
//! [`PushTransport`] `Service` contract.
//!
//! Holds zero local databases (`fjall`/`postgres` forbidden) and exposes zero mesh actors.

mod pacer;
mod policy;
mod transport;
mod worker;

pub use pacer::{
    DevicePushPacer, PushClock, PushDispatchOrderRequest, PushDispatchWorker, PushDisposition,
    PushTicket,
};
pub use policy::{
    DEFAULT_BACKGROUND_CAP_PER_HOUR, DEFAULT_BACKGROUND_WINDOW, DEFAULT_DEDUP_RING_CAPACITY,
    DevicePacingWindow, PacingVerdict, PushDispatchOrder, PushPacerPolicy, PushPriorityProfile,
};
pub use transport::{
    DispatchPushWake, PushDeliveryReceipt, PushDeliveryRefusal, PushTransport, PushTransportFault,
    SilentPushTransport,
};
pub use worker::{
    DEFAULT_ADMISSION_TIMEOUT, DEFAULT_CATCH_UP_STASH, DEFAULT_PUSH_IN_FLIGHT, PushLifecycle,
    PushReceiveError, PushShutdownError, PushStartupError, PushWorkerConfig, PushWorkerNode,
    WakeSubscriberAnchor, start_push_worker,
};
