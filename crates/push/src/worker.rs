//! Stateless `selo-push` Bombay application wiring (`selo/relay/wake` subscriber with
//! paged bounded replay catch-up + per-session provenance filtering + non-blocking
//! concurrent dispatch across keyed [`DevicePushPacer`] virtual actors).

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::ports::identity::{
    ActorName, ConcreteSegmentError, IdentityNameError, NodeAid, TopicName,
};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{
    ActorExt, ActorRef, App, LocalCallError, ShutdownError, StartupError, StopHandle,
    StopOnShutdown, VirtualActorPolicy, VirtualActors, VirtualActorsSpec,
};
use bombay::remote::{
    MeshIdentity, TopicRecv, TopicReplayCompleteness, TopicSequenceProvenance, TopicSubscriber,
    TopicSubscriptionAdmission,
};
use selo_actors::system_clock;
use selo_bombay::{RelayWakeSignal, SeloTopic};
use selo_core::DeviceNodeAid;

use crate::pacer::{
    DevicePushPacer, PacingReservationOutcome, PushClock, PushDispatchOrderRequest,
    PushDispatchWorker, PushDisposition, PushOutcomeCollector,
};
use crate::policy::PushPacerPolicy;
use crate::transport::{PushTransport, TimedPushTransport};

/// Default maximum concurrent outbound push provider requests in flight.
pub const DEFAULT_PUSH_IN_FLIGHT: usize = 64;

/// Default per-request outbound push provider deadline (`10s`).
pub const DEFAULT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout waiting for topic subscription admission from the relay node.
pub const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum simultaneously resident per-device [`DevicePushPacer`] virtual actors.
pub const DEFAULT_PACER_CAPACITY: NonZeroUsize = match NonZeroUsize::new(16_384) {
    Some(cap) => cap,
    None => unreachable!(),
};

/// Default idle passivation delay for [`DevicePushPacer`] (`3,660s` > 1h so passive eviction
/// never resets an active 1-hour `BackgroundSync` rate-limit window).
pub const DEFAULT_PACER_IDLE_PASSIVATION: Duration = Duration::from_mins(61);

/// Maximum number of bounded replay pages drained during startup catch-up.
const MAX_REPLAY_PAGES: usize = 64;

/// Local anchor actor required by Bombay's `App::topic_subscriber` registration.
#[derive(Default)]
pub struct WakeSubscriberAnchor;

#[bombay::actor]
impl WakeSubscriberAnchor {
    /// Readiness probe confirming the anchor actor is active.
    #[must_use]
    pub const fn active(&self) -> bool {
        true
    }
}

/// Operational counters exposed by [`PushWorkerNode`] (including subscriber overflow notices).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PushWorkerMetrics {
    /// Number of subscriber-side buffer overflow notices reported by Bombay.
    pub subscriber_overflows: u64,
    /// Number of buffered wakes recovered via startup replay admission.
    pub replayed_wakes: u64,
    /// Number of duplicate/stale deliveries filtered by per-session provenance.
    pub provenance_duplicates_skipped: u64,
    /// Number of replayed frames skipped because payload decoding failed.
    pub malformed_replayed_frames: u64,
}

/// Configuration for a stateless [`PushWorkerNode`].
#[derive(Clone, Debug)]
pub struct PushWorkerConfig {
    /// Per-device [`selo_core::WakeClass`] rate-limit and dedup policy.
    pub policy: PushPacerPolicy,
    /// Virtual-actor lifecycle policy for keyed [`DevicePushPacer`]s.
    pub virtual_actor_policy: VirtualActorPolicy,
    /// Maximum concurrent outbound provider dispatches in flight.
    pub in_flight: MailboxCapacity,
    /// Upper-bound deadline per outbound provider HTTP dispatch.
    pub dispatch_timeout: Duration,
    /// Timeout waiting for `selo/relay/wake` topic admission from the relay.
    pub admission_timeout: Duration,
    /// Wall clock reading instants for rolling `BackgroundSync` rate limits.
    pub clock: PushClock,
    /// Actor name assigned to the `selo/relay/wake` topic subscriber.
    pub subscriber_actor_name: Box<str>,
}

impl PushWorkerConfig {
    /// Standard production defaults for a stateless push worker.
    #[must_use]
    pub fn standard() -> Self {
        let in_flight = MailboxCapacity::new(DEFAULT_PUSH_IN_FLIGHT).unwrap_or_default();
        let virtual_actor_policy = VirtualActorPolicy::standard()
            .capacity(DEFAULT_PACER_CAPACITY)
            .idle_passivate_after(DEFAULT_PACER_IDLE_PASSIVATION);
        Self {
            policy: PushPacerPolicy::standard(),
            virtual_actor_policy,
            in_flight,
            dispatch_timeout: DEFAULT_DISPATCH_TIMEOUT,
            admission_timeout: DEFAULT_ADMISSION_TIMEOUT,
            clock: system_clock,
            subscriber_actor_name: Box::from("selo-push-wake-subscriber"),
        }
    }
}

impl Default for PushWorkerConfig {
    fn default() -> Self {
        Self::standard()
    }
}

/// Failure starting a stateless [`PushWorkerNode`].
#[derive(Debug, thiserror::Error)]
pub enum PushStartupError {
    /// Starting the Bombay application or joining the mTLS mesh failed.
    #[error("Bombay application startup failed: {0}")]
    App(#[from] StartupError),
    /// The `selo/relay/wake` topic name failed validation.
    #[error("invalid Selo wake topic name: {0}")]
    TopicName(#[from] ConcreteSegmentError),
    /// The configured topic subscriber actor name failed Bombay validation.
    #[error("invalid topic subscriber actor name: {0:?}")]
    ActorName(IdentityNameError),
    /// Subscribing to `selo/relay/wake` or requesting topic admission failed.
    #[error("failed to subscribe or admit selo/relay/wake topic: {reason}")]
    TopicSubscription {
        /// Diagnostic description from the mesh transport.
        reason: String,
    },
}

/// Failure shutting down a running [`PushWorkerNode`].
#[derive(Debug, thiserror::Error)]
pub enum PushShutdownError {
    /// Bombay actor/mesh retirement failed.
    #[error("Bombay push worker shutdown failed: {0}")]
    App(#[from] ShutdownError),
}

/// Failure processing one wake event from the `selo/relay/wake` stream.
#[derive(Debug, thiserror::Error)]
pub enum PushReceiveError {
    /// A local push actor (`DevicePushPacer`, `PushDispatchWorker`, or `PushOutcomeCollector`)
    /// could not be reached.
    #[error("local push actor call failed: {0}")]
    ActorCall(#[from] LocalCallError),
}

/// Sealed static lifecycle capability implemented for a started push worker's Bombay app.
pub trait PushLifecycle: Send {
    /// Obtain a [`StopHandle`] requesting graceful worker stop.
    fn stop_handle(&self) -> StopHandle;
    /// Cancel-safe wait until stop is requested or an actor terminates.
    fn wait_stopped(&mut self) -> impl Future<Output = ()> + Send;
    /// Drain and retire every actor and mesh session.
    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send;
}

enum StopWatch<Stopped> {
    Running(Pin<Box<Stopped>>),
    Stopped,
}

struct AppLifecycle<Stopped, Shut> {
    stop_handle: StopHandle,
    stopped: StopWatch<Stopped>,
    shutdown: Shut,
}

impl<Stopped, Shut, ShutFut> PushLifecycle for AppLifecycle<Stopped, Shut>
where
    Stopped: Future<Output = ()> + Send,
    Shut: FnOnce() -> ShutFut + Send,
    ShutFut: Future<Output = Result<(), ShutdownError>> + Send,
{
    fn stop_handle(&self) -> StopHandle {
        self.stop_handle.clone()
    }

    async fn wait_stopped(&mut self) {
        if let StopWatch::Running(stopped) = &mut self.stopped {
            stopped.as_mut().await;
            self.stopped = StopWatch::Stopped;
        }
    }

    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send {
        (self.shutdown)()
    }
}

/// Whether Bombay's per-`(publisher, epoch, runtime)` sequence provenance permits
/// admitting a live wake delivery.
///
/// Accepts `Initial`, `InOrder`, `Gap`, `OutOfOrder`, `EpochReset`, and `SessionReset`
/// (relay restart resetting sequence to `0`), skipping only `Duplicate` and
/// `StaleOrDuplicate`.
#[must_use]
pub const fn should_admit_provenance(provenance: &TopicSequenceProvenance) -> bool {
    !matches!(
        provenance,
        TopicSequenceProvenance::Duplicate { .. }
            | TopicSequenceProvenance::StaleOrDuplicate { .. }
    )
}

/// Running stateless `selo-push` worker subscribed to `selo/relay/wake`.
pub struct PushWorkerNode<S, Id: MeshIdentity + 'static> {
    app: S,
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    dispatcher: ActorRef<StopOnShutdown<PushDispatchWorker>>,
    collector: ActorRef<PushOutcomeCollector>,
    wake_subscriber: TopicSubscriber<RelayWakeSignal, Id>,
    replayed: VecDeque<RelayWakeSignal>,
    max_in_flight: usize,
    pending_settlements: usize,
    subscription_ended: bool,
    metrics: PushWorkerMetrics,
}

impl<S: PushLifecycle, Id: MeshIdentity + 'static> PushWorkerNode<S, Id> {
    /// Handle requesting graceful stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.app.stop_handle()
    }

    /// Cancel-safe wait until stop is requested or a worker actor terminates.
    pub async fn wait_stopped(&mut self) {
        self.app.wait_stopped().await;
    }

    /// Keyed per-device [`DevicePushPacer`] virtual actors.
    #[must_use]
    pub const fn pacers(&self) -> &VirtualActors<DevicePushPacer, DeviceNodeAid> {
        &self.pacers
    }

    /// Operational metrics including subscriber overflow notices and replay counts.
    #[must_use]
    pub const fn metrics(&self) -> PushWorkerMetrics {
        self.metrics
    }

    /// Concurrently admit incoming (and startup-replayed) `selo/relay/wake` signals up to
    /// `in_flight` without stalling on slow outbound provider calls, returning the next
    /// settled [`PushDisposition`] or `None` once the subscription ends and all in-flight
    /// dispatches finish.
    ///
    /// # Errors
    /// Returns [`PushReceiveError`] if a local push actor cannot be reached.
    pub async fn next_wake_disposition(
        &mut self,
    ) -> Result<Option<PushDisposition>, PushReceiveError> {
        // Fill available concurrency slots from startup-replayed frames first.
        while self.pending_settlements < self.max_in_flight {
            let Some(signal) = self.replayed.pop_front() else {
                break;
            };
            self.admit_signal(signal).await?;
        }

        loop {
            if self.subscription_ended && self.pending_settlements == 0 {
                return Ok(None);
            }

            let can_accept_live =
                !self.subscription_ended && self.pending_settlements < self.max_in_flight;

            if self.pending_settlements == 0 {
                // Nothing in flight yet; wait directly for the next live wake delivery.
                self.receive_one_live_delivery().await?;
                continue;
            }

            let collector = self.collector.clone();
            tokio::select! {
                biased;
                settled = collector.next_settled() => {
                    let disposition = settled?;
                    if let Some(next_pending) = self.pending_settlements.checked_sub(1) {
                        self.pending_settlements = next_pending;
                    }
                    return Ok(Some(disposition));
                }
                recv = self.wake_subscriber.recv(), if can_accept_live => {
                    self.handle_topic_recv(recv).await?;
                }
            }
        }
    }

    async fn receive_one_live_delivery(&mut self) -> Result<(), PushReceiveError> {
        let recv = self.wake_subscriber.recv().await;
        self.handle_topic_recv(recv).await
    }

    async fn handle_topic_recv(
        &mut self,
        recv: TopicRecv<RelayWakeSignal>,
    ) -> Result<(), PushReceiveError> {
        match recv {
            TopicRecv::Delivered(delivery) => {
                if delivery.overflow().is_some()
                    && let Some(next) = self.metrics.subscriber_overflows.checked_add(1)
                {
                    self.metrics.subscriber_overflows = next;
                }
                if !should_admit_provenance(delivery.provenance()) {
                    if let Some(next) = self.metrics.provenance_duplicates_skipped.checked_add(1) {
                        self.metrics.provenance_duplicates_skipped = next;
                    }
                    return Ok(());
                }
                self.admit_signal(delivery.into_payload()).await?;
            }
            TopicRecv::Ended(_) | TopicRecv::CheckpointLoadFailed { .. } => {
                self.subscription_ended = true;
            }
            TopicRecv::RejectedProvenance { .. } => {}
        }
        Ok(())
    }

    async fn admit_signal(&mut self, signal: RelayWakeSignal) -> Result<(), PushReceiveError> {
        let recipient = signal.recipient_node_aid.clone();
        let pacer = self.pacers.for_key(&recipient);
        let outcome = pacer.reserve(signal).await?;
        let next_pending = self
            .pending_settlements
            .checked_add(1)
            .unwrap_or(self.max_in_flight);
        self.pending_settlements = next_pending;

        match outcome {
            PacingReservationOutcome::Reserved { reservation, order } => {
                let request = PushDispatchOrderRequest {
                    order: *order,
                    pacer,
                    reservation,
                    collector: self.collector.clone(),
                };
                ActorRef::local(&self.dispatcher).send(request).await?;
            }
            PacingReservationOutcome::DuplicateSuppressed => {
                self.collector
                    .record(PushDisposition::DuplicateSuppressed)
                    .await?;
            }
            PacingReservationOutcome::RateLimitedBackgroundSync => {
                self.collector
                    .record(PushDisposition::RateLimitedBackgroundSync)
                    .await?;
            }
            PacingReservationOutcome::ClockUnavailable => {
                self.collector
                    .record(PushDisposition::ClockUnavailable)
                    .await?;
            }
        }
        Ok(())
    }

    /// Gracefully drop the topic subscription and shut down the mesh and actors.
    ///
    /// # Errors
    /// Returns [`PushShutdownError`] if actor or mesh retirement fails.
    pub async fn shutdown(self) -> Result<(), PushShutdownError> {
        let Self {
            app,
            pacers,
            dispatcher,
            collector,
            wake_subscriber,
            replayed,
            ..
        } = self;
        drop(replayed);
        drop(wake_subscriber);
        drop(collector);
        drop(dispatcher);
        drop(pacers);
        app.shutdown_app().await?;
        Ok(())
    }
}

fn decode_replay_page(
    admission: &TopicSubscriptionAdmission,
    replayed: &mut VecDeque<RelayWakeSignal>,
    metrics: &mut PushWorkerMetrics,
) {
    for frame in &admission.replayed {
        match frame.decode::<RelayWakeSignal>() {
            Ok(signal) => {
                replayed.push_back(signal);
                if let Some(next) = metrics.replayed_wakes.checked_add(1) {
                    metrics.replayed_wakes = next;
                }
            }
            Err(_decode_err) => {
                if let Some(next) = metrics.malformed_replayed_frames.checked_add(1) {
                    metrics.malformed_replayed_frames = next;
                }
            }
        }
    }
}

/// Start a stateless `selo-push` worker joined to the mTLS Zenoh mesh, admitted to
/// `selo/relay/wake` published by `relay_node`, paging any bounded replay buffer to
/// completion before serving live deliveries concurrently.
///
/// # Errors
/// Returns [`PushStartupError`] if mesh startup, topic subscription, or admission fails.
pub async fn start_push_worker<Id, Transport>(
    config: PushWorkerConfig,
    identity: Id,
    relay_node: &NodeAid,
    transport: Transport,
) -> Result<PushWorkerNode<impl PushLifecycle + use<Id, Transport>, Id>, PushStartupError>
where
    Id: MeshIdentity + 'static,
    Transport: PushTransport,
{
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let subscriber_actor =
        ActorName::try_from(config.subscriber_actor_name).map_err(PushStartupError::ActorName)?;

    let policy = config.policy;
    let clock = config.clock;
    // Never passivate a pacer faster than the rolling background rate-limit window.
    let virtual_policy = config
        .virtual_actor_policy
        .idle_passivate_after(DEFAULT_PACER_IDLE_PASSIVATION.max(policy.background_window));
    let in_flight = config.in_flight;
    let timed_transport = TimedPushTransport::new(transport, config.dispatch_timeout);

    let app = App::new()
        .identity(identity)
        .actor(WakeSubscriberAnchor)
        .actor(PushOutcomeCollector::default())
        .actor(
            PushDispatchWorker::new(in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || timed_transport.clone()),
        )
        .actor_with(move |_ctx| {
            VirtualActorsSpec::<DevicePushPacer, DeviceNodeAid, _>::with_factory(
                virtual_policy,
                move |_device: &DeviceNodeAid| DevicePushPacer::new(policy, clock),
            )
        })
        .start()
        .await?;

    let mut replayed = VecDeque::new();
    let mut metrics = PushWorkerMetrics::default();

    let setup = async {
        let wake_subscriber = app
            .topic_subscriber::<WakeSubscriberAnchor, RelayWakeSignal, _>(
                wake_topic.clone(),
                TopicSubscriberConfig::standard().with_actor_name(subscriber_actor),
            )
            .await
            .map_err(|err| PushStartupError::TopicSubscription {
                reason: err.to_string(),
            })?;

        let mut cursor: Option<u64> = None;
        for _page in 0..MAX_REPLAY_PAGES {
            let admission = app
                .request_topic_subscription_admission(
                    relay_node,
                    &wake_topic,
                    cursor,
                    config.admission_timeout,
                )
                .await
                .map_err(|err| PushStartupError::TopicSubscription {
                    reason: err.to_string(),
                })?;
            decode_replay_page(&admission, &mut replayed, &mut metrics);
            match admission.completeness {
                TopicReplayCompleteness::Complete => break,
                TopicReplayCompleteness::Page {
                    resume_after_sequence,
                } => {
                    cursor = Some(resume_after_sequence);
                }
            }
        }
        Ok::<_, PushStartupError>(wake_subscriber)
    }
    .await;

    let wake_subscriber = match setup {
        Ok(subscriber) => subscriber,
        Err(err) => {
            let _ = app.shutdown().await;
            return Err(err);
        }
    };

    let pacers = app.virtual_actors::<DevicePushPacer, DeviceNodeAid, _>();
    let dispatcher = app.actor::<StopOnShutdown<PushDispatchWorker>, _>();
    let collector = app.actor::<PushOutcomeCollector, _>();
    let stop_handle = app.stop_handle();
    let stopped = Box::pin(app.stopped());

    Ok(PushWorkerNode {
        app: AppLifecycle {
            stop_handle,
            stopped: StopWatch::Running(stopped),
            shutdown: move || app.shutdown(),
        },
        pacers,
        dispatcher,
        collector,
        wake_subscriber,
        replayed,
        max_in_flight: in_flight.get(),
        pending_settlements: 0,
        subscription_ended: false,
        metrics,
    })
}
