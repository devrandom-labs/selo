//! Stateless `selo-push` Bombay application wiring (`selo/relay/wake` subscriber with
//! startup & runtime gap/overflow replay catch-up + per-session provenance filtering +
//! cancel-safe concurrent dispatch across keyed [`DevicePushPacer`] virtual actors).

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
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
    DEFAULT_MAX_DISPATCH_RETRIES, DevicePushPacer, PushAdmissionActor, PushClock,
    PushDispatchWorker, PushOutcomeCollector, SequencedSettlement, SettledPushWake,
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

/// Default idle passivation delay for [`DevicePushPacer`] (`61m` > 1h so passive eviction
/// never resets an active 1-hour `BackgroundSync` rate-limit window).
pub const DEFAULT_PACER_IDLE_PASSIVATION: Duration = Duration::from_mins(61);

/// Maximum number of bounded replay pages drained during startup or gap catch-up.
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
    /// Number of buffered wakes recovered via startup or runtime gap/overflow replay.
    pub replayed_wakes: u64,
    /// Number of runtime gap/overflow replay recoveries triggered after startup.
    pub runtime_replay_recoveries: u64,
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
    /// Automatic retries on transient uncertain provider failures (timeouts / 5xx).
    pub max_dispatch_retries: u8,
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
            max_dispatch_retries: DEFAULT_MAX_DISPATCH_RETRIES,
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
    /// Issue a runtime topic replay query against `relay_node` after `after_sequence`.
    fn request_replay(
        &self,
        relay_node: &NodeAid,
        topic: &TopicName,
        after_sequence: Option<u64>,
        timeout: Duration,
    ) -> impl Future<Output = Result<TopicSubscriptionAdmission, String>> + Send;
    /// Drain and retire every actor and mesh session.
    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send;
}

enum StopWatch<Stopped> {
    Running(Pin<Box<Stopped>>),
    Stopped,
}

struct RunningPushApp<Stopped, Replay, Shut> {
    stop_handle: StopHandle,
    stopped: StopWatch<Stopped>,
    replay: Replay,
    shutdown: Shut,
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

#[derive(Clone)]
struct QueuedWake {
    admission_seq: u64,
    signal: RelayWakeSignal,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum PendingReplay {
    #[default]
    Idle,
    FromStart,
    AfterSequence(u64),
}

/// Running stateless `selo-push` worker subscribed to `selo/relay/wake`.
pub struct PushWorkerNode<S, Id: MeshIdentity + 'static> {
    app: S,
    relay_node: NodeAid,
    wake_topic: TopicName,
    admission_timeout: Duration,
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    admitter: ActorRef<PushAdmissionActor>,
    collector: ActorRef<PushOutcomeCollector>,
    wake_subscriber: TopicSubscriber<RelayWakeSignal, Id>,
    replayed: VecDeque<QueuedWake>,
    next_admission_seq: u64,
    pending_replay: PendingReplay,
    max_in_flight: usize,
    pending_settlements: usize,
    last_delivered_seq: Option<u64>,
    subscription_ended: bool,
    last_observed_sequence: Option<u64>,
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

    async fn flush_pending_replay_and_admit(&mut self) -> Result<(), PushReceiveError> {
        match self.pending_replay {
            PendingReplay::Idle => {}
            PendingReplay::FromStart => {
                self.trigger_runtime_replay(None).await;
                self.pending_replay = PendingReplay::Idle;
            }
            PendingReplay::AfterSequence(after_seq) => {
                self.trigger_runtime_replay(Some(after_seq)).await;
                self.pending_replay = PendingReplay::Idle;
            }
        }
        // Fill available concurrency slots from queued/replayed wakes first (exact-once
        // cancel-safe: `PushAdmissionActor` deduplicates by `admission_seq` if cancelled).
        while self.pending_settlements < self.max_in_flight {
            let Some(queued) = self.replayed.front().cloned() else {
                break;
            };
            self.admit_signal(queued).await?;
            let _ = self.replayed.pop_front();
            if let Some(next) = self.pending_settlements.checked_add(1) {
                self.pending_settlements = next;
            }
        }
        Ok(())
    }

    /// Concurrently admit incoming (and startup/runtime-replayed) `selo/relay/wake` signals
    /// up to `in_flight` without stalling on slow outbound provider calls, returning the next
    /// [`SettledPushWake`] (identifying target device, command, and disposition) or `None` once
    /// the subscription ends and all in-flight dispatches finish.
    ///
    /// Fully cancel-safe: cancelling this future or racing inside `tokio::select!` never loses
    /// a settled disposition or leaks `pending_settlements`.
    ///
    /// # Errors
    /// Returns [`PushReceiveError`] if a local push actor cannot be reached.
    pub async fn next_wake_disposition(
        &mut self,
    ) -> Result<Option<SettledPushWake>, PushReceiveError> {
        loop {
            self.flush_pending_replay_and_admit().await?;

            // Idempotent peek_after: cancelling before return leaves the item in collector!
            if let Some(SequencedSettlement { seq, wake }) =
                self.collector.peek_after(self.last_delivered_seq).await?
            {
                self.last_delivered_seq = Some(seq);
                if let Some(next_pending) = self.pending_settlements.checked_sub(1) {
                    self.pending_settlements = next_pending;
                }
                return Ok(Some(wake));
            }

            if self.subscription_ended && self.pending_settlements == 0 {
                return Ok(None);
            }

            if self.pending_settlements == 0 {
                let recv = self.wake_subscriber.recv().await;
                self.buffer_topic_recv(recv);
                continue;
            }

            let can_accept_live =
                !self.subscription_ended && self.pending_settlements < self.max_in_flight;
            let collector = self.collector.clone();
            let acked = self.last_delivered_seq;
            let live_recv = tokio::select! {
                biased;
                ready_bell = collector.wait_non_empty(acked) => {
                    ready_bell?;
                    None
                }
                recv = self.wake_subscriber.recv(), if can_accept_live => Some(recv),
            };
            if let Some(recv) = live_recv {
                self.buffer_topic_recv(recv);
            }
        }
    }

    async fn trigger_runtime_replay(&mut self, after_sequence: Option<u64>) {
        let app = &self.app;
        let relay = &self.relay_node;
        let topic = &self.wake_topic;
        let timeout = self.admission_timeout;
        if let Ok(true) = drain_replay_pages(
            |cursor| app.request_replay(relay, topic, cursor, timeout),
            &mut self.replayed,
            &mut self.next_admission_seq,
            &mut self.metrics,
            after_sequence,
        )
        .await
            && let Some(next) = self.metrics.runtime_replay_recoveries.checked_add(1)
        {
            self.metrics.runtime_replay_recoveries = next;
        }
    }

    fn buffer_topic_recv(&mut self, recv: TopicRecv<RelayWakeSignal>) {
        match recv {
            TopicRecv::Delivered(delivery) => {
                let had_overflow = delivery.overflow().is_some();
                if had_overflow && let Some(next) = self.metrics.subscriber_overflows.checked_add(1)
                {
                    self.metrics.subscriber_overflows = next;
                }
                let provenance = delivery.provenance().clone();
                let seq = delivery.binding().sequence;
                let replay_needed = match &provenance {
                    TopicSequenceProvenance::Gap { expected, .. } => {
                        match expected.checked_sub(1) {
                            Some(prev) => PendingReplay::AfterSequence(prev),
                            None => PendingReplay::FromStart,
                        }
                    }
                    _ if had_overflow => match self.last_observed_sequence {
                        Some(prev) => PendingReplay::AfterSequence(prev),
                        None => PendingReplay::FromStart,
                    },
                    _ => PendingReplay::Idle,
                };
                if !should_admit_provenance(&provenance) {
                    if let Some(next) = self.metrics.provenance_duplicates_skipped.checked_add(1) {
                        self.metrics.provenance_duplicates_skipped = next;
                    }
                    return;
                }
                self.last_observed_sequence = Some(seq);
                if replay_needed != PendingReplay::Idle {
                    self.pending_replay = replay_needed;
                }
                let seq_id = self.next_admission_seq;
                if let Some(next) = self.next_admission_seq.checked_add(1) {
                    self.next_admission_seq = next;
                }
                self.replayed.push_back(QueuedWake {
                    admission_seq: seq_id,
                    signal: delivery.into_payload(),
                });
            }
            TopicRecv::Ended(_) | TopicRecv::CheckpointLoadFailed { .. } => {
                self.subscription_ended = true;
            }
            TopicRecv::RejectedProvenance { .. } => {}
        }
    }

    async fn admit_signal(&self, queued: QueuedWake) -> Result<(), PushReceiveError> {
        self.admitter
            .admit(queued.admission_seq, queued.signal)
            .await?;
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
            admitter,
            collector,
            wake_subscriber,
            replayed,
            ..
        } = self;
        drop(replayed);
        drop(wake_subscriber);
        drop(collector);
        drop(admitter);
        drop(pacers);
        app.shutdown_app().await?;
        Ok(())
    }
}

fn decode_replay_page(
    admission: &TopicSubscriptionAdmission,
    replayed: &mut VecDeque<QueuedWake>,
    next_admission_seq: &mut u64,
    metrics: &mut PushWorkerMetrics,
) {
    for frame in &admission.replayed {
        match frame.decode::<RelayWakeSignal>() {
            Ok(signal) => {
                let admission_seq = *next_admission_seq;
                if let Some(next) = next_admission_seq.checked_add(1) {
                    *next_admission_seq = next;
                }
                replayed.push_back(QueuedWake {
                    admission_seq,
                    signal,
                });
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

async fn drain_replay_pages<Fetch, FetchFut, Err>(
    mut fetch_page: Fetch,
    replayed: &mut VecDeque<QueuedWake>,
    next_admission_seq: &mut u64,
    metrics: &mut PushWorkerMetrics,
    mut cursor: Option<u64>,
) -> Result<bool, Err>
where
    Fetch: FnMut(Option<u64>) -> FetchFut,
    FetchFut: Future<Output = Result<TopicSubscriptionAdmission, Err>>,
{
    let mut recovered_any = false;
    for _page in 0..MAX_REPLAY_PAGES {
        let admission = fetch_page(cursor).await?;
        if !admission.replayed.is_empty() {
            recovered_any = true;
        }
        decode_replay_page(&admission, replayed, next_admission_seq, metrics);
        match admission.completeness {
            TopicReplayCompleteness::Complete => break,
            TopicReplayCompleteness::Page {
                resume_after_sequence,
            } => {
                cursor = Some(resume_after_sequence);
            }
        }
    }
    Ok(recovered_any)
}

fn virtual_pacer_policy(config: &PushWorkerConfig) -> VirtualActorPolicy {
    // Never passivate a pacer faster than the rolling background rate-limit window.
    config
        .virtual_actor_policy
        .idle_passivate_after(DEFAULT_PACER_IDLE_PASSIVATION.max(config.policy.background_window))
}

struct StartupReplayState {
    replayed: VecDeque<QueuedWake>,
    next_admission_seq: u64,
    metrics: PushWorkerMetrics,
}

async fn run_startup_replay<L: PushLifecycle>(
    lifecycle: &L,
    relay_node: &NodeAid,
    wake_topic: &TopicName,
    admission_timeout: Duration,
) -> Result<StartupReplayState, String> {
    let mut state = StartupReplayState {
        replayed: VecDeque::new(),
        next_admission_seq: 0,
        metrics: PushWorkerMetrics::default(),
    };
    let _ = drain_replay_pages(
        |cursor| lifecycle.request_replay(relay_node, wake_topic, cursor, admission_timeout),
        &mut state.replayed,
        &mut state.next_admission_seq,
        &mut state.metrics,
        None,
    )
    .await?;
    Ok(state)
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
    let subscriber_actor = ActorName::try_from(config.subscriber_actor_name.clone())
        .map_err(PushStartupError::ActorName)?;
    let (policy, clock) = (config.policy, config.clock);
    let virtual_policy = virtual_pacer_policy(&config);
    let timed_transport = TimedPushTransport::new(transport, config.dispatch_timeout);

    let app = App::new()
        .identity(identity)
        .actor(WakeSubscriberAnchor)
        .actor(PushOutcomeCollector::default())
        .actor(
            PushDispatchWorker::new(config.in_flight, config.max_dispatch_retries)
                .stop_on_shutdown()
                .with_interpreter(move || timed_transport.clone()),
        )
        .actor_with(move |_ctx| {
            VirtualActorsSpec::<DevicePushPacer, DeviceNodeAid, _>::with_factory(
                virtual_policy,
                move |_device: &DeviceNodeAid| DevicePushPacer::new(policy, clock),
            )
        })
        .actor_with(|ctx| {
            PushAdmissionActor::new(
                ctx.virtual_actors::<DevicePushPacer, DeviceNodeAid, _>(),
                ctx.actor::<StopOnShutdown<PushDispatchWorker>, _>(),
                ctx.actor::<PushOutcomeCollector, _>(),
            )
        })
        .start()
        .await?;

    let sub_cfg = TopicSubscriberConfig::standard().with_actor_name(subscriber_actor);
    let wake_subscriber = match app
        .topic_subscriber::<WakeSubscriberAnchor, RelayWakeSignal, _>(wake_topic.clone(), sub_cfg)
        .await
    {
        Ok(sub) => sub,
        Err(err) => {
            let _ = app.shutdown().await;
            return Err(PushStartupError::TopicSubscription {
                reason: err.to_string(),
            });
        }
    };

    let pacers = app.virtual_actors::<DevicePushPacer, DeviceNodeAid, _>();
    let admitter = app.actor::<PushAdmissionActor, _>();
    let collector = app.actor::<PushOutcomeCollector, _>();
    let stop_handle = app.stop_handle();
    let stopped = StopWatch::Running(Box::pin(app.stopped()));
    let shared_app = Arc::new(app);
    let replay_app = Arc::clone(&shared_app);
    let lifecycle = RunningPushApp {
        stop_handle,
        stopped,
        replay: move |peer, topic, after_sequence, timeout| {
            let app_ref = Arc::clone(&replay_app);
            async move {
                app_ref
                    .request_topic_subscription_admission(&peer, &topic, after_sequence, timeout)
                    .await
                    .map_err(|err| err.to_string())
            }
        },
        shutdown: move || async move {
            match Arc::into_inner(shared_app) {
                Some(owned) => owned.shutdown().await,
                None => Ok(()),
            }
        },
    };

    let startup = match run_startup_replay(
        &lifecycle,
        relay_node,
        &wake_topic,
        config.admission_timeout,
    )
    .await
    {
        Ok(state) => state,
        Err(reason) => {
            drop(wake_subscriber);
            let _ = lifecycle.shutdown_app().await;
            return Err(PushStartupError::TopicSubscription { reason });
        }
    };

    Ok(assemble_push_node(
        lifecycle,
        PushNodeActors {
            pacers,
            admitter,
            collector,
            wake_subscriber,
        },
        relay_node.clone(),
        wake_topic,
        &config,
        startup,
    ))
}

struct PushNodeActors<Id: MeshIdentity + 'static> {
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    admitter: ActorRef<PushAdmissionActor>,
    collector: ActorRef<PushOutcomeCollector>,
    wake_subscriber: TopicSubscriber<RelayWakeSignal, Id>,
}

fn assemble_push_node<S, Id: MeshIdentity + 'static>(
    app: S,
    actors: PushNodeActors<Id>,
    relay_node: NodeAid,
    wake_topic: TopicName,
    config: &PushWorkerConfig,
    startup: StartupReplayState,
) -> PushWorkerNode<S, Id> {
    PushWorkerNode {
        app,
        relay_node,
        wake_topic,
        admission_timeout: config.admission_timeout,
        pacers: actors.pacers,
        admitter: actors.admitter,
        collector: actors.collector,
        wake_subscriber: actors.wake_subscriber,
        replayed: startup.replayed,
        next_admission_seq: startup.next_admission_seq,
        pending_replay: PendingReplay::Idle,
        max_in_flight: config.in_flight.get(),
        pending_settlements: 0,
        last_delivered_seq: None,
        subscription_ended: false,
        last_observed_sequence: None,
        metrics: startup.metrics,
    }
}

impl<Stopped, Replay, ReplayFut, Shut, ShutFut> PushLifecycle
    for RunningPushApp<Stopped, Replay, Shut>
where
    Stopped: Future<Output = ()> + Send,
    Replay: Fn(NodeAid, TopicName, Option<u64>, Duration) -> ReplayFut + Send + Sync,
    ReplayFut: Future<Output = Result<TopicSubscriptionAdmission, String>> + Send,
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

    fn request_replay(
        &self,
        relay_node: &NodeAid,
        topic: &TopicName,
        after_sequence: Option<u64>,
        timeout: Duration,
    ) -> impl Future<Output = Result<TopicSubscriptionAdmission, String>> + Send {
        (self.replay)(relay_node.clone(), topic.clone(), after_sequence, timeout)
    }

    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send {
        let Self {
            replay, shutdown, ..
        } = self;
        drop(replay);
        shutdown()
    }
}
