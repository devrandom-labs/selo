//! Stateless `selo-push` Bombay application wiring (`selo/relay/wake` subscriber with
//! startup & runtime gap/overflow replay catch-up + per-session provenance filtering +
//! cancel-safe concurrent dispatch across keyed [`DevicePushPacer`] virtual actors).

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::ports::identity::{
    ActorName, ConcreteSegmentError, IdentityNameError, NodeAid, TopicName,
};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{
    ActorExt, ActorRef, App, AppLifecycle, LocalCallError, ShutdownError, StartupError, StopHandle,
    StopOnShutdown, VirtualActorPolicy, VirtualActors, VirtualActorsSpec,
};
use bombay::remote::{
    ConfiguredIdentity, MeshIdentity, TopicRecv, TopicReplayCompleteness, TopicSequenceProvenance,
    TopicSubscriber, TopicSubscriptionAdmission,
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

/// Maximum buffered wakes held in `replayed` before refusing further live/replay pushes
/// to guarantee bounded memory under sustained burst or replay flood.
const MAX_REPLAY_QUEUE_LEN: usize = 4_096;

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

/// Base backoff before retrying a failed runtime gap/overflow topic replay (`50ms`).
const BASE_REPLAY_BACKOFF_MS: u64 = 50;

/// Operational counters exposed by [`PushWorkerNode`] (including subscriber overflow notices).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PushWorkerMetrics {
    /// Number of subscriber-side buffer overflow notices reported by Bombay.
    pub subscriber_overflows: u64,
    /// Number of buffered wakes recovered via startup or runtime gap/overflow replay.
    pub replayed_wakes: u64,
    /// Number of completed runtime gap/overflow replay recoveries after startup.
    pub runtime_replay_recoveries: u64,
    /// Number of transient runtime replay attempts that failed and were scheduled for retry.
    pub runtime_replay_failures: u64,
    /// Number of duplicate/stale deliveries filtered by per-session provenance.
    pub provenance_duplicates_skipped: u64,
    /// Number of replayed frames skipped because payload decoding failed.
    pub malformed_replayed_frames: u64,
    /// Number of buffered replay frames skipped because the publisher reported them as
    /// exceeding wire limits (`TopicReplayCompleteness::OversizedFrame`).
    pub oversized_replay_frames: u64,
    /// Number of live deliveries ignored because `delivery.binding().publisher.node` did not
    /// match the configured `relay_node`.
    pub foreign_publisher_frames_skipped: u64,
    /// Number of live wakes dropped because the local bounded admission queue reached
    /// capacity (`MAX_REPLAY_QUEUE_LEN`).
    pub replay_queue_overflow_drops: u64,
    /// Number of times durable replay paused before completing a page because the local
    /// bounded queue reached capacity (cursor preserved; zero wakes dropped; `N9`).
    pub replay_queue_pauses: u64,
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

impl PendingReplay {
    const fn cursor(self) -> Option<u64> {
        match self {
            Self::Idle | Self::FromStart => None,
            Self::AfterSequence(seq) => Some(seq),
        }
    }
}

/// Determine whether a delivered message's provenance or overflow notice requires runtime
/// topic replay (`M4`: covers `Gap`, `overflow`, and `SessionReset`/`EpochReset` at `seq > 0`).
#[must_use]
fn replay_needed_for_delivery(
    provenance: &TopicSequenceProvenance,
    had_overflow: bool,
    last_observed_sequence: Option<u64>,
) -> PendingReplay {
    match provenance {
        TopicSequenceProvenance::Gap { expected, .. } => match expected.checked_sub(1) {
            Some(prev) => PendingReplay::AfterSequence(prev),
            None => PendingReplay::FromStart,
        },
        TopicSequenceProvenance::SessionReset { sequence, .. }
        | TopicSequenceProvenance::EpochReset { sequence, .. }
            if *sequence > 0 =>
        {
            PendingReplay::FromStart
        }
        _ if had_overflow => match last_observed_sequence {
            Some(prev) => PendingReplay::AfterSequence(prev),
            None => PendingReplay::FromStart,
        },
        _ => PendingReplay::Idle,
    }
}

/// Pure, cancel-safe single-page runtime replay state machine (`M4` + `L1`).
///
/// Fetches at most ONE page per step; synchronously decodes frames and advances `cursor`
/// on success, or retains the exact uncompleted `cursor` and arms exponential backoff on
/// failure so a transient replay error never loses a gap silently.
struct RuntimeReplayState {
    pending: PendingReplay,
    recovered_any_in_cycle: bool,
    consecutive_failures: u8,
    retry_not_before: Option<tokio::time::Instant>,
}

impl Default for RuntimeReplayState {
    fn default() -> Self {
        Self {
            pending: PendingReplay::Idle,
            recovered_any_in_cycle: false,
            consecutive_failures: 0,
            retry_not_before: None,
        }
    }
}

impl RuntimeReplayState {
    fn arm(&mut self, needed: PendingReplay) {
        if needed == PendingReplay::Idle {
            return;
        }
        // Keep the earliest uncompleted cursor if a replay is already pending.
        self.pending = match (self.pending, needed) {
            (cur, PendingReplay::Idle) => cur,
            (PendingReplay::Idle, next) | (_, next @ PendingReplay::FromStart) => next,
            (PendingReplay::FromStart, _) => PendingReplay::FromStart,
            (PendingReplay::AfterSequence(cur), PendingReplay::AfterSequence(next)) => {
                PendingReplay::AfterSequence(cur.min(next))
            }
        };
        self.retry_not_before = None;
    }

    const fn is_active(&self) -> bool {
        !matches!(self.pending, PendingReplay::Idle)
    }

    fn ready_now(&self) -> bool {
        self.is_active()
            && self
                .retry_not_before
                .is_none_or(|deadline| tokio::time::Instant::now() >= deadline)
    }

    async fn step_one_page<Fetch, FetchFut>(
        &mut self,
        fetch_page: Fetch,
        replayed: &mut VecDeque<QueuedWake>,
        next_admission_seq: &mut u64,
        metrics: &mut PushWorkerMetrics,
    ) where
        Fetch: FnOnce(Option<u64>) -> FetchFut,
        FetchFut: Future<Output = Result<TopicSubscriptionAdmission, String>>,
    {
        if !self.ready_now() || replayed.len() >= MAX_REPLAY_QUEUE_LEN {
            return;
        }
        let cursor = self.pending.cursor();
        match fetch_page(cursor).await {
            Ok(admission) => {
                if !admission.replayed.is_empty() {
                    self.recovered_any_in_cycle = true;
                }
                let decoded = decode_replay_page(&admission, replayed, next_admission_seq, metrics);
                self.consecutive_failures = 0;
                self.retry_not_before = None;
                // M7: If queue hit `MAX_REPLAY_QUEUE_LEN` mid-page, NEVER advance the cursor
                // past unqueued frames or clear `self.pending`; resume from the last queued
                // sequence as soon as the queue drains.
                if decoded.saturated {
                    if let Some(last_seq) = decoded.last_consumed_sequence {
                        self.pending = PendingReplay::AfterSequence(last_seq);
                    }
                    return;
                }
                match admission.completeness {
                    TopicReplayCompleteness::Complete => {
                        if self.recovered_any_in_cycle
                            && let Some(next) = metrics.runtime_replay_recoveries.checked_add(1)
                        {
                            metrics.runtime_replay_recoveries = next;
                        }
                        self.pending = PendingReplay::Idle;
                        self.recovered_any_in_cycle = false;
                    }
                    TopicReplayCompleteness::Page {
                        resume_after_sequence,
                    } => {
                        self.pending = PendingReplay::AfterSequence(resume_after_sequence);
                    }
                    TopicReplayCompleteness::OversizedFrame { sequence } => {
                        if let Some(next) = metrics.oversized_replay_frames.checked_add(1) {
                            metrics.oversized_replay_frames = next;
                        }
                        self.pending = PendingReplay::AfterSequence(sequence);
                    }
                }
            }
            Err(_err) => {
                // Keep `self.pending` armed at its exact cursor and schedule exponential backoff!
                if let Some(next) = metrics.runtime_replay_failures.checked_add(1) {
                    metrics.runtime_replay_failures = next;
                }
                let shift = u32::from(self.consecutive_failures.min(6));
                let delay_ms = BASE_REPLAY_BACKOFF_MS
                    .checked_shl(shift)
                    .unwrap_or(BASE_REPLAY_BACKOFF_MS);
                if let Some(next) = self.consecutive_failures.checked_add(1) {
                    self.consecutive_failures = next;
                }
                self.retry_not_before =
                    tokio::time::Instant::now().checked_add(Duration::from_millis(delay_ms));
            }
        }
    }
}

/// Running stateless `selo-push` worker subscribed to `selo/relay/wake`, owning Bombay
/// Wave 4's concrete [`AppLifecycle`] and [`TopicSubscriber`] directly (zero `Arc<RunningApp>`
/// or wrapper traits).
pub struct PushWorkerNode<Id: MeshIdentity + 'static> {
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    relay_node: NodeAid,
    admission_timeout: Duration,
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    admitter: ActorRef<PushAdmissionActor>,
    collector: ActorRef<PushOutcomeCollector>,
    wake_subscriber: TopicSubscriber<RelayWakeSignal, Id>,
    replayed: VecDeque<QueuedWake>,
    next_admission_seq: u64,
    runtime_replay: RuntimeReplayState,
    max_in_flight: usize,
    pending_settlements: usize,
    last_delivered_seq: Option<u64>,
    subscription_ended: bool,
    last_observed_sequence: Option<u64>,
    metrics: PushWorkerMetrics,
}

impl<Id: MeshIdentity + 'static> PushWorkerNode<Id> {
    /// Handle requesting graceful stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.lifecycle.stop_handle()
    }

    /// Cancel-safe wait until stop is requested or a worker actor terminates.
    pub async fn wait_stopped(&mut self) {
        self.lifecycle.stopped().await;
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

    async fn step_pending_replay_and_admit(&mut self) -> Result<(), PushReceiveError> {
        if self.runtime_replay.ready_now() && self.replayed.len() < MAX_REPLAY_QUEUE_LEN {
            let subscriber = &self.wake_subscriber;
            let relay = &self.relay_node;
            let timeout = self.admission_timeout;
            self.runtime_replay
                .step_one_page(
                    |cursor| async move {
                        subscriber
                            .request_replay(relay, cursor, timeout)
                            .await
                            .map_err(|err| err.to_string())
                    },
                    &mut self.replayed,
                    &mut self.next_admission_seq,
                    &mut self.metrics,
                )
                .await;
        }
        // Fill available concurrency slots from queued/replayed wakes (exact-once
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
    /// Fully cancel-safe: returns already-settled wakes before stepping replay, advances
    /// runtime replay one page at a time without losing cursor progress on failure or
    /// cancellation, and uses exact-once admission sequencing so cancelling inside
    /// `tokio::select!` never loses a wake or leaks `pending_settlements`.
    ///
    /// # Errors
    /// Returns [`PushReceiveError`] if a local push actor cannot be reached.
    pub async fn next_wake_disposition(
        &mut self,
    ) -> Result<Option<SettledPushWake>, PushReceiveError> {
        loop {
            // L1: Always deliver already-settled outcomes FIRST (never stall behind replay!).
            if let Some(SequencedSettlement { seq, wake }) =
                self.collector.peek_after(self.last_delivered_seq).await?
            {
                self.last_delivered_seq = Some(seq);
                if let Some(next_pending) = self.pending_settlements.checked_sub(1) {
                    self.pending_settlements = next_pending;
                }
                return Ok(Some(wake));
            }

            self.step_pending_replay_and_admit().await?;

            // Re-check settled items immediately after admitting queued wakes.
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

            let can_accept_live =
                !self.subscription_ended && self.pending_settlements < self.max_in_flight;
            let retry_at = self.runtime_replay.retry_not_before;
            if self.pending_settlements == 0 && retry_at.is_none() {
                if self.runtime_replay.ready_now() {
                    continue;
                }
                let recv = self.wake_subscriber.recv().await;
                self.buffer_topic_recv(recv);
                continue;
            }

            let collector = self.collector.clone();
            let acked = self.last_delivered_seq;
            let wait_for_settlement = self.pending_settlements > 0;
            let live_recv = tokio::select! {
                biased;
                ready_bell = collector.wait_non_empty(acked), if wait_for_settlement => {
                    ready_bell?;
                    None
                }
                () = async {
                    if let Some(deadline) = retry_at {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if retry_at.is_some() => None,
                recv = self.wake_subscriber.recv(), if can_accept_live => Some(recv),
            };
            if let Some(recv) = live_recv {
                self.buffer_topic_recv(recv);
            }
        }
    }

    fn buffer_topic_recv(&mut self, recv: TopicRecv<RelayWakeSignal>) {
        match recv {
            TopicRecv::Delivered(delivery) => {
                if delivery.binding().publisher.node != self.relay_node {
                    if let Some(next) = self.metrics.foreign_publisher_frames_skipped.checked_add(1)
                    {
                        self.metrics.foreign_publisher_frames_skipped = next;
                    }
                    return;
                }
                let had_overflow = delivery.overflow().is_some();
                if had_overflow && let Some(next) = self.metrics.subscriber_overflows.checked_add(1)
                {
                    self.metrics.subscriber_overflows = next;
                }
                let provenance = delivery.provenance().clone();
                let seq = delivery.binding().sequence;
                let replay_needed = replay_needed_for_delivery(
                    &provenance,
                    had_overflow,
                    self.last_observed_sequence,
                );
                if !should_admit_provenance(&provenance) {
                    if let Some(next) = self.metrics.provenance_duplicates_skipped.checked_add(1) {
                        self.metrics.provenance_duplicates_skipped = next;
                    }
                    return;
                }
                self.last_observed_sequence = Some(seq);
                self.runtime_replay.arm(replay_needed);
                if self.replayed.len() >= MAX_REPLAY_QUEUE_LEN {
                    if let Some(next) = self.metrics.replay_queue_overflow_drops.checked_add(1) {
                        self.metrics.replay_queue_overflow_drops = next;
                    }
                    return;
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
            lifecycle,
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
        lifecycle.shutdown().await?;
        Ok(())
    }
}

struct DecodedReplayPage {
    saturated: bool,
    last_consumed_sequence: Option<u64>,
}

fn decode_replay_page(
    admission: &TopicSubscriptionAdmission,
    replayed: &mut VecDeque<QueuedWake>,
    next_admission_seq: &mut u64,
    metrics: &mut PushWorkerMetrics,
) -> DecodedReplayPage {
    let mut last_consumed_sequence = None;
    for frame in &admission.replayed {
        if replayed.len() >= MAX_REPLAY_QUEUE_LEN {
            if let Some(next) = metrics.replay_queue_pauses.checked_add(1) {
                metrics.replay_queue_pauses = next;
            }
            return DecodedReplayPage {
                saturated: true,
                last_consumed_sequence,
            };
        }
        last_consumed_sequence = Some(frame.sequence);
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
    DecodedReplayPage {
        saturated: false,
        last_consumed_sequence,
    }
}

async fn drain_replay_pages<Fetch, FetchFut, Err>(
    mut fetch_page: Fetch,
    replayed: &mut VecDeque<QueuedWake>,
    next_admission_seq: &mut u64,
    metrics: &mut PushWorkerMetrics,
    mut cursor: Option<u64>,
) -> Result<PendingReplay, Err>
where
    Fetch: FnMut(Option<u64>) -> FetchFut,
    FetchFut: Future<Output = Result<TopicSubscriptionAdmission, Err>>,
{
    for _page in 0..MAX_REPLAY_PAGES {
        if replayed.len() >= MAX_REPLAY_QUEUE_LEN {
            return Ok(cursor.map_or(PendingReplay::FromStart, PendingReplay::AfterSequence));
        }
        let admission = fetch_page(cursor).await?;
        let decoded = decode_replay_page(&admission, replayed, next_admission_seq, metrics);
        if decoded.saturated {
            let resume = decoded.last_consumed_sequence.or(cursor);
            return Ok(resume.map_or(PendingReplay::FromStart, PendingReplay::AfterSequence));
        }
        match admission.completeness {
            TopicReplayCompleteness::Complete => return Ok(PendingReplay::Idle),
            TopicReplayCompleteness::Page {
                resume_after_sequence,
            } => {
                cursor = Some(resume_after_sequence);
            }
            TopicReplayCompleteness::OversizedFrame { sequence } => {
                if let Some(next) = metrics.oversized_replay_frames.checked_add(1) {
                    metrics.oversized_replay_frames = next;
                }
                cursor = Some(sequence);
            }
        }
    }
    Ok(cursor.map_or(PendingReplay::FromStart, PendingReplay::AfterSequence))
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
    remaining: PendingReplay,
    metrics: PushWorkerMetrics,
}

async fn run_startup_replay<Id: MeshIdentity + 'static>(
    wake_subscriber: &TopicSubscriber<RelayWakeSignal, Id>,
    relay_node: &NodeAid,
    admission_timeout: Duration,
) -> Result<StartupReplayState, String> {
    let mut state = StartupReplayState {
        replayed: VecDeque::new(),
        next_admission_seq: 0,
        remaining: PendingReplay::Idle,
        metrics: PushWorkerMetrics::default(),
    };
    state.remaining = drain_replay_pages(
        |cursor| async move {
            wake_subscriber
                .request_replay(relay_node, cursor, admission_timeout)
                .await
                .map_err(|err| err.to_string())
        },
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
) -> Result<PushWorkerNode<Id>, PushStartupError>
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
        .topic_subscriber::<WakeSubscriberAnchor, RelayWakeSignal, _>(wake_topic, sub_cfg)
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
    let lifecycle = app.into_lifecycle();

    let startup =
        match run_startup_replay(&wake_subscriber, relay_node, config.admission_timeout).await {
            Ok(state) => state,
            Err(reason) => {
                drop(wake_subscriber);
                let _ = lifecycle.shutdown().await;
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

fn assemble_push_node<Id: MeshIdentity + 'static>(
    lifecycle: AppLifecycle<ConfiguredIdentity<Id>>,
    actors: PushNodeActors<Id>,
    relay_node: NodeAid,
    config: &PushWorkerConfig,
    startup: StartupReplayState,
) -> PushWorkerNode<Id> {
    PushWorkerNode {
        lifecycle,
        relay_node,
        admission_timeout: config.admission_timeout,
        pacers: actors.pacers,
        admitter: actors.admitter,
        collector: actors.collector,
        wake_subscriber: actors.wake_subscriber,
        replayed: startup.replayed,
        next_admission_seq: startup.next_admission_seq,
        runtime_replay: RuntimeReplayState {
            pending: startup.remaining,
            ..RuntimeReplayState::default()
        },
        max_in_flight: config.in_flight.get(),
        pending_settlements: 0,
        last_delivered_seq: None,
        subscription_ended: false,
        last_observed_sequence: None,
        metrics: startup.metrics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombay::ports::identity::RuntimeSessionId;
    use bombay::remote::TopicReplayedFrame;
    use selo_core::{CommandSaid, EnvelopeSaid, SenderAid, WakeClass};

    fn sample_wake(seed: u8) -> Result<RelayWakeSignal, Box<dyn std::error::Error>> {
        let mut s = [seed; 32];
        let kp = selo_core::SoftwareCustody::from_seed(
            selo_core::KeyAlgorithm::Ed25519,
            selo_core::SecretSeed::from_bytes(&mut s)?,
        )?;
        let icp = selo_core::incept(&kp, &selo_core::InceptionConfig::from_custody(&kp)?)?;
        let device = DeviceNodeAid::new(icp.aid.as_identifier().clone())?;
        let sender = SenderAid::from(device.clone());
        let cmd = CommandSaid::derive(&sender, &device, &[seed])?;
        let env_said = EnvelopeSaid::derive(&selo_core::seal_relay(
            &selo_core::EnvelopeContext::new(
                sender.clone(),
                device.clone(),
                cmd.clone(),
                WakeClass::UserActionRequired,
            ),
            selo_core::XWingKeyPair::generate(
                selo_core::XWingKeyPurpose::RelayEnvelope,
                &mut selo_core::UnwrapErr(rand_core_stub(seed)),
            )?
            .public_key(),
            &selo_core::SenderSigningSlot::from_verified_kel(
                &kp,
                &selo_verify::Verifier::new(selo_verify::VerificationPolicy::standard())
                    .verify_kel_stream(icp.inception_frame.as_bytes())?,
            )?,
            b"hi",
            &mut selo_core::UnwrapErr(rand_core_stub(seed.wrapping_add(1))),
        )?)?;
        Ok(RelayWakeSignal {
            recipient_node_aid: device,
            sender_aid: sender,
            command_said: cmd.clone(),
            envelope_said: env_said,
            wake_class: WakeClass::UserActionRequired,
            collapse_key: cmd,
            push_teaser: None,
        })
    }

    struct StubRng(u64);
    const fn rand_core_stub(seed: u8) -> StubRng {
        StubRng(seed as u64 + 1)
    }
    impl selo_core::TryRng for StubRng {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            Ok((self.0 >> 32) as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }
    impl selo_core::TryCryptoRng for StubRng {}

    fn wake_to_json(wake: &RelayWakeSignal) -> Box<str> {
        format!(
            r#"{{"recipient_node_aid":"{}","sender_aid":"{}","command_said":"{}","envelope_said":"{}","wake_class":"UserActionRequired","collapse_key":"{}","push_teaser":null}}"#,
            wake.recipient_node_aid.to_qb64(),
            wake.sender_aid.to_qb64(),
            wake.command_said.to_qb64(),
            wake.envelope_said.to_qb64(),
            wake.collapse_key.to_qb64(),
        )
        .into_boxed_str()
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies M4 provenance replay arming, transient failure cursor retention, and multi-page recovery"
    )]
    async fn runtime_replay_retains_cursor_on_error_and_advances_page_by_page()
    -> Result<(), Box<dyn std::error::Error>> {
        // M4: SessionReset / EpochReset observed at sequence > 0 MUST arm FromStart replay!
        let prev_rt = RuntimeSessionId::try_from(Box::<str>::from("rt-1"))
            .map_err(|err| format!("{err:?}"))?;
        let cur_rt = RuntimeSessionId::try_from(Box::<str>::from("rt-2"))
            .map_err(|err| format!("{err:?}"))?;
        assert_eq!(
            replay_needed_for_delivery(
                &TopicSequenceProvenance::SessionReset {
                    previous_runtime: prev_rt,
                    current_runtime: cur_rt,
                    sequence: 3,
                },
                false,
                Some(9),
            ),
            PendingReplay::FromStart
        );
        assert_eq!(
            replay_needed_for_delivery(
                &TopicSequenceProvenance::EpochReset {
                    previous: bombay::ports::identity::DiscoveryEpoch::Fenced(
                        std::num::NonZeroU64::new(1).ok_or("nz")?
                    ),
                    current: bombay::ports::identity::DiscoveryEpoch::Fenced(
                        std::num::NonZeroU64::new(2).ok_or("nz")?
                    ),
                    sequence: 2,
                },
                false,
                Some(9),
            ),
            PendingReplay::FromStart
        );
        assert_eq!(
            replay_needed_for_delivery(
                &TopicSequenceProvenance::Gap {
                    expected: 5,
                    observed: 8,
                    missed: 3,
                },
                false,
                Some(4),
            ),
            PendingReplay::AfterSequence(4)
        );

        let w1 = sample_wake(0x41)?;
        let w2 = sample_wake(0x42)?;
        let frame1 = TopicReplayedFrame {
            sequence: 5,
            payload_json: wake_to_json(&w1),
        };
        let frame2 = TopicReplayedFrame {
            sequence: 6,
            payload_json: wake_to_json(&w2),
        };

        let mut replay = RuntimeReplayState::default();
        let mut queue = VecDeque::new();
        let mut next_seq = 0_u64;
        let mut metrics = PushWorkerMetrics::default();
        replay.arm(PendingReplay::AfterSequence(4));

        // Attempt 1: transient failure MUST NOT drop the gap!
        replay
            .step_one_page(
                |cursor| {
                    assert_eq!(cursor, Some(4));
                    async { Err(String::from("relay temporarily unreachable")) }
                },
                &mut queue,
                &mut next_seq,
                &mut metrics,
            )
            .await;
        assert_eq!(metrics.runtime_replay_failures, 1);
        assert_eq!(metrics.runtime_replay_recoveries, 0);
        assert_eq!(replay.pending, PendingReplay::AfterSequence(4));
        assert!(replay.retry_not_before.is_some());

        // Clear backoff timer for deterministic unit test; Attempt 2 returns Page 1 (resume 5).
        replay.retry_not_before = None;
        replay
            .step_one_page(
                move |cursor| {
                    assert_eq!(cursor, Some(4));
                    let f = frame1.clone();
                    async move {
                        Ok(TopicSubscriptionAdmission {
                            topic: String::from("selo/relay/wake"),
                            replayed: vec![f],
                            completeness: TopicReplayCompleteness::Page {
                                resume_after_sequence: 5,
                            },
                        })
                    }
                },
                &mut queue,
                &mut next_seq,
                &mut metrics,
            )
            .await;
        assert_eq!(queue.len(), 1);
        assert_eq!(replay.pending, PendingReplay::AfterSequence(5));
        assert_eq!(metrics.runtime_replay_recoveries, 0);

        // Attempt 3 returns Page 2 (Complete) -> recovery completes & clears to Idle!
        replay
            .step_one_page(
                move |cursor| {
                    assert_eq!(cursor, Some(5));
                    let f = frame2.clone();
                    async move {
                        Ok(TopicSubscriptionAdmission {
                            topic: String::from("selo/relay/wake"),
                            replayed: vec![f],
                            completeness: TopicReplayCompleteness::Complete,
                        })
                    }
                },
                &mut queue,
                &mut next_seq,
                &mut metrics,
            )
            .await;
        assert_eq!(queue.len(), 2);
        assert_eq!(replay.pending, PendingReplay::Idle);
        assert_eq!(metrics.runtime_replay_recoveries, 1);
        assert_eq!(metrics.replayed_wakes, 2);
        Ok(())
    }

    #[tokio::test]
    async fn replay_queue_saturation_preserves_cursor_without_dropping_tail_wakes()
    -> Result<(), Box<dyn std::error::Error>> {
        let w1 = sample_wake(0x51)?;
        let w2 = sample_wake(0x52)?;
        let mut queue = VecDeque::new();
        // Pre-fill queue to MAX_REPLAY_QUEUE_LEN - 1 so only frame 10 fits on the first page.
        for seq in 0..(MAX_REPLAY_QUEUE_LEN - 1) {
            queue.push_back(QueuedWake {
                admission_seq: seq as u64,
                signal: w1.clone(),
            });
        }
        let mut next_seq = MAX_REPLAY_QUEUE_LEN as u64;
        let mut metrics = PushWorkerMetrics::default();
        let mut replay = RuntimeReplayState::default();
        replay.arm(PendingReplay::AfterSequence(9));

        let f10 = TopicReplayedFrame {
            sequence: 10,
            payload_json: wake_to_json(&w1),
        };
        let f11 = TopicReplayedFrame {
            sequence: 11,
            payload_json: wake_to_json(&w2),
        };
        replay
            .step_one_page(
                move |cursor| {
                    assert_eq!(cursor, Some(9));
                    let page = vec![f10.clone(), f11.clone()];
                    async move {
                        Ok(TopicSubscriptionAdmission {
                            topic: String::from("selo/relay/wake"),
                            replayed: page,
                            completeness: TopicReplayCompleteness::Complete,
                        })
                    }
                },
                &mut queue,
                &mut next_seq,
                &mut metrics,
            )
            .await;
        // Must NOT mark Idle or advance past 10; frame 11 must remain armed!
        assert_eq!(replay.pending, PendingReplay::AfterSequence(10));
        assert_eq!(queue.len(), MAX_REPLAY_QUEUE_LEN);

        // Drain 1 slot and step again -> resumes cleanly at cursor 10 and delivers frame 11!
        let _ = queue.pop_front();
        let f11_again = TopicReplayedFrame {
            sequence: 11,
            payload_json: wake_to_json(&w2),
        };
        replay
            .step_one_page(
                move |cursor| {
                    assert_eq!(cursor, Some(10));
                    let page = vec![f11_again.clone()];
                    async move {
                        Ok(TopicSubscriptionAdmission {
                            topic: String::from("selo/relay/wake"),
                            replayed: page,
                            completeness: TopicReplayCompleteness::Complete,
                        })
                    }
                },
                &mut queue,
                &mut next_seq,
                &mut metrics,
            )
            .await;
        assert_eq!(replay.pending, PendingReplay::Idle);
        assert_eq!(metrics.replayed_wakes, 2);
        assert_eq!(metrics.replay_queue_pauses, 1);
        assert_eq!(metrics.replay_queue_overflow_drops, 0);
        Ok(())
    }
}
