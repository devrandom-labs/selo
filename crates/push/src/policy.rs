//! Pure sans-IO per-device [`WakeClass`] pacing, bounded command deduplication, and
//! priority classification for mobile push notifications (HLD §5.3).

use std::collections::{HashSet, VecDeque};
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use selo_actors::StoreInstant;
use selo_bombay::RelayWakeSignal;
use selo_core::{CommandSaid, DeviceNodeAid, PushTeaserContext, SealedPushTeaser, WakeClass};

/// Default maximum `BackgroundSync` wakes allowed per device per rolling hour (HLD §5.3).
pub const DEFAULT_BACKGROUND_CAP_PER_HOUR: NonZeroU32 = match NonZeroU32::new(2) {
    Some(cap) => cap,
    None => unreachable!(),
};

/// Default rolling rate-limit window for `BackgroundSync` wakes (1 hour).
pub const DEFAULT_BACKGROUND_WINDOW: Duration = Duration::from_secs(3_600);

/// Default bounded per-device ring capacity for idempotent `command_said` deduplication.
pub const DEFAULT_DEDUP_RING_CAPACITY: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(cap) => cap,
    None => unreachable!(),
};

/// Closed OS push priority profile derived from [`WakeClass`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PushPriorityProfile {
    /// Immediate visible alert (`apns-push-type: alert`, `apns-priority: 10`,
    /// `mutable-content: 1`, Android FCM `HIGH`).
    UserAlert,
    /// Best-effort rate-capped silent wake (`apns-push-type: background`,
    /// `apns-priority: 5`, `content-available: 1`, Android FCM `NORMAL`).
    BackgroundSync,
}

impl PushPriorityProfile {
    /// Classify a [`WakeClass`] into its OS push delivery profile.
    #[must_use]
    pub const fn for_wake_class(wake_class: WakeClass) -> Self {
        match wake_class {
            WakeClass::UserActionRequired => Self::UserAlert,
            WakeClass::BackgroundSync => Self::BackgroundSync,
        }
    }
}

/// Configuration for per-device [`DevicePacingWindow`] pacing and command deduplication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PushPacerPolicy {
    /// Maximum `BackgroundSync` wakes dispatched per device inside `background_window`.
    pub background_cap_per_window: NonZeroU32,
    /// Rolling time window over which `BackgroundSync` wakes are counted.
    pub background_window: Duration,
    /// Bounded per-device history of recently dispatched `command_said` values.
    pub dedup_ring_capacity: NonZeroUsize,
}

impl PushPacerPolicy {
    /// Standard production policy (`<= 2 BackgroundSync / hour`, `256`-command dedup ring).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            background_cap_per_window: DEFAULT_BACKGROUND_CAP_PER_HOUR,
            background_window: DEFAULT_BACKGROUND_WINDOW,
            dedup_ring_capacity: DEFAULT_DEDUP_RING_CAPACITY,
        }
    }
}

impl Default for PushPacerPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

/// Validated outbound push order ready for the [`crate::PushTransport`] `Service`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushDispatchOrder {
    /// Target mobile device `NodeAid`.
    pub recipient_node_aid: DeviceNodeAid,
    /// Priority profile enforced on APNs/FCM wire headers.
    pub priority: PushPriorityProfile,
    /// Deterministic collapse key (`apns-collapse-id` / FCM `collapse_key`).
    pub collapse_key: CommandSaid,
    /// Full cryptographic context binding any inline [`SealedPushTeaser`] to its envelope.
    pub teaser_context: PushTeaserContext,
    /// Optional E2EE push teaser (`<= 2 KiB`) forwarded inline inside the push payload.
    pub push_teaser: Option<SealedPushTeaser>,
}

impl PushDispatchOrder {
    /// Construct a validated dispatch order from one [`RelayWakeSignal`].
    #[must_use]
    pub fn from_signal(signal: &RelayWakeSignal) -> Self {
        Self {
            recipient_node_aid: signal.recipient_node_aid.clone(),
            priority: PushPriorityProfile::for_wake_class(signal.wake_class),
            collapse_key: signal.collapse_key.clone(),
            teaser_context: signal.teaser_context(),
            push_teaser: signal.push_teaser.clone(),
        }
    }
}

/// Pure decision taken by [`DevicePacingWindow::evaluate`] for one incoming wake signal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacingVerdict {
    /// Forward `order` immediately to the outbound [`crate::PushTransport`].
    Dispatch(Box<PushDispatchOrder>),
    /// Suppress an already-dispatched `command_said` (at-least-once replay idempotency).
    DuplicateSuppressed,
    /// Drop/coalesce a `BackgroundSync` wake because the device hit its rolling hourly cap.
    RateLimitedBackgroundSync,
}

/// Per-device rolling rate-limit and command-dedup window held inside [`crate::DevicePushPacer`].
#[derive(Clone, Debug, Default)]
pub struct DevicePacingWindow {
    recent_background: VecDeque<StoreInstant>,
    seen_order: VecDeque<CommandSaid>,
    seen_set: HashSet<CommandSaid>,
    collapsed_background_key: Option<CommandSaid>,
}

impl DevicePacingWindow {
    /// Create an empty pacing window for one device.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate `signal` at `now` under `policy`.
    ///
    /// - Duplicate `command_said` values inside the bounded dedup ring are suppressed.
    /// - `WakeClass::UserActionRequired` always dispatches immediately (`UserAlert`).
    /// - `WakeClass::BackgroundSync` dispatches only when fewer than
    ///   `policy.background_cap_per_window` background wakes occurred within
    ///   `policy.background_window`.
    pub fn evaluate(
        &mut self,
        signal: &RelayWakeSignal,
        now: StoreInstant,
        policy: &PushPacerPolicy,
    ) -> PacingVerdict {
        if self.seen_set.contains(&signal.command_said) {
            return PacingVerdict::DuplicateSuppressed;
        }
        self.prune_expired_background(now, policy.background_window);

        match signal.wake_class {
            WakeClass::UserActionRequired => {
                self.record_seen(signal.command_said.clone(), policy.dedup_ring_capacity);
                PacingVerdict::Dispatch(Box::new(PushDispatchOrder::from_signal(signal)))
            }
            WakeClass::BackgroundSync => {
                let cap =
                    usize::try_from(policy.background_cap_per_window.get()).unwrap_or(usize::MAX);
                if self.recent_background.len() >= cap {
                    self.collapsed_background_key = Some(signal.collapse_key.clone());
                    return PacingVerdict::RateLimitedBackgroundSync;
                }
                self.recent_background.push_back(now);
                self.collapsed_background_key = None;
                self.record_seen(signal.command_said.clone(), policy.dedup_ring_capacity);
                PacingVerdict::Dispatch(Box::new(PushDispatchOrder::from_signal(signal)))
            }
        }
    }

    /// Number of `BackgroundSync` wakes currently active inside the rolling window.
    #[must_use]
    pub fn active_background_count(&self) -> usize {
        self.recent_background.len()
    }

    /// Latest `collapse_key` coalesced while `BackgroundSync` was rate-limited, if any.
    #[must_use]
    pub const fn collapsed_background_key(&self) -> Option<&CommandSaid> {
        self.collapsed_background_key.as_ref()
    }

    fn prune_expired_background(&mut self, now: StoreInstant, window: Duration) {
        while let Some(&oldest) = self.recent_background.front() {
            let expired = now
                .elapsed_since(oldest)
                .is_some_and(|elapsed| elapsed >= window);
            if expired {
                let _ = self.recent_background.pop_front();
            } else {
                break;
            }
        }
    }

    fn record_seen(&mut self, command_said: CommandSaid, capacity: NonZeroUsize) {
        if self.seen_set.insert(command_said.clone()) {
            self.seen_order.push_back(command_said);
            while self.seen_order.len() > capacity.get() {
                if let Some(evicted) = self.seen_order.pop_front() {
                    let _ = self.seen_set.remove(&evicted);
                }
            }
        }
    }
}
