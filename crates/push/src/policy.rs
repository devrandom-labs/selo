//! Pure sans-IO per-device [`WakeClass`] pacing, two-phase reservation/commit,
//! wake-class-aware command deduplication, and priority classification for mobile
//! push notifications (HLD §5.3).

use std::collections::{BTreeMap, VecDeque};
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
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PushPriorityProfile {
    /// Best-effort rate-capped silent wake (`apns-push-type: background`,
    /// `apns-priority: 5`, `content-available: 1`, Android FCM `NORMAL`).
    BackgroundSync,
    /// Immediate visible alert (`apns-push-type: alert`, `apns-priority: 10`,
    /// `mutable-content: 1`, Android FCM `HIGH`).
    UserAlert,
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

/// Opaque token identifying one in-flight wake reservation held inside [`DevicePacingWindow`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PushReservationId(u64);

impl PushReservationId {
    /// Construct a reservation identifier from its counter value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Underlying numeric counter value.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Pure decision taken by [`DevicePacingWindow::reserve`] for one incoming wake signal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacingVerdict {
    /// Reserve `reservation` and forward `order` to [`crate::PushTransport`];
    /// caller MUST finalize with [`DevicePacingWindow::commit_delivery`] or
    /// [`DevicePacingWindow::release_reservation`].
    Reserved {
        /// Token binding this dispatch to its pending quota/dedup slot.
        reservation: PushReservationId,
        /// Validated outbound push order.
        order: Box<PushDispatchOrder>,
    },
    /// Suppress an already-dispatched (or in-flight) `command_said` at equal or higher priority.
    DuplicateSuppressed,
    /// Drop/coalesce a `BackgroundSync` wake because the device hit its rolling hourly cap.
    RateLimitedBackgroundSync,
}

#[derive(Clone, Debug)]
struct PendingWakeReservation {
    command_said: CommandSaid,
    priority: PushPriorityProfile,
    reserved_at: StoreInstant,
}

/// Per-device rolling rate-limit and two-phase command-dedup window held inside
/// [`crate::DevicePushPacer`].
#[derive(Clone, Debug, Default)]
pub struct DevicePacingWindow {
    recent_background: VecDeque<StoreInstant>,
    delivered_order: VecDeque<CommandSaid>,
    delivered_level: BTreeMap<CommandSaid, PushPriorityProfile>,
    in_flight: BTreeMap<PushReservationId, PendingWakeReservation>,
    next_reservation: u64,
    collapsed_background_key: Option<CommandSaid>,
}

impl DevicePacingWindow {
    /// Create an empty pacing window for one device.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve a dispatch slot for `signal` at `now` under `policy` without permanently
    /// recording delivery until [`Self::commit_delivery`] is called.
    ///
    /// - A command already delivered or in-flight at equal or higher priority is suppressed;
    ///   a prior `BackgroundSync` does NOT suppress a later `UserActionRequired` upgrade.
    /// - `WakeClass::UserActionRequired` always reserves immediately (`UserAlert`).
    /// - `WakeClass::BackgroundSync` reserves only when committed + in-flight background wakes
    ///   within `policy.background_window` are strictly below `policy.background_cap_per_window`.
    pub fn reserve(
        &mut self,
        signal: &RelayWakeSignal,
        now: StoreInstant,
        policy: &PushPacerPolicy,
    ) -> PacingVerdict {
        let priority = PushPriorityProfile::for_wake_class(signal.wake_class);
        if self.is_already_covered(&signal.command_said, priority) {
            return PacingVerdict::DuplicateSuppressed;
        }
        self.prune_expired_background(now, policy.background_window);

        if priority == PushPriorityProfile::BackgroundSync {
            let cap = usize::try_from(policy.background_cap_per_window.get()).unwrap_or(usize::MAX);
            let in_flight_bg = self
                .in_flight
                .values()
                .filter(|pending| pending.priority == PushPriorityProfile::BackgroundSync)
                .count();
            let Some(active_total) = self.recent_background.len().checked_add(in_flight_bg) else {
                self.collapsed_background_key = Some(signal.collapse_key.clone());
                return PacingVerdict::RateLimitedBackgroundSync;
            };
            if active_total >= cap {
                self.collapsed_background_key = Some(signal.collapse_key.clone());
                return PacingVerdict::RateLimitedBackgroundSync;
            }
            self.collapsed_background_key = None;
        }

        let Some(reservation) = self.allocate_reservation_id() else {
            return PacingVerdict::RateLimitedBackgroundSync;
        };
        let _ = self.in_flight.insert(
            reservation,
            PendingWakeReservation {
                command_said: signal.command_said.clone(),
                priority,
                reserved_at: now,
            },
        );
        PacingVerdict::Reserved {
            reservation,
            order: Box::new(PushDispatchOrder::from_signal(signal)),
        }
    }

    /// Commit a previously reserved wake after the push provider authoritatively accepted it.
    pub fn commit_delivery(&mut self, reservation: PushReservationId, policy: &PushPacerPolicy) {
        let Some(pending) = self.in_flight.remove(&reservation) else {
            return;
        };
        if pending.priority == PushPriorityProfile::BackgroundSync {
            self.recent_background.push_back(pending.reserved_at);
        }
        self.record_delivered(
            pending.command_said,
            pending.priority,
            policy.dedup_ring_capacity,
        );
    }

    /// Release a previously reserved wake after a transport failure, timeout, or refusal so
    /// a subsequent retry can proceed without consuming hourly background budget.
    pub fn release_reservation(&mut self, reservation: PushReservationId) {
        let _ = self.in_flight.remove(&reservation);
    }

    /// Number of committed `BackgroundSync` wakes currently active inside the rolling window.
    #[must_use]
    pub fn active_background_count(&self) -> usize {
        self.recent_background.len()
    }

    /// Number of in-flight push reservations awaiting provider settlement.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Latest `collapse_key` coalesced while `BackgroundSync` was rate-limited, if any.
    #[must_use]
    pub const fn collapsed_background_key(&self) -> Option<&CommandSaid> {
        self.collapsed_background_key.as_ref()
    }

    fn is_already_covered(
        &self,
        command_said: &CommandSaid,
        requested: PushPriorityProfile,
    ) -> bool {
        if self
            .delivered_level
            .get(command_said)
            .is_some_and(|&level| level >= requested)
        {
            return true;
        }
        self.in_flight
            .values()
            .any(|pending| &pending.command_said == command_said && pending.priority >= requested)
    }

    fn allocate_reservation_id(&mut self) -> Option<PushReservationId> {
        let issued = PushReservationId::new(self.next_reservation);
        self.next_reservation = self.next_reservation.checked_add(1)?;
        Some(issued)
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

    fn record_delivered(
        &mut self,
        command_said: CommandSaid,
        priority: PushPriorityProfile,
        capacity: NonZeroUsize,
    ) {
        if let Some(existing) = self.delivered_level.get_mut(&command_said) {
            if priority > *existing {
                *existing = priority;
            }
        } else {
            let _ = self.delivered_level.insert(command_said.clone(), priority);
            self.delivered_order.push_back(command_said);
            while self.delivered_order.len() > capacity.get() {
                if let Some(evicted) = self.delivered_order.pop_front() {
                    let _ = self.delivered_level.remove(&evicted);
                }
            }
        }
    }
}
