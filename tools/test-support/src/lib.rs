//! Adversarial torture harnesses for the 9-Layer Verification Pyramid
//! (`DevRandom — Formal Verification & Zero-Gaming Spec v1.5` §4.3):
//!
//! 1. [`BoundedAllocTracker`] (Layer L5): `#[global_allocator]` wrapper detecting
//!    super-linear heap amplification bombs ([`BoundedAllocTracker::check_linear_budget`],
//!    [`BoundedAllocTracker::assert_linear_budget`]) and retained capacity leaks
//!    ([`BoundedAllocTracker::check_zero_retained`], [`BoundedAllocTracker::assert_zero_retained`]).
//! 2. [`StepwiseCancelRunner`] / [`check_cancellation_safe`] (Layer L6): polls an async
//!    future step-by-step and drops it before the first poll (`0` polls) and at every
//!    intermediate `Poll::Pending` yield, verifying zero leaked permits/leases/subscriptions.
//! 3. [`CanonicalBfsExplorer`] (Layer L3): exhaustive small-domain breadth-first
//!    state-space explorer checking invariants on every reachable state transition
//!    before canonical-state transposition deduplication.

use core::{
    alloc::{GlobalAlloc, Layout},
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    alloc::System,
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Snapshot baseline returned by [`BoundedAllocTracker::reset_window`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocWindow {
    base_live_bytes: usize,
}

impl AllocWindow {
    /// Live heap bytes recorded when this measurement window opened.
    #[must_use]
    pub const fn base_live_bytes(self) -> usize {
        self.base_live_bytes
    }
}

/// Reason an allocation budget check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocBudgetViolation {
    /// `input_len * factor + slack` overflowed `usize`.
    CeilingOverflow {
        /// Input byte length under test.
        input_len: usize,
        /// Linear amplification factor.
        factor: usize,
        /// Constant slack allowance in bytes.
        slack: usize,
    },
    /// Peak heap delta exceeded `input_len * factor + slack`.
    LinearBudgetExceeded {
        /// Peak live delta above the window baseline.
        peak_delta_bytes: usize,
        /// Maximum permitted delta in bytes.
        ceiling_bytes: usize,
        /// Input byte length under test.
        input_len: usize,
    },
    /// Live bytes remained above the window baseline after full drain.
    RetainedBytes {
        /// Unfreed byte delta above the window baseline.
        retained_bytes: usize,
    },
}

/// Global-allocator wrapper tracking live, peak, and cumulative allocation counts
/// to defeat pre-allocation OOM bombs (e.g., `KERI10JSONffffff_` or nested CBOR).
pub struct BoundedAllocTracker<Alloc = System> {
    inner: Alloc,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    alloc_count: AtomicUsize,
}

impl BoundedAllocTracker<System> {
    /// Construct a tracker wrapping [`std::alloc::System`].
    #[must_use]
    pub const fn system() -> Self {
        Self::new(System)
    }
}

impl<Alloc> BoundedAllocTracker<Alloc> {
    /// Construct a tracker wrapping `inner`.
    #[must_use]
    pub const fn new(inner: Alloc) -> Self {
        Self {
            inner,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            alloc_count: AtomicUsize::new(0),
        }
    }

    /// Reset peak and allocation counters to the current live byte baseline.
    #[must_use]
    pub fn reset_window(&self) -> AllocWindow {
        let base = self.live_bytes.load(Ordering::Acquire);
        self.peak_bytes.store(base, Ordering::Release);
        self.alloc_count.store(0, Ordering::Release);
        AllocWindow {
            base_live_bytes: base,
        }
    }

    /// Current live bytes tracked by this allocator.
    #[must_use]
    pub fn live_bytes(&self) -> usize {
        self.live_bytes.load(Ordering::Acquire)
    }

    /// Peak live bytes observed since the last [`Self::reset_window`].
    #[must_use]
    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Acquire)
    }

    /// Number of allocations performed since the last [`Self::reset_window`].
    #[must_use]
    pub fn alloc_count(&self) -> usize {
        self.alloc_count.load(Ordering::Acquire)
    }

    /// Check that peak heap growth since `window` stayed within
    /// `input_len * factor + slack` bytes (`checked_*` ceiling arithmetic per `canon.md` §3).
    ///
    /// # Errors
    ///
    /// Returns [`AllocBudgetViolation`] if the ceiling overflows or peak growth exceeds it.
    pub fn check_linear_budget(
        &self,
        window: AllocWindow,
        input_len: usize,
        factor: usize,
        slack: usize,
    ) -> Result<(), AllocBudgetViolation> {
        let Some(ceiling_bytes) = input_len
            .checked_mul(factor)
            .and_then(|v| v.checked_add(slack))
        else {
            return Err(AllocBudgetViolation::CeilingOverflow {
                input_len,
                factor,
                slack,
            });
        };
        let peak = self.peak_bytes.load(Ordering::Acquire);
        let peak_delta_bytes = peak.saturating_sub(window.base_live_bytes);
        if peak_delta_bytes > ceiling_bytes {
            return Err(AllocBudgetViolation::LinearBudgetExceeded {
                peak_delta_bytes,
                ceiling_bytes,
                input_len,
            });
        }
        Ok(())
    }

    /// Assert that peak heap growth since `window` stayed within `input_len * factor + slack`.
    ///
    /// # Panics
    ///
    /// Panics if [`Self::check_linear_budget`] returns `Err`.
    #[allow(
        clippy::panic,
        reason = "test assertion entrypoint inside publish=false test-support crate"
    )]
    pub fn assert_linear_budget(
        &self,
        window: AllocWindow,
        input_len: usize,
        factor: usize,
        slack: usize,
    ) {
        if let Err(violation) = self.check_linear_budget(window, input_len, factor, slack) {
            panic!("BoundedAllocTracker linear budget violated: {violation:?}");
        }
    }

    /// Check that live heap bytes returned to (or below) `window.base_live_bytes()`.
    ///
    /// # Errors
    ///
    /// Returns [`AllocBudgetViolation::RetainedBytes`] if net bytes remain allocated.
    pub fn check_zero_retained(&self, window: AllocWindow) -> Result<(), AllocBudgetViolation> {
        let current = self.live_bytes.load(Ordering::Acquire);
        let retained_bytes = current.saturating_sub(window.base_live_bytes);
        if retained_bytes != 0 {
            return Err(AllocBudgetViolation::RetainedBytes { retained_bytes });
        }
        Ok(())
    }

    /// Assert that live heap bytes returned to (or below) `window.base_live_bytes()`.
    ///
    /// # Panics
    ///
    /// Panics if [`Self::check_zero_retained`] returns `Err`.
    #[allow(
        clippy::panic,
        reason = "test assertion entrypoint inside publish=false test-support crate"
    )]
    pub fn assert_zero_retained(&self, window: AllocWindow) {
        if let Err(violation) = self.check_zero_retained(window) {
            panic!("BoundedAllocTracker retained bytes detected: {violation:?}");
        }
    }

    fn record_alloc(&self, bytes: usize) {
        let prev = self.live_bytes.fetch_add(bytes, Ordering::AcqRel);
        let next = prev.saturating_add(bytes);
        self.peak_bytes.fetch_max(next, Ordering::AcqRel);
        self.alloc_count.fetch_add(1, Ordering::AcqRel);
    }

    fn record_dealloc(&self, bytes: usize) {
        let _ = self
            .live_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }
}

// SAFETY: `BoundedAllocTracker<Alloc>` delegates every `alloc`, `dealloc`, `alloc_zeroed`,
// and `realloc` call directly to the underlying `Alloc: GlobalAlloc` with identical `Layout`
// and pointers, updating only lock-free `AtomicUsize` accounting counters when `Alloc`
// returns a non-null pointer. Isolated strictly inside `publish = false` `selo-test-support`.
#[allow(
    unsafe_code,
    reason = "GlobalAlloc trait implementation inside publish=false test-support crate"
)]
unsafe impl<Alloc: GlobalAlloc> GlobalAlloc for BoundedAllocTracker<Alloc> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarded verbatim from caller's `GlobalAlloc::alloc` precondition to `self.inner`.
        let ptr = unsafe { self.inner.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarded verbatim from caller's `GlobalAlloc::dealloc` precondition to `self.inner`.
        unsafe { self.inner.dealloc(ptr, layout) };
        self.record_dealloc(layout.size());
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarded verbatim from caller's `GlobalAlloc::alloc_zeroed` precondition to `self.inner`.
        let ptr = unsafe { self.inner.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Account conservatively for transient overlap where old and new allocations coexist
        // during `realloc` copy before the old block is released.
        let old_size = layout.size();
        // SAFETY: Forwarded verbatim from caller's `GlobalAlloc::realloc` precondition to `self.inner`.
        let new_ptr = unsafe { self.inner.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let transient_peak = self
                .live_bytes
                .load(Ordering::Acquire)
                .saturating_add(new_size);
            self.peak_bytes.fetch_max(transient_peak, Ordering::AcqRel);
            if new_size >= old_size {
                self.record_alloc(new_size - old_size);
            } else {
                self.record_dealloc(old_size - new_size);
            }
        }
        new_ptr
    }
}

struct CountingWake {
    wakes: AtomicUsize,
}

impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

/// Closed policy controlling whether [`StepwiseCancelRunner`] requires the future under test
/// to yield `Poll::Pending` at least once (preventing vacuous 0-yield cancellation passes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionPolicy {
    /// Require at least one `Poll::Pending` yield before completion (default for async I/O/locks).
    RequirePendingYield,
    /// Permit synchronous first-poll `Poll::Ready` completion (still testing pre-poll drop).
    AllowImmediateReady,
}

/// Outcome report returned by [`StepwiseCancelRunner::run`] / [`check_cancellation_safe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelSafetyReport<Output> {
    /// Final output value once the future ran to `Poll::Ready`.
    pub output: Output,
    /// Number of distinct cancellation points verified (including pre-poll `0` polls).
    pub verified_cancel_points: usize,
    /// Number of `Poll::Pending` yields observed on the completing run.
    pub pending_yields: usize,
    /// Cumulative `Waker::wake` notifications observed across all runs.
    pub total_wake_notifications: usize,
}

/// Failure reported by [`StepwiseCancelRunner::run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelSafetyFailure<Error> {
    /// Future never resolved to `Poll::Ready` within `max_polls` steps.
    DidNotComplete {
        /// Maximum poll budget supplied by caller.
        max_polls: usize,
    },
    /// Future completed on its first poll under [`CompletionPolicy::RequirePendingYield`].
    NeverYieldedPending,
    /// Post-drop invariant checker detected a leaked permit, lock, or corrupt state.
    InvariantViolated {
        /// Number of polls executed before the future was dropped (`0` = dropped before first poll).
        polls_executed_before_drop: usize,
        /// Caller-reported invariant error.
        error: Error,
    },
}

/// Structured probe contract for [`StepwiseCancelRunner`].
pub trait CancellationProbe {
    /// Value produced when the future completes.
    type Output;
    /// Domain invariant violation returned if dropping the future leaks state.
    type Error;
    /// Future type under test.
    type Fut: Future<Output = Self::Output>;

    /// Construct a fresh instance of the future under test.
    fn make_future(&mut self) -> Self::Fut;

    /// Drive external progress after the future yields `Poll::Pending` at `poll_step`.
    fn on_pending_yield(&mut self, poll_step: usize);

    /// Verify all permits, leases, and invariants are clean after `drop(fut)` following
    /// `polls_executed` polls (`0` means dropped before first poll).
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if any resource leaked or state invariant broke.
    fn verify_clean_after_drop(&mut self, polls_executed: usize) -> Result<(), Self::Error>;
}

/// Stepwise future-cancellation runner (`Layer L6`).
#[derive(Clone, Copy, Debug)]
pub struct StepwiseCancelRunner {
    max_polls: usize,
    policy: CompletionPolicy,
}

impl StepwiseCancelRunner {
    /// Construct a runner requiring at least one `Poll::Pending` yield within `max_polls`.
    #[must_use]
    pub const fn new(max_polls: usize) -> Self {
        Self {
            max_polls,
            policy: CompletionPolicy::RequirePendingYield,
        }
    }

    /// Override the [`CompletionPolicy`] for futures that may legitimately resolve immediately.
    #[must_use]
    pub const fn with_policy(mut self, policy: CompletionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Execute pre-poll (`0` polls) and stepwise `1..=max_polls` cancellation checks on `probe`.
    ///
    /// # Errors
    ///
    /// Returns [`CancelSafetyFailure`] if any drop leaves leaked state, if `max_polls` is
    /// exceeded, or if [`CompletionPolicy::RequirePendingYield`] is violated.
    pub fn run<Probe: CancellationProbe>(
        &self,
        probe: &mut Probe,
    ) -> Result<CancelSafetyReport<Probe::Output>, CancelSafetyFailure<Probe::Error>> {
        if self.max_polls == 0 {
            return Err(CancelSafetyFailure::DidNotComplete { max_polls: 0 });
        }

        let mut total_wake_notifications: usize = 0;

        // Step 0: verify dropping a freshly constructed future BEFORE its first `poll` is clean!
        {
            let fut = Box::pin(probe.make_future());
            drop(fut);
            probe.verify_clean_after_drop(0).map_err(|error| {
                CancelSafetyFailure::InvariantViolated {
                    polls_executed_before_drop: 0,
                    error,
                }
            })?;
        }

        for polls_budget in 1..=self.max_polls {
            let wake_counter = Arc::new(CountingWake {
                wakes: AtomicUsize::new(0),
            });
            let waker = Waker::from(Arc::clone(&wake_counter));
            let mut cx = Context::from_waker(&waker);
            let mut fut = Box::pin(probe.make_future());
            let mut completed: Option<Probe::Output> = None;
            let mut pending_yields: usize = 0;
            let mut polls_executed: usize = 0;

            for step in 0..polls_budget {
                polls_executed += 1;
                match Pin::as_mut(&mut fut).poll(&mut cx) {
                    Poll::Ready(val) => {
                        completed = Some(val);
                        break;
                    }
                    Poll::Pending => {
                        pending_yields += 1;
                        probe.on_pending_yield(step);
                    }
                }
            }

            drop(fut);
            total_wake_notifications =
                total_wake_notifications.saturating_add(wake_counter.wakes.load(Ordering::Acquire));

            probe
                .verify_clean_after_drop(polls_executed)
                .map_err(|error| CancelSafetyFailure::InvariantViolated {
                    polls_executed_before_drop: polls_executed,
                    error,
                })?;

            if let Some(output) = completed {
                if self.policy == CompletionPolicy::RequirePendingYield && pending_yields == 0 {
                    return Err(CancelSafetyFailure::NeverYieldedPending);
                }
                return Ok(CancelSafetyReport {
                    output,
                    // Pre-poll drop (0) + every intermediate `1..polls_budget` run!
                    verified_cancel_points: polls_budget,
                    pending_yields,
                    total_wake_notifications,
                });
            }
        }

        Err(CancelSafetyFailure::DidNotComplete {
            max_polls: self.max_polls,
        })
    }
}

/// Convenience wrapper for [`StepwiseCancelRunner::new`] + [`StepwiseCancelRunner::run`].
///
/// # Errors
///
/// Propagates [`CancelSafetyFailure`] from [`StepwiseCancelRunner::run`].
pub fn check_cancellation_safe<Probe: CancellationProbe>(
    max_polls: usize,
    probe: &mut Probe,
) -> Result<CancelSafetyReport<Probe::Output>, CancelSafetyFailure<Probe::Error>> {
    StepwiseCancelRunner::new(max_polls).run(probe)
}

/// Summary of a completed exhaustive small-domain BFS exploration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BfsExplorationReport {
    /// Distinct canonical states visited.
    pub visited_states: usize,
    /// Total state transitions evaluated across all states.
    pub evaluated_transitions: usize,
}

/// Failure detected during [`CanonicalBfsExplorer::explore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BfsExplorationFailure<Action, Error> {
    /// `max_states` bound was reached before the reachable graph closed.
    StateBudgetExceeded {
        /// Configured state ceiling.
        max_states: usize,
    },
    /// Invariant failed at a reachable state, carrying the minimal shortest-path action trace.
    InvariantViolated {
        /// Minimal sequence of actions from an initial state to the failing state.
        shortest_trace: Vec<Action>,
        /// Domain invariant violation returned by the model.
        error: Error,
    },
}

/// Small-domain state machine specification explored by [`CanonicalBfsExplorer`].
pub trait SmallDomainModel {
    /// Concrete protocol or actor state.
    type State;
    /// Canonical transposition key deduplicating isomorphic states (`Ord`).
    type Key: Ord;
    /// Transition action label recorded in counterexample traces.
    type Action: Clone;
    /// Domain invariant error.
    type Error;

    /// Initial seed states at depth 0.
    fn initial_states(&mut self) -> Vec<Self::State>;

    /// Behavior-preserving canonical symmetry quotient key for `state`.
    ///
    /// Two states may map to the same `Self::Key` **only** when they are bisimilar
    /// with respect to [`Self::enabled_actions`], [`Self::step`], and [`Self::check_invariant`].
    /// Pruning a revisited key skips its deeper descendants, so an unsound (lossy) key
    /// can miss multi-step violations beyond the pruned state even though 1-step
    /// generated states are checked before deduplication.
    fn canonical_key(&mut self, state: &Self::State) -> Self::Key;

    /// Enabled transitions out of `state`.
    fn enabled_actions(&mut self, state: &Self::State) -> Vec<Self::Action>;

    /// Pure transition `(state, action) -> next_state`.
    fn step(&mut self, state: &Self::State, action: &Self::Action) -> Self::State;

    /// Check all safety invariants on `state` (evaluated on every initial and generated
    /// state *before* transposition-table deduplication).
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if any safety property fails on `state`.
    fn check_invariant(&mut self, state: &Self::State) -> Result<(), Self::Error>;
}

/// Exhaustive small-domain breadth-first state-space explorer (`Layer L3`).
#[derive(Clone, Copy, Debug)]
pub struct CanonicalBfsExplorer {
    max_states: usize,
}

impl CanonicalBfsExplorer {
    /// Construct an explorer capped at `max_states` unique canonical states.
    #[must_use]
    pub const fn new(max_states: usize) -> Self {
        Self { max_states }
    }

    /// Exhaustively explore `model`, checking [`SmallDomainModel::check_invariant`] on
    /// every initial and generated state **before** transposition deduplication.
    ///
    /// # Errors
    ///
    /// Returns [`BfsExplorationFailure::InvariantViolated`] with a shortest action trace
    /// on any invariant violation, or [`BfsExplorationFailure::StateBudgetExceeded`] if
    /// unique canonical states exceed `self.max_states`.
    pub fn explore<Model: SmallDomainModel>(
        &self,
        model: &mut Model,
    ) -> Result<BfsExplorationReport, BfsExplorationFailure<Model::Action, Model::Error>> {
        let mut seen = BTreeSet::new();
        let mut queue: VecDeque<(Model::State, Vec<Model::Action>)> = VecDeque::new();
        let mut evaluated_transitions: usize = 0;

        for init in model.initial_states() {
            model.check_invariant(&init).map_err(|error| {
                BfsExplorationFailure::InvariantViolated {
                    shortest_trace: Vec::new(),
                    error,
                }
            })?;
            let key = model.canonical_key(&init);
            if seen.insert(key) {
                if seen.len() > self.max_states {
                    return Err(BfsExplorationFailure::StateBudgetExceeded {
                        max_states: self.max_states,
                    });
                }
                queue.push_back((init, Vec::new()));
            }
        }

        while let Some((state, trace)) = queue.pop_front() {
            for action in model.enabled_actions(&state) {
                evaluated_transitions = evaluated_transitions.saturating_add(1);
                let next = model.step(&state, &action);
                // Always check invariant BEFORE canonical deduplication (`M6`)!
                if let Err(error) = model.check_invariant(&next) {
                    let mut failing_trace = trace;
                    failing_trace.push(action);
                    return Err(BfsExplorationFailure::InvariantViolated {
                        shortest_trace: failing_trace,
                        error,
                    });
                }
                let key = model.canonical_key(&next);
                if seen.insert(key) {
                    if seen.len() > self.max_states {
                        return Err(BfsExplorationFailure::StateBudgetExceeded {
                            max_states: self.max_states,
                        });
                    }
                    let mut next_trace = trace.clone();
                    next_trace.push(action);
                    queue.push_back((next, next_trace));
                }
            }
        }

        Ok(BfsExplorationReport {
            visited_states: seen.len(),
            evaluated_transitions,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn alloc_tracker_detects_amplification_and_retained_bytes() {
        let tracker = BoundedAllocTracker::system();
        let win = tracker.reset_window();
        tracker.record_alloc(4096);
        assert_eq!(
            tracker.check_linear_budget(win, 32, 4, 256),
            Err(AllocBudgetViolation::LinearBudgetExceeded {
                peak_delta_bytes: 4096,
                ceiling_bytes: 384,
                input_len: 32,
            })
        );
        assert_eq!(
            tracker.check_zero_retained(win),
            Err(AllocBudgetViolation::RetainedBytes {
                retained_bytes: 4096,
            })
        );
        tracker.record_dealloc(4096);
        tracker.assert_zero_retained(win);
        tracker.assert_linear_budget(win, 1024, 4, 256);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DropBehavior {
        ReleasePermit,
        LeakPermit,
    }

    struct PermitFuture<'a> {
        permits: &'a Cell<usize>,
        remaining_yields: usize,
        drop_behavior: DropBehavior,
        acquired: bool,
    }

    impl Future for PermitFuture<'_> {
        type Output = usize;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if !self.acquired {
                self.permits.set(self.permits.get() + 1);
                self.acquired = true;
            }
            if self.remaining_yields > 0 {
                self.remaining_yields -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                self.permits.set(self.permits.get() - 1);
                self.acquired = false;
                Poll::Ready(7)
            }
        }
    }

    impl Drop for PermitFuture<'_> {
        fn drop(&mut self) {
            if self.acquired && self.drop_behavior == DropBehavior::ReleasePermit {
                self.permits.set(self.permits.get() - 1);
            }
        }
    }

    struct PermitProbe<'a> {
        permits: &'a Cell<usize>,
        yields: usize,
        drop_behavior: DropBehavior,
    }

    impl<'a> CancellationProbe for PermitProbe<'a> {
        type Output = usize;
        type Error = &'static str;
        type Fut = PermitFuture<'a>;

        fn make_future(&mut self) -> Self::Fut {
            PermitFuture {
                permits: self.permits,
                remaining_yields: self.yields,
                drop_behavior: self.drop_behavior,
                acquired: false,
            }
        }

        fn on_pending_yield(&mut self, _poll_step: usize) {}

        fn verify_clean_after_drop(&mut self, _polls_executed: usize) -> Result<(), Self::Error> {
            if self.permits.get() == 0 {
                Ok(())
            } else {
                Err("permit leaked on cancellation")
            }
        }
    }

    #[test]
    fn stepwise_cancel_runner_catches_leaks_and_rejects_zero_yield_vacuity() {
        let leaked_permits = Cell::new(0usize);
        let mut leaky = PermitProbe {
            permits: &leaked_permits,
            yields: 2,
            drop_behavior: DropBehavior::LeakPermit,
        };
        assert_eq!(
            check_cancellation_safe(8, &mut leaky),
            Err(CancelSafetyFailure::InvariantViolated {
                polls_executed_before_drop: 1,
                error: "permit leaked on cancellation",
            })
        );

        let vacuous_permits = Cell::new(0usize);
        let mut vacuous = PermitProbe {
            permits: &vacuous_permits,
            yields: 0,
            drop_behavior: DropBehavior::ReleasePermit,
        };
        assert_eq!(
            check_cancellation_safe(8, &mut vacuous),
            Err(CancelSafetyFailure::NeverYieldedPending)
        );
        assert_eq!(
            StepwiseCancelRunner::new(8)
                .with_policy(CompletionPolicy::AllowImmediateReady)
                .run(&mut vacuous)
                .unwrap()
                .output,
            7
        );

        let clean_permits = Cell::new(0usize);
        let mut clean = PermitProbe {
            permits: &clean_permits,
            yields: 2,
            drop_behavior: DropBehavior::ReleasePermit,
        };
        let report = check_cancellation_safe(8, &mut clean).unwrap();
        assert_eq!(report.output, 7);
        assert_eq!(report.pending_yields, 2);
        assert_eq!(report.verified_cancel_points, 3);
        assert!(report.total_wake_notifications >= 3);
    }

    struct ModSixModel;

    impl SmallDomainModel for ModSixModel {
        type State = u8;
        type Key = u8;
        type Action = u8;
        type Error = &'static str;

        fn initial_states(&mut self) -> Vec<u8> {
            vec![0]
        }

        fn canonical_key(&mut self, state: &u8) -> u8 {
            *state
        }

        fn enabled_actions(&mut self, _state: &u8) -> Vec<u8> {
            vec![1, 2]
        }

        fn step(&mut self, state: &u8, action: &u8) -> u8 {
            state.wrapping_add(*action) % 6
        }

        fn check_invariant(&mut self, state: &u8) -> Result<(), Self::Error> {
            if *state == 5 {
                Err("hit forbidden 5")
            } else {
                Ok(())
            }
        }
    }

    struct CollapseAtOne;

    impl SmallDomainModel for CollapseAtOne {
        type State = u8;
        type Key = u8;
        type Action = u8;
        type Error = &'static str;

        fn initial_states(&mut self) -> Vec<u8> {
            vec![0]
        }

        fn canonical_key(&mut self, _s: &u8) -> u8 {
            0
        }

        fn enabled_actions(&mut self, _s: &u8) -> Vec<u8> {
            vec![1]
        }

        fn step(&mut self, s: &u8, a: &u8) -> u8 {
            s + a
        }

        fn check_invariant(&mut self, s: &u8) -> Result<(), Self::Error> {
            if *s == 1 {
                Err("caught before dedup")
            } else {
                Ok(())
            }
        }
    }

    struct UnsoundLossyDepthTwoModel;

    impl SmallDomainModel for UnsoundLossyDepthTwoModel {
        type State = u8;
        type Key = u8;
        type Action = u8;
        type Error = &'static str;

        fn initial_states(&mut self) -> Vec<u8> {
            vec![0]
        }

        fn canonical_key(&mut self, _s: &u8) -> u8 {
            0
        }

        fn enabled_actions(&mut self, _s: &u8) -> Vec<u8> {
            vec![1]
        }

        fn step(&mut self, s: &u8, a: &u8) -> u8 {
            s + a
        }

        fn check_invariant(&mut self, s: &u8) -> Result<(), Self::Error> {
            if *s == 2 {
                Err("depth-2 violation")
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn canonical_bfs_explorer_finds_shortest_trace_and_documents_quotient_soundness() {
        let explorer = CanonicalBfsExplorer::new(64);
        assert_eq!(
            explorer.explore(&mut ModSixModel),
            Err(BfsExplorationFailure::InvariantViolated {
                shortest_trace: vec![1, 2, 2],
                error: "hit forbidden 5",
            })
        );

        // Step-1 violations from an already-seen key are caught before deduplication (`M6`).
        assert_eq!(
            explorer.explore(&mut CollapseAtOne),
            Err(BfsExplorationFailure::InvariantViolated {
                shortest_trace: vec![1],
                error: "caught before dedup",
            })
        );

        // Demonstrates why `canonical_key` must be bisimulation-sound: collapsing state `1`
        // onto `0` prunes `1`'s outgoing edges, stopping after 1 unique canonical state (`0`).
        assert_eq!(
            explorer.explore(&mut UnsoundLossyDepthTwoModel),
            Ok(BfsExplorationReport {
                visited_states: 1,
                evaluated_transitions: 1,
            })
        );
    }
}
