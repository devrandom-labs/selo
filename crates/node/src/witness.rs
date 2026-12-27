//! Witness role wiring: [`selo_actors::KelEntity`] hosting, [`selo_actors::WitnessActor`],
//! [`selo_actors::WitnessQueryWorker`], [`selo_actors::WitnessIngress`], causal
//! [`EscrowDrainer`], and pure-Bombay periodic TTL sweeping ([`EscrowSweepActor`]).

use std::future::{Future, ready};
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::prelude::{ActorRef, Answer, LocalCallError, MethodCalls, PeriodicActor};
use selo_actors::{
    AnnounceWitnessReceipt, EscrowDrainer, EscrowLimits, EvictExpired, HostedKelLogs,
    KelCommitGate, KelEventLimit, PublishingWitnessReceipting, StoreFault, WitnessAdmissionPolicy,
    WitnessClock, WitnessCommitTerms, WitnessReceipting, WitnessSigner, system_clock,
};
use selo_core::{HIGH_ASSURANCE_MAX_FRAME_BYTES, InfraNodeAid};
use tokio::sync::watch;

use crate::fjall_escrow::FjallEscrowStore;
use crate::fjall_receipts::FjallReceiptStore;
use crate::instruments;
use crate::kms_custody::CustodyWatch;
use crate::storage::{DEFAULT_IDLE_PASSIVATION, DEFAULT_KEL_SNAPSHOT_CADENCE};

/// Default witness in-flight concurrency limit.
pub const DEFAULT_WITNESS_IN_FLIGHT: usize = 64;

/// Default maximum committed events retained in one controller KEL.
pub const DEFAULT_KEL_EVENT_LIMIT: u32 = 16_384;

/// Default interval between periodic escrow TTL sweeps (`Sharp Edge #3`).
pub const DEFAULT_ESCROW_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

const DEFAULT_ESCROW_PER_CONTROLLER: NonZeroU32 = match NonZeroU32::new(32) {
    Some(limit) => limit,
    None => unreachable!(),
};

const DEFAULT_ESCROW_TOTAL: NonZeroU32 = match NonZeroU32::new(4_096) {
    Some(limit) => limit,
    None => unreachable!(),
};

/// Default per-controller and global escrow limits for a witness node.
pub const DEFAULT_ESCROW_LIMITS: EscrowLimits = EscrowLimits {
    per_controller: DEFAULT_ESCROW_PER_CONTROLLER,
    total: DEFAULT_ESCROW_TOTAL,
    time_to_live: Duration::from_secs(300),
};

/// Configuration for the witness role on a `selo-node`.
#[derive(Clone, Debug)]
pub struct WitnessRoleConfig {
    /// This witness's non-transferable infrastructure identifier.
    pub witness_aid: InfraNodeAid,
    /// Admission policy governing which events this witness receipts.
    pub admission: WitnessAdmissionPolicy,
    /// Maximum committed events retained per controller KEL.
    pub kel_event_limit: KelEventLimit,
    /// Escrow capacity and TTL bounds.
    pub escrow_limits: EscrowLimits,
    /// Wall-clock reader stamping submissions and TTL sweeps.
    pub clock: WitnessClock,
    /// Interval between periodic escrow expiry sweeps.
    pub escrow_sweep_interval: Duration,
    /// Snapshot cadence for [`selo_actors::KelEntity`].
    pub snapshot_cadence: NonZeroU64,
    /// Idle passivation delay for quiescent [`selo_actors::KelEntity`] instances.
    pub idle_passivate_after: Duration,
    /// Maximum concurrent witnessing / query operations in flight.
    pub in_flight: MailboxCapacity,
    /// How the witness's key custody is checked, and the readiness marker hidden while it
    /// cannot sign.
    pub custody_watch: CustodyWatch,
    /// Largest event body the witness commits. It must not exceed what the witness's signer
    /// signs, or an event would be committed that can never be receipted.
    pub max_signable_body_bytes: usize,
}

impl WitnessRoleConfig {
    /// Standard production defaults for a witness identified by `witness_aid`.
    #[must_use]
    pub fn standard(witness_aid: InfraNodeAid) -> Self {
        let kel_limit = NonZeroU32::new(DEFAULT_KEL_EVENT_LIMIT)
            .map_or(KelEventLimit::new(NonZeroU32::MIN), KelEventLimit::new);
        let in_flight = MailboxCapacity::new(DEFAULT_WITNESS_IN_FLIGHT).unwrap_or_default();
        Self {
            witness_aid,
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            kel_event_limit: kel_limit,
            escrow_limits: DEFAULT_ESCROW_LIMITS,
            clock: system_clock,
            escrow_sweep_interval: DEFAULT_ESCROW_SWEEP_INTERVAL,
            snapshot_cadence: DEFAULT_KEL_SNAPSHOT_CADENCE,
            idle_passivate_after: DEFAULT_IDLE_PASSIVATION,
            in_flight,
            custody_watch: CustodyWatch::in_memory(),
            max_signable_body_bytes: HIGH_ASSURANCE_MAX_FRAME_BYTES,
        }
    }

    /// Commit no event whose body is over `max_bytes`, the most the witness's signer signs.
    #[must_use]
    pub const fn with_max_signable_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_signable_body_bytes = max_bytes;
        self
    }

    /// Construct [`WitnessCommitTerms`] matching this role configuration.
    #[must_use]
    pub fn commit_terms(&self) -> WitnessCommitTerms {
        WitnessCommitTerms {
            witness: self.witness_aid.clone(),
            admission: self.admission,
            event_limit: self.kel_event_limit,
        }
    }
}

/// Cumulative counters observed by [`EscrowSweepActor`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EscrowSweepCounters {
    /// Number of completed expiry sweeps since startup.
    pub completed_sweeps: u64,
    /// Total expired escrowed events evicted across all completed sweeps.
    pub evicted_events: u64,
    /// Number of sweeps whose store call ended uncertain or rejected.
    pub failed_sweeps: u64,
}

impl EscrowSweepCounters {
    /// Count one sweep that settled as `settled`; a counter that can count no further stays.
    fn record(&mut self, settled: &Outcome<EvictExpired, StoreFault>) {
        match settled {
            Outcome::Completed(eviction) => {
                self.completed_sweeps = counted(self.completed_sweeps, 1);
                if let Ok(evicted) = u64::try_from(eviction.evicted) {
                    self.evicted_events = counted(self.evicted_events, evicted);
                    instruments::escrow_swept(evicted);
                }
            }
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                instruments::escrow_sweep_failed(Some(reason));
                self.record_failure();
            }
        }
    }

    fn record_failure(&mut self) {
        self.failed_sweeps = counted(self.failed_sweeps, 1);
    }
}

/// `counter` with `more` counted, or as it is once it can count no further.
fn counted(counter: u64, more: u64) -> u64 {
    counter.checked_add(more).unwrap_or(counter)
}

/// An escrow whose expired entries [`EscrowSweepActor`] can evict.
pub trait SweptEscrow: Service<EvictExpired, StoreFault> + Clone + Sync + 'static {}

impl<Escrow> SweptEscrow for Escrow where
    Escrow: Service<EvictExpired, StoreFault> + Clone + Sync + 'static
{
}

/// Typed handle for inspecting or triggering a running [`EscrowSweepActor`].
#[derive(Clone, Debug)]
pub struct EscrowSweeperHandle<Escrow: SweptEscrow> {
    actor: ActorRef<EscrowSweepActor<Escrow>>,
}

impl<Escrow: SweptEscrow> EscrowSweeperHandle<Escrow> {
    /// Wrap a running [`EscrowSweepActor`] reference.
    #[must_use]
    pub const fn new(actor: ActorRef<EscrowSweepActor<Escrow>>) -> Self {
        Self { actor }
    }

    /// Trigger one immediate expiry sweep and return updated counters once it settles.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the sweeper actor has stopped.
    pub async fn sweep_now(&self) -> Result<EscrowSweepCounters, LocalCallError> {
        self.actor.sweep_now().await
    }

    /// Read cumulative sweep counters without starting a new sweep.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the sweeper actor has stopped.
    pub async fn counters(&self) -> Result<EscrowSweepCounters, LocalCallError> {
        self.actor.counters().await
    }
}

/// Evicts expired escrow entries, on a timer and whenever asked, one sweep at a time.
///
/// A sweep runs on a clone of the actor, so every clone shares the counters. Sweeps run one at
/// a time, so the counters have one writer, and a restart keeps them.
#[derive(Clone, Debug)]
pub struct EscrowSweepActor<Escrow> {
    clock: WitnessClock,
    escrow: Escrow,
    counters: watch::Sender<EscrowSweepCounters>,
}

#[bombay::actor]
impl<Escrow: SweptEscrow> EscrowSweepActor<Escrow> {
    /// Sweep now, after any sweep already running, and answer with the updated counters.
    pub async fn sweep_now(&self) -> EscrowSweepCounters {
        match (self.clock)() {
            Ok(now) => {
                let runner = self.escrow.clone().prepare();
                let settled = Escrow::run(runner, EvictExpired { now }).await;
                self.counters
                    .send_modify(|counters| counters.record(&settled));
            }
            Err(_clock_fault) => {
                instruments::escrow_sweep_failed(None);
                self.counters
                    .send_modify(EscrowSweepCounters::record_failure);
            }
        }
        *self.counters.borrow()
    }

    /// The counters as they are.
    #[must_use]
    pub fn counters(&self) -> EscrowSweepCounters {
        *self.counters.borrow()
    }
}

impl<Escrow: SweptEscrow> EscrowSweepActor<Escrow> {
    /// A sweeper of `escrow` stamped by `clock`.
    #[must_use]
    pub fn new(clock: WitnessClock, escrow: Escrow) -> Self {
        Self {
            clock,
            escrow,
            counters: watch::Sender::default(),
        }
    }

    /// A sweeper of `escrow` on a timer that fires every `interval`.
    #[must_use]
    pub fn periodic(
        clock: WitnessClock,
        interval: Duration,
        escrow: Escrow,
    ) -> PeriodicActor<Self> {
        Self::new(clock, escrow).every(interval, Self::tick)
    }

    fn tick(&mut self) -> Answer {
        let sweeper = self.clone();
        Answer::effect(async move {
            let _counters = sweeper.sweep_now().await;
        })
    }
}

/// Generic type alias for a [`WitnessReceipting`] service with causal escrow draining
/// and post-receipt topic announcement over any backend `Receipts` and `Escrow`.
pub type NodeWitnessService<Logs, Signer, Receipts, Escrow, Announcer> =
    PublishingWitnessReceipting<
        WitnessReceipting<KelCommitGate<Logs>, Signer, Receipts, Escrow>,
        Announcer,
        EscrowDrainer<
            Escrow,
            WitnessReceipting<KelCommitGate<Logs>, Signer, Receipts, Escrow>,
            Announcer,
        >,
    >;

/// Type alias for a Fjall-backed [`WitnessReceipting`] service with causal escrow draining
/// and post-receipt topic announcement.
pub type FjallWitnessService<Logs, Signer, Announcer> =
    NodeWitnessService<Logs, Signer, FjallReceiptStore, FjallEscrowStore, Announcer>;

/// Local-only receipt announcer used when a node runs without a mesh topic publisher.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalSilentReceiptAnnouncer;

impl Service<AnnounceWitnessReceipt, StoreFault> for LocalSilentReceiptAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _announcer: Self,
        _operation: AnnounceWitnessReceipt,
    ) -> impl Future<Output = Outcome<AnnounceWitnessReceipt, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

/// Compose the witness commit -> sign -> keep/park -> publish -> causal-escrow-wake pipeline
/// on top of any durable [`HostedKelLogs`], receipt store, and escrow store.
#[must_use]
pub fn compose_witness_service<Logs, Signer, Receipts, Escrow, Announcer>(
    logs: Logs,
    signer: Signer,
    receipts: Receipts,
    escrow: Escrow,
    receipt_announcements: Announcer,
    config: &WitnessRoleConfig,
) -> NodeWitnessService<Logs, Signer, Receipts, Escrow, Announcer>
where
    Logs: HostedKelLogs + Clone + 'static,
    Signer: WitnessSigner + Clone + 'static,
    Receipts: Clone + 'static,
    Escrow: Clone + 'static,
    Announcer: Service<AnnounceWitnessReceipt, StoreFault> + Clone + 'static,
{
    let inner = WitnessReceipting {
        gate: KelCommitGate::new(logs, config.commit_terms()),
        signer,
        receipts,
        escrow: escrow.clone(),
    };
    let escrow_wake = EscrowDrainer {
        escrow,
        witness: inner.clone(),
        witness_aid: config.witness_aid.clone(),
        receipt_announcements: receipt_announcements.clone(),
    };
    PublishingWitnessReceipting {
        inner,
        witness: config.witness_aid.clone(),
        receipt_announcements,
        escrow_wake,
    }
}

/// Compose the witness commit -> sign -> keep/park -> publish -> causal-escrow-wake pipeline
/// on top of Fjall-backed [`HostedKelLogs`], [`FjallReceiptStore`], and [`FjallEscrowStore`].
#[must_use]
pub fn fjall_witness_service<Logs, Signer, Announcer>(
    logs: Logs,
    signer: Signer,
    receipts: FjallReceiptStore,
    escrow: FjallEscrowStore,
    receipt_announcements: Announcer,
    config: &WitnessRoleConfig,
) -> FjallWitnessService<Logs, Signer, Announcer>
where
    Logs: HostedKelLogs + Clone + 'static,
    Signer: WitnessSigner + Clone + 'static,
    Announcer: Service<AnnounceWitnessReceipt, StoreFault> + Clone + 'static,
{
    compose_witness_service(
        logs,
        signer,
        receipts,
        escrow,
        receipt_announcements,
        config,
    )
}
