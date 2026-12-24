//! Witness role wiring: [`selo_actors::KelEntity`] hosting, [`selo_actors::WitnessActor`],
//! [`selo_actors::WitnessQueryWorker`], [`selo_actors::WitnessIngress`], causal
//! [`EscrowDrainer`], and pure-Bombay periodic TTL sweeping ([`EscrowSweepActor`]).

use std::future::{Future, ready};
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{AsyncRequest, Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::prelude::{ActorRef, LocalCallError, MailAddr, StopOnShutdown};
use bombay::timing::Periodic;
use bombay::{Reply, ReplyToCaller};
use selo_actors::{
    AnnounceWitnessReceipt, EscrowDrainer, EscrowLimits, EvictExpired, HostedKelLogs,
    KelCommitGate, KelEventLimit, PublishingWitnessReceipting, StoreFault, WitnessAdmissionPolicy,
    WitnessClock, WitnessCommitTerms, WitnessReceipting, WitnessSigner, system_clock,
};
use selo_core::InfraNodeAid;

use crate::fjall_escrow::FjallEscrowStore;
use crate::fjall_receipts::FjallReceiptStore;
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
        }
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

/// Commands accepted by [`EscrowSweepActor`].
#[derive(Debug)]
pub enum EscrowSweepCommand {
    /// Run an expiry sweep immediately if one is not already running.
    SweepNow(Reply<EscrowSweepCounters>),
    /// Inspect cumulative sweep counters without starting a new sweep.
    ReadCounters(Reply<EscrowSweepCounters>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SweepActivity {
    Idle,
    Running,
}

type SweepOutcome = Outcome<EvictExpired, StoreFault>;
type SweepEvent = EventLayer<SweepOutcome, User<MailAddr, EscrowSweepCommand>>;
type SweepSends = SendLayer<
    InterpreterRequests<AsyncRequest<EvictExpired, StoreFault>>,
    InterpreterRequests<ReplyToCaller<EscrowSweepCounters>>,
>;

/// Actions emitted by [`EscrowSweepActor`] on each periodic tick or command.
pub type EscrowSweepActions = Actions<MailAddr, Never, SweepSends, NoBirths>;

/// Registered periodic escrow sweeper actor type wrapped in [`StopOnShutdown`].
pub type PeriodicEscrowSweeper = StopOnShutdown<Periodic<EscrowSweepActor>>;

/// Typed handle for inspecting or triggering a running [`PeriodicEscrowSweeper`].
#[derive(Clone, Debug)]
pub struct EscrowSweeperHandle {
    actor: ActorRef<PeriodicEscrowSweeper>,
}

impl EscrowSweeperHandle {
    /// Wrap a running [`PeriodicEscrowSweeper`] reference.
    #[must_use]
    pub const fn new(actor: ActorRef<PeriodicEscrowSweeper>) -> Self {
        Self { actor }
    }

    /// Trigger one immediate expiry sweep and return updated counters once it settles.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the sweeper actor has stopped.
    pub async fn sweep_now(&self) -> Result<EscrowSweepCounters, LocalCallError> {
        ActorRef::local(&self.actor)
            .call(EscrowSweepCommand::SweepNow)
            .await
    }

    /// Read cumulative sweep counters without starting a new sweep.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the sweeper actor has stopped.
    pub async fn counters(&self) -> Result<EscrowSweepCounters, LocalCallError> {
        ActorRef::local(&self.actor)
            .call(EscrowSweepCommand::ReadCounters)
            .await
    }
}

/// Pure-Bombay actor that sweeps expired escrow entries on a [`Periodic`] timer
/// without spawning any raw Tokio tasks.
#[derive(Debug)]
pub struct EscrowSweepActor {
    clock: WitnessClock,
    activity: SweepActivity,
    counters: EscrowSweepCounters,
    pending_replies: Vec<Reply<EscrowSweepCounters>>,
}

impl EscrowSweepActor {
    /// Build an idle sweeper stamped by `clock`.
    #[must_use]
    pub const fn new(clock: WitnessClock) -> Self {
        Self {
            clock,
            activity: SweepActivity::Idle,
            counters: EscrowSweepCounters {
                completed_sweeps: 0,
                evicted_events: 0,
                failed_sweeps: 0,
            },
            pending_replies: Vec::new(),
        }
    }

    /// Wrap this actor in Bombay's [`Periodic`] timer template firing every `interval`.
    #[must_use]
    pub fn periodic(clock: WitnessClock, interval: Duration) -> Periodic<Self> {
        Periodic::new(Self::new(clock), interval, Self::on_tick)
    }

    fn reply_all(&mut self) -> EscrowSweepActions {
        let mut actions = Actions::cont();
        for reply in self.pending_replies.drain(..) {
            actions = actions.with_send(reply.respond(self.counters));
        }
        actions
    }

    fn start_sweep(&mut self) -> EscrowSweepActions {
        if self.activity == SweepActivity::Running {
            return Actions::cont();
        }
        match (self.clock)() {
            Ok(now) => {
                self.activity = SweepActivity::Running;
                Actions::cont().with_send(AsyncRequest::new(EvictExpired { now }))
            }
            Err(_clock_fault) => {
                if let Some(bumped) = self.counters.failed_sweeps.checked_add(1) {
                    self.counters.failed_sweeps = bumped;
                }
                self.reply_all()
            }
        }
    }

    fn on_tick(&mut self) -> EscrowSweepActions {
        self.start_sweep()
    }
}

impl BehaviorBase for EscrowSweepActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for EscrowSweepActor {
    type Protocol = MessageProtocol<MailAddr, EscrowSweepCommand>;
    type Event = SweepEvent;
    type Sends = SweepSends;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: SweepEvent) -> BehaviorActed<Self> {
        Ok(match event {
            EventLayer::Inner(User { message, .. }) => match message {
                EscrowSweepCommand::ReadCounters(reply) => {
                    Actions::cont().with_send(reply.respond(self.counters))
                }
                EscrowSweepCommand::SweepNow(reply) => {
                    self.pending_replies.push(reply);
                    self.start_sweep()
                }
            },
            EventLayer::Owned(outcome) => {
                self.activity = SweepActivity::Idle;
                match outcome {
                    Outcome::Completed(eviction) => {
                        if let Some(bumped) = self.counters.completed_sweeps.checked_add(1) {
                            self.counters.completed_sweeps = bumped;
                        }
                        if let Ok(evicted) = u64::try_from(eviction.evicted)
                            && let Some(bumped) = self.counters.evicted_events.checked_add(evicted)
                        {
                            self.counters.evicted_events = bumped;
                        }
                    }
                    Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                        if let Some(bumped) = self.counters.failed_sweeps.checked_add(1) {
                            self.counters.failed_sweeps = bumped;
                        }
                    }
                }
                self.reply_all()
            }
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
