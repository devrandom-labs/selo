//! The actor that deletes expired grant records on a timer.

use std::time::Duration;

use bombay::actors::external::{AsyncRequest, Outcome};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, EventLayer, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, SendLayer, User,
};
use bombay::prelude::{MailAddr, StopOnShutdown};
use bombay::timing::Periodic;
use bombay::{Reply, ReplyToCaller};

use crate::oauth_grant_store::EvictExpiredOAuthGrants;
use crate::store_fault::StoreFault;
use crate::witness_ingress::WitnessClock;

const MILLIS_PER_SECOND: u64 = 1_000;

/// What [`OAuthGrantSweepActor`] has done since it started.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OAuthGrantSweepCounters {
    /// Sweeps the store completed.
    pub completed_sweeps: u64,
    /// Expired records those sweeps deleted.
    pub evicted_records: u64,
    /// Sweeps the store refused or could not vouch for, and ticks with no clock reading.
    pub failed_sweeps: u64,
}

/// Commands accepted by [`OAuthGrantSweepActor`].
#[derive(Debug)]
pub enum OAuthGrantSweepCommand {
    /// Sweep now unless a sweep is running, and answer once it settles.
    SweepNow(Reply<OAuthGrantSweepCounters>),
    /// Answer with the counters as they are.
    ReadCounters(Reply<OAuthGrantSweepCounters>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrantSweepActivity {
    Idle,
    Running,
}

type SweepOutcome = Outcome<EvictExpiredOAuthGrants, StoreFault>;
type SweepEvent = EventLayer<SweepOutcome, User<MailAddr, OAuthGrantSweepCommand>>;
type SweepSends = SendLayer<
    InterpreterRequests<AsyncRequest<EvictExpiredOAuthGrants, StoreFault>>,
    InterpreterRequests<ReplyToCaller<OAuthGrantSweepCounters>>,
>;

/// Actions emitted by [`OAuthGrantSweepActor`] on each tick or command.
pub type OAuthGrantSweepActions = Actions<MailAddr, Never, SweepSends, NoBirths>;

/// The sweeper on its timer, as an application registers it.
pub type PeriodicOAuthGrantSweeper = StopOnShutdown<Periodic<OAuthGrantSweepActor>>;

/// Deletes expired grant records, one sweep at a time.
///
/// Its interpreter is a [`Service`](bombay::actors::external::Service) for
/// [`EvictExpiredOAuthGrants`].
#[derive(Debug)]
pub struct OAuthGrantSweepActor {
    clock: WitnessClock,
    activity: GrantSweepActivity,
    counters: OAuthGrantSweepCounters,
    pending_replies: Vec<Reply<OAuthGrantSweepCounters>>,
}

/// `counter` with `more` counted, or as it is once it can count no further.
fn counted(counter: u64, more: u64) -> u64 {
    counter.checked_add(more).unwrap_or(counter)
}

impl OAuthGrantSweepActor {
    /// An idle sweeper that tells the time by `clock`.
    #[must_use]
    pub const fn new(clock: WitnessClock) -> Self {
        Self {
            clock,
            activity: GrantSweepActivity::Idle,
            counters: OAuthGrantSweepCounters {
                completed_sweeps: 0,
                evicted_records: 0,
                failed_sweeps: 0,
            },
            pending_replies: Vec::new(),
        }
    }

    /// The sweeper on a timer that fires every `interval`.
    #[must_use]
    pub fn periodic(clock: WitnessClock, interval: Duration) -> Periodic<Self> {
        Periodic::new(Self::new(clock), interval, Self::start_sweep)
    }

    fn reply_all(&mut self) -> OAuthGrantSweepActions {
        let counters = self.counters;
        self.pending_replies
            .drain(..)
            .fold(Actions::cont(), |actions, reply| {
                actions.with_send(reply.respond(counters))
            })
    }

    fn start_sweep(&mut self) -> OAuthGrantSweepActions {
        if self.activity == GrantSweepActivity::Running {
            return Actions::cont();
        }
        let Ok(now) = (self.clock)() else {
            self.counters.failed_sweeps = counted(self.counters.failed_sweeps, 1);
            return self.reply_all();
        };
        self.activity = GrantSweepActivity::Running;
        Actions::cont().with_send(AsyncRequest::new(EvictExpiredOAuthGrants {
            evaluated_at_unix_s: now.unix_millis().div_euclid(MILLIS_PER_SECOND),
        }))
    }

    fn settle(&mut self, outcome: &SweepOutcome) {
        self.activity = GrantSweepActivity::Idle;
        match outcome {
            Outcome::Completed(evicted) => {
                self.counters.completed_sweeps = counted(self.counters.completed_sweeps, 1);
                self.counters.evicted_records = counted(self.counters.evicted_records, *evicted);
            }
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                self.counters.failed_sweeps = counted(self.counters.failed_sweeps, 1);
            }
        }
    }
}

impl BehaviorBase for OAuthGrantSweepActor {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl Behavior for OAuthGrantSweepActor {
    type Protocol = MessageProtocol<MailAddr, OAuthGrantSweepCommand>;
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
                OAuthGrantSweepCommand::ReadCounters(reply) => {
                    Actions::cont().with_send(reply.respond(self.counters))
                }
                OAuthGrantSweepCommand::SweepNow(reply) => {
                    self.pending_replies.push(reply);
                    self.start_sweep()
                }
            },
            EventLayer::Owned(outcome) => {
                self.settle(&outcome);
                self.reply_all()
            }
        })
    }
}
