//! The actor that deletes expired grant records on a timer.

use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::{Answer, MethodCalls, PeriodicActor};
use tokio::sync::watch;

use crate::oauth_grant_store::EvictExpiredOAuthGrants;
use crate::store_fault::StoreFault;
use crate::witness_ingress::WitnessClock;

const MILLIS_PER_SECOND: u64 = 1_000;

/// What [`OAuthGrantSweepActor`] has done since it was registered.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OAuthGrantSweepCounters {
    /// Sweeps the store completed.
    pub completed_sweeps: u64,
    /// Expired records those sweeps deleted.
    pub evicted_records: u64,
    /// Sweeps the store refused or could not vouch for, and ticks with no clock reading.
    pub failed_sweeps: u64,
}

impl OAuthGrantSweepCounters {
    fn record(&mut self, settled: &Outcome<EvictExpiredOAuthGrants, StoreFault>) {
        match settled {
            Outcome::Completed(evicted) => {
                self.completed_sweeps = counted(self.completed_sweeps, 1);
                self.evicted_records = counted(self.evicted_records, *evicted);
            }
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => self.record_failure(),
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

/// Deletes expired grant records of `Grants`, one sweep at a time.
///
/// A sweep runs on a clone of the actor, so every clone shares the counters. Sweeps run one at
/// a time, so the counters have one writer, and a restart keeps them.
#[derive(Clone, Debug)]
pub struct OAuthGrantSweepActor<Grants> {
    clock: WitnessClock,
    grants: Grants,
    counters: watch::Sender<OAuthGrantSweepCounters>,
}

#[bombay::actor]
impl<Grants> OAuthGrantSweepActor<Grants>
where
    Grants: Service<EvictExpiredOAuthGrants, StoreFault> + Clone + Sync + 'static,
{
    /// Sweep now, after any sweep already running, and answer with the updated counters.
    pub async fn sweep_now(&self) -> OAuthGrantSweepCounters {
        match (self.clock)() {
            Ok(now) => {
                let operation = EvictExpiredOAuthGrants {
                    evaluated_at_unix_s: now.unix_millis().div_euclid(MILLIS_PER_SECOND),
                };
                let runner = self.grants.clone().prepare();
                let settled = Grants::run(runner, operation).await;
                self.counters
                    .send_modify(|counters| counters.record(&settled));
            }
            Err(_clock_fault) => self
                .counters
                .send_modify(OAuthGrantSweepCounters::record_failure),
        }
        *self.counters.borrow()
    }

    /// The counters as they are.
    #[must_use]
    pub fn counters(&self) -> OAuthGrantSweepCounters {
        *self.counters.borrow()
    }
}

impl<Grants> OAuthGrantSweepActor<Grants>
where
    Grants: Service<EvictExpiredOAuthGrants, StoreFault> + Clone + Sync + 'static,
{
    /// A sweeper of `grants` that tells the time by `clock`.
    #[must_use]
    pub fn new(clock: WitnessClock, grants: Grants) -> Self {
        Self {
            clock,
            grants,
            counters: watch::Sender::default(),
        }
    }

    /// A sweeper of `grants` on a timer that fires every `interval`.
    #[must_use]
    pub fn periodic(
        clock: WitnessClock,
        interval: Duration,
        grants: Grants,
    ) -> PeriodicActor<Self> {
        Self::new(clock, grants).every(interval, Self::tick)
    }

    fn tick(&mut self) -> Answer {
        let sweeper = self.clone();
        Answer::effect(async move {
            let _counters = sweeper.sweep_now().await;
        })
    }
}
