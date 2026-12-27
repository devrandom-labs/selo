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

#[cfg(test)]
mod tests {
    use std::future::{Future, ready};
    use std::io;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::oauth_grant_store::OAuthGrantStoreRefusal;
    use crate::store_instant::{ClockFault, StoreInstant};

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches WitnessClock fn() -> Result<StoreInstant, ClockFault> signature"
    )]
    fn fixed_clock() -> Result<StoreInstant, ClockFault> {
        Ok(StoreInstant::from_unix_millis(25_000))
    }

    fn broken_clock() -> Result<StoreInstant, ClockFault> {
        StoreInstant::at(UNIX_EPOCH - Duration::from_secs(1))
    }

    #[derive(Clone)]
    enum FakeGrantSweep {
        Evict(u64),
        Fail,
    }

    impl Service<EvictExpiredOAuthGrants, StoreFault> for FakeGrantSweep {
        type Runner = Self;

        fn prepare(&mut self) -> Self {
            self.clone()
        }

        fn run(
            runner: Self,
            operation: EvictExpiredOAuthGrants,
        ) -> impl Future<Output = Outcome<EvictExpiredOAuthGrants, StoreFault>> + Send + 'static
        {
            let outcome = match runner {
                Self::Evict(count) => Outcome::Completed(count),
                Self::Fail => Outcome::Rejected {
                    operation,
                    reason: OAuthGrantStoreRefusal::Unavailable(StoreFault::new(io::Error::other(
                        "grant sweep refused",
                    ))),
                },
            };
            ready(outcome)
        }
    }

    #[tokio::test]
    async fn sweeper_records_evictions_and_counts_store_or_clock_failures() {
        let sweeper = OAuthGrantSweepActor::new(fixed_clock, FakeGrantSweep::Evict(3));
        assert_eq!(sweeper.counters(), OAuthGrantSweepCounters::default());
        let after_ok = sweeper.sweep_now().await;
        assert_eq!(
            after_ok,
            OAuthGrantSweepCounters {
                completed_sweeps: 1,
                evicted_records: 3,
                failed_sweeps: 0,
            }
        );
        assert_eq!(sweeper.counters(), after_ok);

        let failing_store = OAuthGrantSweepActor::new(fixed_clock, FakeGrantSweep::Fail);
        let after_store_fail = failing_store.sweep_now().await;
        assert_eq!(
            after_store_fail,
            OAuthGrantSweepCounters {
                completed_sweeps: 0,
                evicted_records: 0,
                failed_sweeps: 1,
            }
        );
        assert_eq!(failing_store.counters(), after_store_fail);

        let failing_clock = OAuthGrantSweepActor::new(broken_clock, FakeGrantSweep::Evict(5));
        let after_clock_fail = failing_clock.sweep_now().await;
        assert_eq!(
            after_clock_fail,
            OAuthGrantSweepCounters {
                completed_sweeps: 0,
                evicted_records: 0,
                failed_sweeps: 1,
            }
        );
        assert_eq!(failing_clock.counters(), after_clock_fail);
    }
}
