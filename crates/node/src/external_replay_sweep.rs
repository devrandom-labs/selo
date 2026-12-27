//! The actor that forgets, on a timer, the externally proven `exn`s whose replay window has
//! closed, so the relay's memory of them stays bounded by the window.

use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::{Answer, MethodCalls, PeriodicActor};
use selo_actors::{EvictExpiredExternalReplays, StoreFault, WitnessClock};

const MILLIS_PER_SECOND: u64 = 1_000;

/// How a sweep settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalReplaySweep {
    /// The sweep forgot this many `exn`s.
    Evicted(u64),
    /// The sweep was refused, could not be vouched for, or had no clock reading.
    Failed,
}

/// Forgets the external `exn`s whose replay window has closed, one sweep at a time.
#[derive(Clone, Copy, Debug)]
pub struct ExternalReplaySweepActor<Relay> {
    clock: WitnessClock,
    relay: Relay,
}

#[bombay::actor]
impl<Relay> ExternalReplaySweepActor<Relay>
where
    Relay: Service<EvictExpiredExternalReplays, StoreFault> + Clone + Sync + 'static,
{
    /// Sweep now, after any sweep already running, and answer once it settles.
    pub async fn sweep_now(&self) -> ExternalReplaySweep {
        let Ok(now) = (self.clock)() else {
            return ExternalReplaySweep::Failed;
        };
        let operation = EvictExpiredExternalReplays {
            evaluated_at_unix_s: now.unix_millis().div_euclid(MILLIS_PER_SECOND),
        };
        let runner = self.relay.clone().prepare();
        match Relay::run(runner, operation).await {
            Outcome::Completed(evicted) => ExternalReplaySweep::Evicted(evicted),
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => ExternalReplaySweep::Failed,
        }
    }
}

impl<Relay> ExternalReplaySweepActor<Relay>
where
    Relay: Service<EvictExpiredExternalReplays, StoreFault> + Clone + Sync + 'static,
{
    /// A sweeper of `relay` that tells the time by `clock`.
    #[must_use]
    pub const fn new(clock: WitnessClock, relay: Relay) -> Self {
        Self { clock, relay }
    }

    /// A sweeper of `relay` on a timer that fires every `interval`.
    #[must_use]
    pub fn periodic(clock: WitnessClock, interval: Duration, relay: Relay) -> PeriodicActor<Self> {
        Self::new(clock, relay).every(interval, Self::tick)
    }

    fn tick(&mut self) -> Answer {
        let sweeper = self.clone();
        Answer::effect(async move {
            let _settled = sweeper.sweep_now().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::future::{Future, ready};
    use std::io;
    use std::time::{Duration, UNIX_EPOCH};

    use bombay::actors::external::{Outcome, Service};
    use bombay::prelude::{ActorRef, App};
    use selo_actors::{
        ClockFault, EvictExpiredExternalReplays, StoreFault, StoreInstant, WitnessClock,
    };
    use tokio::sync::watch;
    use tokio::time::timeout;

    use super::{ExternalReplaySweep, ExternalReplaySweepActor};

    type TestOutcome = Result<(), Box<dyn Error>>;

    const QUIET: Duration = Duration::from_secs(3_600);
    const STEP: Duration = Duration::from_secs(10);

    /// A relay that forgets three `exn`s a sweep, or refuses, and publishes when it was asked.
    #[derive(Clone)]
    struct ScriptedRelay {
        refuses: bool,
        asked_at: watch::Sender<Option<u64>>,
    }

    impl ScriptedRelay {
        fn new(refuses: bool) -> Self {
            Self {
                refuses,
                asked_at: watch::Sender::new(None),
            }
        }
    }

    impl Service<EvictExpiredExternalReplays, StoreFault> for ScriptedRelay {
        type Runner = Self;

        fn prepare(&mut self) -> Self {
            self.clone()
        }

        fn run(
            relay: Self,
            operation: EvictExpiredExternalReplays,
        ) -> impl Future<Output = Outcome<EvictExpiredExternalReplays, StoreFault>> + Send + 'static
        {
            relay
                .asked_at
                .send_replace(Some(operation.evaluated_at_unix_s));
            ready(if relay.refuses {
                Outcome::Rejected {
                    operation,
                    reason: StoreFault::new(io::Error::other("relay store refuses")),
                }
            } else {
                Outcome::Completed(3)
            })
        }
    }

    fn at_ninety_seconds() -> Result<StoreInstant, ClockFault> {
        StoreInstant::at(UNIX_EPOCH + Duration::from_millis(90_999))
    }

    async fn swept_once(
        clock: WitnessClock,
        relay: ScriptedRelay,
    ) -> Result<ExternalReplaySweep, Box<dyn Error>> {
        let app = App::new()
            .actor(ExternalReplaySweepActor::periodic(clock, QUIET, relay).supervise())
            .start()
            .await?;
        let sweeper: ActorRef<ExternalReplaySweepActor<ScriptedRelay>> = app.actor();
        let settled = sweeper.sweep_now().await?;
        app.shutdown().await?;
        Ok(settled)
    }

    #[tokio::test]
    async fn sweeping_now_reports_what_the_relay_forgot_as_of_the_clocks_whole_second()
    -> TestOutcome {
        let relay = ScriptedRelay::new(false);
        let asked_at = relay.asked_at.subscribe();
        assert_eq!(
            swept_once(at_ninety_seconds, relay).await?,
            ExternalReplaySweep::Evicted(3)
        );
        assert_eq!(*asked_at.borrow(), Some(90));
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_sweep_is_reported_failed() -> TestOutcome {
        assert_eq!(
            swept_once(at_ninety_seconds, ScriptedRelay::new(true)).await?,
            ExternalReplaySweep::Failed
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_timer_sweeps_without_being_asked() -> TestOutcome {
        let relay = ScriptedRelay::new(false);
        let mut asked_at = relay.asked_at.subscribe();
        let app = App::new()
            .actor(
                ExternalReplaySweepActor::periodic(
                    at_ninety_seconds,
                    Duration::from_millis(5),
                    relay,
                )
                .supervise(),
            )
            .start()
            .await?;
        assert_eq!(
            *timeout(STEP, asked_at.wait_for(Option::is_some)).await??,
            Some(90)
        );
        app.shutdown().await?;
        Ok(())
    }
}
