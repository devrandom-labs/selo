//! The witness key custody watch: a custody that stops signing pulls the readiness marker and
//! leaves its fault to be read, and a custody that recovers restores the marker and wakes the
//! escrow sweeper at once, so what expired meanwhile goes without waiting for the next sweep
//! interval. The sweep only evicts: an event the witness could not receipt is receipted when it
//! is submitted again.

use std::error::Error;
use std::fs;
use std::future::ready;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::{ActorRef, App, AppLifecycle};
use selo_actors::{EscrowEviction, EvictExpired, StoreFault, system_clock};
use selo_node::{
    EscrowSweepActor, EscrowSweepCounters, EscrowSweeperHandle, KmsCustodyProbe,
    KmsCustodyStanding, KmsHealthCheck, KmsHealthProbeActor, ReadinessGate, StartedReadiness,
};
use tempfile::TempDir;
use tokio::time::{sleep, timeout};

type Fallible<T> = Result<T, Box<dyn Error>>;

const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const QUIET_INTERVAL: Duration = Duration::from_secs(3_600);
const READY_PAYLOAD: &[u8] = br#"{"aid":"custody-watch","roles":"witness"}"#;

/// A key custody whose reachability the test switches.
#[derive(Clone, Debug)]
struct SwitchedCustody {
    up: Arc<AtomicBool>,
}

impl Service<KmsHealthCheck, StoreFault> for SwitchedCustody {
    type Runner = bool;

    fn prepare(&mut self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    fn run(
        up: bool,
        operation: KmsHealthCheck,
    ) -> impl Future<Output = Outcome<KmsHealthCheck, StoreFault>> + Send + 'static {
        ready(if up {
            Outcome::Completed(())
        } else {
            Outcome::Rejected {
                operation,
                reason: StoreFault::new(io::Error::other("key custody unreachable")),
            }
        })
    }
}

/// An escrow with nothing parked: every sweep completes and evicts nothing.
#[derive(Clone, Copy, Debug)]
struct EmptyEscrow;

impl Service<EvictExpired, StoreFault> for EmptyEscrow {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _escrow: Self,
        _operation: EvictExpired,
    ) -> impl Future<Output = Outcome<EvictExpired, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(EscrowEviction { evicted: 0 }))
    }
}

async fn within<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(STEP_TIMEOUT, Box::pin(work))
        .await
        .map_err(|elapsed| format!("timed out in {label}: {elapsed}").into())
}

async fn until_marker(label: &str, marker: &Path, present: bool) -> Fallible<()> {
    let deadline = Instant::now()
        .checked_add(STEP_TIMEOUT)
        .ok_or("step deadline overflows the clock")?;
    while marker.exists() != present {
        if Instant::now() >= deadline {
            return Err(format!(
                "{label}: marker present={} after {STEP_TIMEOUT:?}",
                !present
            )
            .into());
        }
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

async fn until_sweeps(
    label: &str,
    sweeper: &EscrowSweeperHandle<EmptyEscrow>,
    completed_sweeps: u64,
) -> Fallible<EscrowSweepCounters> {
    let deadline = Instant::now()
        .checked_add(STEP_TIMEOUT)
        .ok_or("step deadline overflows the clock")?;
    loop {
        let counters = within(label, sweeper.counters()).await??;
        if counters.completed_sweeps >= completed_sweeps || Instant::now() >= deadline {
            return Ok(counters);
        }
        sleep(POLL_INTERVAL).await;
    }
}

type WatchedProbe =
    KmsHealthProbeActor<KmsCustodyProbe<SwitchedCustody, EscrowSweeperHandle<EmptyEscrow>>>;

/// A custody watch over a switchable custody, with an escrow sweeper it wakes and the
/// readiness gate it drives.
struct Watched {
    app: AppLifecycle<()>,
    probe: ActorRef<WatchedProbe>,
    sweeper: EscrowSweeperHandle<EmptyEscrow>,
    up: Arc<AtomicBool>,
}

impl Watched {
    async fn start(readiness: ReadinessGate) -> Fallible<Self> {
        let up = Arc::new(AtomicBool::new(true));
        let custody = SwitchedCustody {
            up: Arc::clone(&up),
        };
        let app = App::new()
            .actor(
                EscrowSweepActor::periodic(system_clock, QUIET_INTERVAL, EmptyEscrow).supervise(),
            )
            .actor_with(move |ctx| {
                let probe = KmsCustodyProbe::new(custody)
                    .with_readiness(readiness)
                    .with_escrow_sweeper(EscrowSweeperHandle::new(
                        ctx.actor::<EscrowSweepActor<EmptyEscrow>, _>(),
                    ));
                KmsHealthProbeActor::starting(probe, KmsCustodyStanding::Healthy)
                    .on_timer(QUIET_INTERVAL)
                    .supervise()
            })
            .start()
            .await?;
        Ok(Self {
            probe: app.actor::<WatchedProbe, _>(),
            sweeper: EscrowSweeperHandle::new(app.actor::<EscrowSweepActor<EmptyEscrow>, _>()),
            app: app.into_lifecycle(),
            up,
        })
    }

    /// Switch the custody `up` or down and check it now.
    async fn switch_and_probe(&self, label: &str, up: bool) -> Fallible<KmsCustodyStanding> {
        self.up.store(up, Ordering::Release);
        within(label, self.probe.probe_now())
            .await?
            .map_err(Into::into)
    }

    async fn counters(&self, label: &str) -> Fallible<EscrowSweepCounters> {
        Ok(within(label, self.sweeper.counters()).await??)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_loss_pulls_the_marker_and_recovery_restores_it_and_wakes_the_escrow_sweep()
-> Fallible<()> {
    let folder = TempDir::new()?;
    let marker = folder.path().join("ready.json");
    let StartedReadiness {
        gate: readiness,
        host: readiness_host,
    } = ReadinessGate::start(Some(marker.clone())).await?;
    let watched = Watched::start(readiness.clone()).await?;

    readiness.announce(READY_PAYLOAD.to_vec()).await?;
    assert_eq!(fs::read(&marker)?, READY_PAYLOAD);

    // A healthy custody that stays healthy changes nothing and wakes no sweep.
    assert_eq!(
        watched
            .switch_and_probe("probe_while_healthy", true)
            .await?,
        KmsCustodyStanding::Healthy
    );
    assert_eq!(fs::read(&marker)?, READY_PAYLOAD);
    assert_eq!(
        watched.counters("counters_while_healthy").await?,
        EscrowSweepCounters::default()
    );

    // Healthy -> Degraded: the marker goes, and losing custody wakes no sweep.
    assert_eq!(
        watched
            .switch_and_probe("probe_while_unreachable", false)
            .await?,
        KmsCustodyStanding::Degraded
    );
    until_marker("marker_after_degrade", &marker, false).await?;
    assert_eq!(
        within("standing_after_degrade", watched.probe.standing(),).await??,
        KmsCustodyStanding::Degraded
    );
    assert_eq!(
        watched.counters("counters_after_degrade").await?,
        EscrowSweepCounters::default()
    );

    // Degraded -> Healthy: the marker returns with the announced payload, and the escrow
    // sweeper runs once without waiting out its hour-long interval.
    assert_eq!(
        watched
            .switch_and_probe("probe_after_recovery", true)
            .await?,
        KmsCustodyStanding::Healthy
    );
    until_marker("marker_after_recovery", &marker, true).await?;
    assert_eq!(fs::read(&marker)?, READY_PAYLOAD);
    assert_eq!(
        until_sweeps("counters_after_recovery", &watched.sweeper, 1).await?,
        EscrowSweepCounters {
            completed_sweeps: 1,
            evicted_events: 0,
            failed_sweeps: 0,
        }
    );

    retired_marker_never_returns(&watched, &readiness, &marker).await?;
    watched.app.shutdown().await?;
    readiness_host.stop().await?;
    Ok(())
}

/// Retiring the gate is final: a later recovery, though still reacted to, cannot bring the
/// marker back.
async fn retired_marker_never_returns(
    watched: &Watched,
    readiness: &ReadinessGate,
    marker: &Path,
) -> Fallible<()> {
    readiness.retire().await?;
    assert!(!marker.exists(), "a retired gate must remove the marker");
    assert_eq!(
        watched
            .switch_and_probe("probe_after_retire_down", false)
            .await?,
        KmsCustodyStanding::Degraded
    );
    assert_eq!(
        watched
            .switch_and_probe("probe_after_retire_up", true)
            .await?,
        KmsCustodyStanding::Healthy
    );
    assert_eq!(
        until_sweeps("counters_after_retire", &watched.sweeper, 2)
            .await?
            .completed_sweeps,
        2,
        "the post-retire recovery must still have been reacted to"
    );
    assert!(
        !marker.exists(),
        "a retired gate must never recreate the marker"
    );
    Ok(())
}

/// A check that fails leaves the custody's own fault to be read until a check completes.
#[tokio::test]
async fn the_fault_that_degraded_a_custody_is_kept_until_it_recovers() -> Fallible<()> {
    let up = Arc::new(AtomicBool::new(false));
    let custody = SwitchedCustody {
        up: Arc::clone(&up),
    };
    let watch =
        KmsHealthProbeActor::starting(KmsCustodyProbe::new(custody), KmsCustodyStanding::Healthy);

    assert_eq!(watch.probe_now().await, KmsCustodyStanding::Degraded);
    let kept = watch.latest_fault().ok_or("the fault was dropped")?;
    let cause = kept.source().ok_or("the fault names no cause")?;
    assert_eq!(cause.to_string(), "key custody unreachable");

    up.store(true, Ordering::Release);
    assert_eq!(watch.probe_now().await, KmsCustodyStanding::Healthy);
    assert!(watch.latest_fault().is_none());
    Ok(())
}
