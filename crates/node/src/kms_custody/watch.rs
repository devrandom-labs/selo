//! What a witness node does about its key custody's standing: the probe
//! [`KmsHealthProbeActor`] runs, and the watch every hosted witness keeps.
//!
//! An event committed while the custody could not sign holds its place in the log without a
//! receipt. Its receipt is signed when the event is submitted again: the commit gate
//! ([`selo_actors::KelCommitGate`]) finds it committed, commits nothing, and proves it again.
//! Recovery itself submits nothing; it restores readiness, so that submitters come back, and
//! sweeps the escrow, which evicts the entries that outlived their time to live meanwhile.

use std::future::{Future, ready};
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::{LocalCallError, PeriodicActor};
use selo_actors::StoreFault;

#[cfg(feature = "gcp-kms")]
use super::gcp::GcpKmsRawCustody;
use super::health::{KmsCustodyStanding, KmsHealthCheck, KmsHealthProbeActor, KmsStandingChanged};
use super::uds::UdsKmsRawCustody;
use crate::readiness::{ReadinessError, ReadinessGate};
use crate::witness::{EscrowSweeperHandle, SweptEscrow};

/// Default time between two checks that the witness key custody can sign.
pub const DEFAULT_CUSTODY_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Where a hosted witness's signing key is, as its custody watch checks it.
#[derive(Clone, Debug)]
pub enum WitnessKeyCustody {
    /// In the node's memory, which can always sign.
    InMemory,
    /// Behind the `selo-kms-pkcs11` sidecar.
    UdsKms(UdsKmsRawCustody),
    /// In Google Cloud KMS.
    #[cfg(feature = "gcp-kms")]
    GcpKms(GcpKmsRawCustody),
}

impl Service<KmsHealthCheck, StoreFault> for WitnessKeyCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(custody: Self, operation: KmsHealthCheck) -> Outcome<KmsHealthCheck, StoreFault> {
        match custody {
            Self::InMemory => Outcome::Completed(()),
            Self::UdsKms(mut uds) => {
                let runner = Service::<KmsHealthCheck, StoreFault>::prepare(&mut uds);
                <UdsKmsRawCustody as Service<KmsHealthCheck, StoreFault>>::run(runner, operation)
                    .await
            }
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(mut gcp) => {
                let runner = Service::<KmsHealthCheck, StoreFault>::prepare(&mut gcp);
                <GcpKmsRawCustody as Service<KmsHealthCheck, StoreFault>>::run(runner, operation)
                    .await
            }
        }
    }
}

/// The custody watch of one hosted witness: how often its key custody is checked, and the
/// readiness marker that is hidden while the custody cannot sign.
///
/// The custody is taken to be able to sign when the witness starts, as a remote custody is
/// verified when it is opened.
#[derive(Clone, Debug)]
pub struct CustodyWatch {
    /// The custody to check.
    pub custody: WitnessKeyCustody,
    /// Time between two checks.
    pub interval: Duration,
    /// The node's readiness marker, if it keeps one.
    pub readiness: Option<ReadinessGate>,
}

impl CustodyWatch {
    /// The watch of a witness whose key is in memory and whose node keeps no readiness marker.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            custody: WitnessKeyCustody::InMemory,
            interval: DEFAULT_CUSTODY_PROBE_INTERVAL,
            readiness: None,
        }
    }

    /// The probe actor of this watch, having `sweeper` evict expired escrow entries when the
    /// custody recovers, as an application registers it.
    pub(crate) fn probe<Escrow: SweptEscrow>(
        self,
        sweeper: EscrowSweeperHandle<Escrow>,
    ) -> PeriodicActor<HostedCustodyWatch<Escrow>> {
        let probe = KmsCustodyProbe {
            custody: self.custody,
            readiness: self.readiness,
            waker: sweeper,
        };
        KmsHealthProbeActor::starting(probe, KmsCustodyStanding::Healthy).on_timer(self.interval)
    }
}

/// The custody watch of a hosted witness, waking the sweeper of its `Escrow`.
pub(crate) type HostedCustodyWatch<Escrow> =
    KmsHealthProbeActor<KmsCustodyProbe<WitnessKeyCustody, EscrowSweeperHandle<Escrow>>>;

/// What a recovered custody wakes.
pub trait RecoveryWaker: Clone + Send + Sync + 'static {
    /// Wake it, and resolve once the woken work is done.
    fn wake(&self) -> impl Future<Output = Result<(), LocalCallError>> + Send;
}

/// Wakes nothing.
#[derive(Clone, Copy, Debug)]
pub struct NothingWaiting;

impl RecoveryWaker for NothingWaiting {
    fn wake(&self) -> impl Future<Output = Result<(), LocalCallError>> + Send {
        ready(Ok(()))
    }
}

impl<Escrow: SweptEscrow> RecoveryWaker for EscrowSweeperHandle<Escrow> {
    async fn wake(&self) -> Result<(), LocalCallError> {
        self.sweep_now().await.map(drop)
    }
}

/// The probe of [`KmsHealthProbeActor`]: checks `Custody`, and when its standing changes
/// hides or restores the readiness marker and, on recovery, wakes `Waker` at once.
#[derive(Clone, Debug)]
pub struct KmsCustodyProbe<Custody, Waker = NothingWaiting> {
    custody: Custody,
    readiness: Option<ReadinessGate>,
    waker: Waker,
}

impl<Custody> KmsCustodyProbe<Custody> {
    /// Check `custody`, keeping no readiness marker and waking nothing.
    #[must_use]
    pub const fn new(custody: Custody) -> Self {
        Self {
            custody,
            readiness: None,
            waker: NothingWaiting,
        }
    }

    /// Have `escrow` evict its expired entries as soon as the custody recovers.
    #[must_use]
    pub fn with_escrow_sweeper<Escrow: SweptEscrow>(
        self,
        escrow: EscrowSweeperHandle<Escrow>,
    ) -> KmsCustodyProbe<Custody, EscrowSweeperHandle<Escrow>> {
        KmsCustodyProbe {
            custody: self.custody,
            readiness: self.readiness,
            waker: escrow,
        }
    }
}

impl<Custody, Waker> KmsCustodyProbe<Custody, Waker> {
    /// Hide `readiness` while the custody cannot sign.
    #[must_use]
    pub fn with_readiness(self, readiness: ReadinessGate) -> Self {
        Self {
            readiness: Some(readiness),
            ..self
        }
    }
}

impl<Custody, Waker> Service<KmsHealthCheck, StoreFault> for KmsCustodyProbe<Custody, Waker>
where
    Custody: Service<KmsHealthCheck, StoreFault>,
    Waker: RecoveryWaker,
{
    type Runner = Custody::Runner;

    fn prepare(&mut self) -> Custody::Runner {
        self.custody.prepare()
    }

    fn run(
        runner: Custody::Runner,
        operation: KmsHealthCheck,
    ) -> impl Future<Output = Outcome<KmsHealthCheck, StoreFault>> + Send + 'static {
        Custody::run(runner, operation)
    }
}

/// What carrying out one change of standing needs.
#[derive(Debug)]
pub struct StandingReaction<Waker> {
    readiness: Option<ReadinessGate>,
    waker: Waker,
}

impl<Custody, Waker> Service<KmsStandingChanged, StoreFault> for KmsCustodyProbe<Custody, Waker>
where
    Custody: Send + 'static,
    Waker: RecoveryWaker,
{
    type Runner = StandingReaction<Waker>;

    fn prepare(&mut self) -> StandingReaction<Waker> {
        StandingReaction {
            readiness: self.readiness.clone(),
            waker: self.waker.clone(),
        }
    }

    async fn run(
        reaction: StandingReaction<Waker>,
        operation: KmsStandingChanged,
    ) -> Outcome<KmsStandingChanged, StoreFault> {
        let marked = match reaction.readiness {
            Some(readiness) => readiness.custody(operation.standing).await,
            None => Ok(()),
        };
        match marked {
            Ok(()) => {}
            Err(ReadinessError::Marker(fault)) => {
                return Outcome::Rejected {
                    operation,
                    reason: StoreFault::new(fault),
                };
            }
            Err(ReadinessError::Stopped(stopped)) => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(stopped),
                };
            }
        }
        match operation.standing {
            KmsCustodyStanding::Degraded => Outcome::Completed(()),
            KmsCustodyStanding::Healthy => match reaction.waker.wake().await {
                Ok(()) => Outcome::Completed(()),
                Err(stopped) => Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(stopped),
                },
            },
        }
    }
}
