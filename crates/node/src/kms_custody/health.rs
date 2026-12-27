//! The actor that watches whether the node's key custody can sign.
//!
//! It checks on a timer and whenever asked, one check at a time. When the standing changes it
//! reports the change with the fault behind it, and has its probe act on the change
//! ([`KmsStandingChanged`]), asking again after each later check until it is carried out.

use std::sync::Arc;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use bombay::prelude::{Answer, MethodCalls, PeriodicActor};
use selo_actors::StoreFault;
use tokio::sync::watch;

use crate::instruments;

/// Whether the node's key custody can sign.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KmsCustodyStanding {
    /// The last check found the key able to sign.
    Healthy,
    /// The last check failed, or none has completed.
    Degraded,
}

/// Check that a key custody can sign right now. Completing means that it can.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KmsHealthCheck;

impl OwnedItem for KmsHealthCheck {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Act on a change of the custody's standing. Completing means its consequences are carried
/// out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KmsStandingChanged {
    /// The standing the custody changed to.
    pub standing: KmsCustodyStanding,
}

impl OwnedItem for KmsStandingChanged {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// What the latest check found, and the latest standing whose consequences are carried out.
#[derive(Clone, Debug)]
struct CustodyRecord {
    found: KmsCustodyStanding,
    applied: KmsCustodyStanding,
    /// Why the latest check failed, if it did.
    fault: Option<Arc<StoreFault>>,
}

/// Watches whether the node's key custody can sign, as `Probe` checks it and reacts to it.
///
/// A check runs on a clone of the actor, so the record of what it found is shared by every
/// clone. Checks run one at a time, so the record has one writer; and it outlives a restart,
/// which therefore repeats no reaction already carried out.
#[derive(Clone, Debug)]
pub struct KmsHealthProbeActor<Probe> {
    probe: Probe,
    record: watch::Sender<CustodyRecord>,
}

#[bombay::actor]
impl<Probe> KmsHealthProbeActor<Probe>
where
    Probe: Service<KmsHealthCheck, StoreFault>
        + Service<KmsStandingChanged, StoreFault>
        + Clone
        + Sync
        + 'static,
{
    /// Check now, after any check already running, and answer once any change of standing has
    /// been acted on. An action that failed is tried again after the next check.
    pub async fn probe_now(&self) -> KmsCustodyStanding {
        let fault = self.check().await.err().map(Arc::new);
        let found = match &fault {
            None => KmsCustodyStanding::Healthy,
            Some(_) => KmsCustodyStanding::Degraded,
        };
        let CustodyRecord {
            found: before,
            applied,
            ..
        } = self.record.borrow().clone();
        if before != found {
            instruments::custody_standing_changed(found, fault.as_deref());
        }
        self.record.send_modify(|record| {
            record.found = found;
            record.fault = fault;
        });
        if applied != found && self.react(found).await.is_ok() {
            self.record.send_modify(|record| record.applied = found);
        }
        found
    }

    /// The standing the latest check found.
    #[must_use]
    pub fn standing(&self) -> KmsCustodyStanding {
        self.record.borrow().found
    }
}

impl<Probe> KmsHealthProbeActor<Probe>
where
    Probe: Service<KmsHealthCheck, StoreFault>
        + Service<KmsStandingChanged, StoreFault>
        + Clone
        + Sync
        + 'static,
{
    /// A watch that has checked nothing yet, and so takes the custody to be
    /// [`KmsCustodyStanding::Degraded`] until a check completes.
    #[must_use]
    pub fn new(probe: Probe) -> Self {
        Self::starting(probe, KmsCustodyStanding::Degraded)
    }

    /// A watch whose custody was last found `standing`, with that standing's consequences
    /// already carried out.
    #[must_use]
    pub fn starting(probe: Probe, standing: KmsCustodyStanding) -> Self {
        Self {
            probe,
            record: watch::Sender::new(CustodyRecord {
                found: standing,
                applied: standing,
                fault: None,
            }),
        }
    }

    /// This watch on a timer that fires every `interval`.
    #[must_use]
    pub fn on_timer(self, interval: Duration) -> PeriodicActor<Self> {
        self.every(interval, Self::tick)
    }

    fn tick(&mut self) -> Answer {
        let prober = self.clone();
        Answer::effect(async move {
            let _standing = prober.probe_now().await;
        })
    }

    /// Why the latest check failed, or `None` if it did not.
    #[must_use]
    pub fn latest_fault(&self) -> Option<Arc<StoreFault>> {
        self.record.borrow().fault.clone()
    }

    async fn check(&self) -> Result<(), StoreFault> {
        let runner = Service::<KmsHealthCheck, StoreFault>::prepare(&mut self.probe.clone());
        match <Probe as Service<KmsHealthCheck, StoreFault>>::run(runner, KmsHealthCheck).await {
            Outcome::Completed(()) => Ok(()),
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => Err(reason),
        }
    }

    /// Have the probe act on the change to `standing`.
    async fn react(&self, standing: KmsCustodyStanding) -> Result<(), StoreFault> {
        let change = KmsStandingChanged { standing };
        let runner = Service::<KmsStandingChanged, StoreFault>::prepare(&mut self.probe.clone());
        match <Probe as Service<KmsStandingChanged, StoreFault>>::run(runner, change).await {
            Outcome::Completed(()) => Ok(()),
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => Err(reason),
        }
    }
}
