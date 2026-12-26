//! What a registrar asks its revocation sink to do with a device withdrawal, and what the
//! sink reports back.

use std::future::{Future, ready};

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use selo_core::{ControllerAid, DeviceNodeAid};

use crate::store_fault::StoreFault;

/// Persist and enforce a root-signed `/end/role/cut` withdrawal of `device` by `controller`
/// (`R2-H3`, `R2-M1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordDeviceWithdrawal {
    /// Root controller that signed the `/end/role/cut` reply.
    pub controller: ControllerAid,
    /// Device endpoint named in the cut reply.
    pub device: DeviceNodeAid,
}

impl OwnedItem for RecordDeviceWithdrawal {
    type Accepted = WithdrawalEnforcement;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// What a revocation sink did with a [`RecordDeviceWithdrawal`].
///
/// Only a [`Withdrawn`](Self::Withdrawn) device is announced as cut: the other outcomes
/// withdrew nothing the registrar can vouch for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WithdrawalEnforcement {
    /// The device is the controller's, and it is withdrawn.
    Withdrawn,
    /// The device is another controller's; nothing was withdrawn.
    ForeignDevice,
    /// The sink could not tell whose the device is (it is not known yet, or the sink enforces
    /// nothing), so nothing is withdrawn yet.
    Unverified,
}

/// Default no-op revocation sink for local/non-meshed registrars without a mesh directory.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoOpRevocationSink;

impl Service<RecordDeviceWithdrawal, StoreFault> for NoOpRevocationSink {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _sink: Self,
        _operation: RecordDeviceWithdrawal,
    ) -> impl Future<Output = Outcome<RecordDeviceWithdrawal, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(WithdrawalEnforcement::Unverified))
    }
}
