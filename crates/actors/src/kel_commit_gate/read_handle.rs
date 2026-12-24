//! Reading the hosted key event logs without the right to commit to them.

use std::convert::Infallible;
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use selo_core::{ControllerAid, EventSaid, InfraNodeAid};

use super::hosted_logs::{HostedKelLogReads, KelReadFault};
use super::proof::CommittedKelProof;
use crate::kel_entity::KelAggregateState;
use crate::receipt_store::ReceiptCoordinate;
use crate::store_fault::StoreFault;

/// Read the committed key event log of one identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadKelLog {
    /// The identifier whose log is read.
    pub subject: ControllerAid,
}

impl OwnedItem for ReadKelLog {
    type Accepted = KelAggregateState;
    type Rejection = KelReadFault;
    type Prerequisite = Never;
}

/// Prove that the hosted log of an identifier holds one event at its position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProveCommittedEvent {
    /// The event to prove committed.
    pub coordinate: ReceiptCoordinate,
}

/// Why no proof was made for an event.
#[derive(Debug, thiserror::Error)]
pub enum KelProofRefusal {
    /// The hosted log failed to replay, so it proves nothing.
    #[error("the hosted key event log failed to replay")]
    LogCorrupted,
    /// The hosting answered with the log of an identifier other than the one asked for.
    #[error("the hosting answered with the log of another identifier")]
    LogOfAnotherIdentifier,
    /// The hosted log does not hold the event at its sequence number.
    #[error("the event is not committed at its sequence number")]
    NotCommitted {
        /// SAID of the event the log holds at that sequence number, when it holds one.
        recorded: Option<EventSaid>,
    },
    /// The log was running a command.
    #[error("the hosted key event log is busy")]
    Busy,
    /// The hosting did not run the read.
    #[error("the hosted key event log is unavailable")]
    Unavailable(#[source] StoreFault),
}

impl From<KelReadFault> for KelProofRefusal {
    fn from(fault: KelReadFault) -> Self {
        match fault {
            KelReadFault::Busy => Self::Busy,
            KelReadFault::Unavailable(cause) => Self::Unavailable(cause),
        }
    }
}

impl OwnedItem for ProveCommittedEvent {
    type Accepted = CommittedKelProof;
    type Rejection = KelProofRefusal;
    type Prerequisite = Never;
}

/// The hosted key event logs of one witness, for reading.
///
/// A holder reads a log and proves what it holds, and commits nothing: only a
/// [`KelCommitGate`](super::KelCommitGate) submits events. A read is never uncertain,
/// because it writes nothing.
#[derive(Clone, Debug)]
pub struct KelReadHandle<Logs> {
    logs: Logs,
    witness: Arc<InfraNodeAid>,
}

impl<Logs: HostedKelLogReads> KelReadHandle<Logs> {
    /// Read `logs` for the receipts of `witness`.
    pub fn new(logs: Logs, witness: InfraNodeAid) -> Self {
        Self {
            logs,
            witness: Arc::new(witness),
        }
    }

    /// The witness whose receipts the proofs of this handle are for.
    pub(super) fn witness(&self) -> &InfraNodeAid {
        &self.witness
    }

    /// The hosted logs this handle reads.
    pub(super) const fn logs(&self) -> &Logs {
        &self.logs
    }

    /// Prove from `log`, the hosted log of the identifier `asked` names, that it holds the
    /// event `asked` names.
    pub(super) fn proof_from(
        &self,
        log: &KelAggregateState,
        asked: &ReceiptCoordinate,
    ) -> Result<CommittedKelProof, KelProofRefusal> {
        CommittedKelProof::of(log, asked, &self.witness)
    }

    async fn prove(&self, asked: &ReceiptCoordinate) -> Result<CommittedKelProof, KelProofRefusal> {
        let log = self.logs.log_of(asked.subject.clone()).await?;
        self.proof_from(&log, asked)
    }
}

impl<Logs: HostedKelLogReads> Service<ReadKelLog, Infallible> for KelReadHandle<Logs> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(reader: Self, operation: ReadKelLog) -> Outcome<ReadKelLog, Infallible> {
        match reader.logs.log_of(operation.subject.clone()).await {
            Ok(log) => Outcome::Completed(log),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}

impl<Logs: HostedKelLogReads> Service<ProveCommittedEvent, Infallible> for KelReadHandle<Logs> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        reader: Self,
        operation: ProveCommittedEvent,
    ) -> Outcome<ProveCommittedEvent, Infallible> {
        match reader.prove(&operation.coordinate).await {
            Ok(proof) => Outcome::Completed(proof),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}
