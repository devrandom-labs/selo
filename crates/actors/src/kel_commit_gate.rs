//! The one way a witness commits a key event, and the proof it gets back.
//!
//! A witness must never sign a receipt for an event its log does not durably hold. The gate
//! makes that a matter of types: committing an event answers with a [`CommittedKelProof`],
//! and a proof is made only from a hosted log that answered holding the event.
//!
//! A delegated event is decided on what the witness's own hosted log of the delegator holds
//! when the event is submitted. The two logs are separate streams, so the read of one and the
//! write of the other share no transaction: a delegator event committed after the read is
//! seen by the next submission.

pub(crate) mod hosted_logs;
mod proof;
mod read_handle;
#[cfg(test)]
mod tests;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use bombay::durable::Decision;
use keri::Rejection;
use keri_events::KeriEvent;
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, InfraNodeAid, PreVerifiedEvent};

pub use self::hosted_logs::{
    HostedKelLogReads, HostedKelLogs, KelDecision, KelDecisionFault, KelReadFault,
};
pub use self::proof::CommittedKelProof;
pub use self::read_handle::{KelProofRefusal, KelReadHandle, ProveCommittedEvent, ReadKelLog};
use crate::kel_entity::{
    DelegationAnchor, KelAggregateState, KelEventLimit, KelRejection, SubmitKelEvent,
    WitnessAdmissionPolicy, parse_key_event,
};
use crate::receipt_store::ReceiptCoordinate;
use crate::store_fault::StoreFault;

/// Commit one signed key event to this witness's log of `subject`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitKelEvent {
    /// The identifier whose log decides the event.
    pub subject: ControllerAid,
    /// The event with its controller signatures and any witness receipts.
    pub frame: CesrFrame,
}

impl OwnedItem for CommitKelEvent {
    type Accepted = CommittedKelProof;
    type Rejection = KelCommitRefusal;
    type Prerequisite = Never;
}

/// Why an event was not committed. Nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum KelCommitRefusal {
    /// The log of the event's identifier decided against it.
    #[error("the key event log decided against the event")]
    Rejected(#[source] KelRejection),
    /// The log holds the event back: it may commit once missing evidence arrives.
    #[error("the event waits on {cause:?}, which a commit of {released_by} may resolve")]
    AwaitingEvidence {
        /// What the event waits on.
        cause: EscrowCause,
        /// The identifier whose next commit may bring the evidence.
        released_by: ControllerAid,
        /// The validation failure the evidence would cure.
        #[source]
        awaited: Rejection,
    },
    /// The witness's log of the event's delegator cannot be read for the delegator's seal.
    #[error("the delegator's key event log cannot be read for its seal")]
    DelegatorLog(#[source] KelRejection),
    /// A log the commit needs was running another command.
    #[error("the hosted key event log is busy")]
    Busy,
    /// The hosting did not run the commit.
    #[error("the hosted key event log is unavailable")]
    Unavailable(#[source] StoreFault),
}

/// Why the gate cannot say whether an event is committed. Submitting the event again is
/// safe: an event the log already holds is proved without being decided again.
#[derive(Debug, thiserror::Error)]
pub enum KelCommitUncertainty {
    /// The hosting cannot establish whether its write committed.
    #[error("the hosted key event log cannot establish whether its write committed")]
    WriteUnresolved(#[source] StoreFault),
    /// The log answered that it holds the event, and the state it answered with does not.
    #[error("the key event log answered a commit its state does not hold")]
    CommitNotObserved(#[source] KelProofRefusal),
}

/// Why a commit settled without a proof.
enum Unsettled {
    Refused(KelCommitRefusal),
    Uncertain(KelCommitUncertainty),
}

impl From<KelReadFault> for Unsettled {
    fn from(fault: KelReadFault) -> Self {
        Self::Refused(match fault {
            KelReadFault::Busy => KelCommitRefusal::Busy,
            KelReadFault::Unavailable(cause) => KelCommitRefusal::Unavailable(cause),
        })
    }
}

impl From<KelDecisionFault> for Unsettled {
    fn from(fault: KelDecisionFault) -> Self {
        match fault {
            KelDecisionFault::Busy => Self::Refused(KelCommitRefusal::Busy),
            KelDecisionFault::NotRun(cause) => Self::Refused(KelCommitRefusal::Unavailable(cause)),
            KelDecisionFault::WriteUnresolved(cause) => {
                Self::Uncertain(KelCommitUncertainty::WriteUnresolved(cause))
            }
        }
    }
}

/// Whether `event` commits only with its delegator's approval.
fn awaits_delegator(event: &PreVerifiedEvent) -> bool {
    matches!(
        event.frame().event(),
        KeriEvent::DelegatedInception(_) | KeriEvent::DelegatedRotation(_)
    )
}

/// What the log's `rejection` of `event` means for whoever submitted it.
///
/// An event held for evidence names the identifier whose next commit may bring it: the
/// delegator for a seal, and otherwise the event's own identifier.
fn refusal_of(rejection: KelRejection, event: &PreVerifiedEvent) -> KelCommitRefusal {
    match rejection {
        KelRejection::AwaitingEvidence { cause, awaited } => {
            let delegator = event
                .delegator()
                .filter(|_named| cause == EscrowCause::UnanchoredDelegation);
            KelCommitRefusal::AwaitingEvidence {
                cause,
                released_by: delegator.unwrap_or_else(|| event.subject()).clone(),
                awaited,
            }
        }
        decided => KelCommitRefusal::Rejected(decided),
    }
}

/// The witness a gate commits for, and which events that witness commits.
#[derive(Clone, Debug)]
pub struct WitnessCommitTerms {
    /// The witness keeping the logs.
    pub witness: InfraNodeAid,
    /// Which valid events the witness commits.
    pub admission: WitnessAdmissionPolicy,
    /// Most events the witness keeps for one identifier.
    pub event_limit: KelEventLimit,
}

/// The one way a witness commits a key event to the logs it hosts.
#[derive(Clone, Debug)]
pub struct KelCommitGate<Logs> {
    reader: KelReadHandle<Logs>,
    admission: WitnessAdmissionPolicy,
    event_limit: KelEventLimit,
}

impl<Logs: HostedKelLogs> KelCommitGate<Logs> {
    /// Commit to `logs` on the terms of one witness.
    pub fn new(logs: Logs, terms: WitnessCommitTerms) -> Self {
        Self {
            reader: KelReadHandle::new(logs, terms.witness),
            admission: terms.admission,
            event_limit: terms.event_limit,
        }
    }

    /// A handle that reads the same logs for the same witness and commits nothing.
    #[must_use]
    pub fn reader(&self) -> KelReadHandle<Logs> {
        self.reader.clone()
    }

    /// Prove the event of `operation` committed, deciding it only when its log does not
    /// already hold it: a resubmitted event costs a read and no write.
    #[expect(
        clippy::result_large_err,
        reason = "the proof returned on success is larger than the refusal, so boxing the \
                  refusal would allocate without shrinking the result"
    )]
    async fn settle(&self, operation: &CommitKelEvent) -> Result<CommittedKelProof, Unsettled> {
        let logs = self.reader.logs();
        let log = logs.log_of(operation.subject.clone()).await?;
        let event = log
            .submitted_event(&operation.subject, &operation.frame)
            .map_err(|rejection| Unsettled::Refused(KelCommitRefusal::Rejected(rejection)))?;
        let asked = ReceiptCoordinate {
            subject: operation.subject.clone(),
            sn: event.sn(),
            event_said: event.event_said().clone(),
        };
        if let Ok(held) = self.reader.proof_from(&log, &asked) {
            return Ok(held);
        }
        let submission = SubmitKelEvent {
            subject: operation.subject.clone(),
            frame: operation.frame.clone(),
            witness: self.reader.witness().clone(),
            admission: self.admission,
            event_limit: self.event_limit,
            delegation_anchor: self.delegation_anchor(&log, &event).await?,
        };
        match logs.decide(submission).await? {
            Decision::Changed(decided) | Decision::NoOp(decided) => {
                self.reader.proof_from(&decided, &asked).map_err(|unheld| {
                    Unsettled::Uncertain(KelCommitUncertainty::CommitNotObserved(unheld))
                })
            }
            Decision::Rejected(rejection) => Err(Unsettled::Refused(refusal_of(rejection, &event))),
        }
    }

    /// What this witness's hosted log of the delegator of `event` holds for it.
    #[expect(
        clippy::result_large_err,
        reason = "the anchor returned on success is larger than the refusal, so boxing the \
                  refusal would allocate without shrinking the result"
    )]
    async fn delegation_anchor(
        &self,
        subject_log: &KelAggregateState,
        event: &PreVerifiedEvent,
    ) -> Result<Option<DelegationAnchor>, Unsettled> {
        let Some(delegator) = event.delegator().filter(|_named| awaits_delegator(event)) else {
            return Ok(None);
        };
        let incumbent = subject_log
            .record_at(event.sn())
            .and_then(|recorded| parse_key_event(&recorded.frame).ok());
        self.reader
            .logs()
            .log_of(delegator.clone())
            .await?
            .anchor_for_contest(
                event,
                incumbent.as_ref().map(keri_codec::ParsedCesrFrame::event),
            )
            .map_err(|unreadable| Unsettled::Refused(KelCommitRefusal::DelegatorLog(unreadable)))
    }
}

impl<Logs: HostedKelLogs> Service<CommitKelEvent, KelCommitUncertainty> for KelCommitGate<Logs> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        gate: Self,
        operation: CommitKelEvent,
    ) -> Outcome<CommitKelEvent, KelCommitUncertainty> {
        match gate.settle(&operation).await {
            Ok(proof) => Outcome::Completed(proof),
            Err(Unsettled::Refused(reason)) => Outcome::Rejected { operation, reason },
            Err(Unsettled::Uncertain(reason)) => Outcome::Uncertain { operation, reason },
        }
    }
}
