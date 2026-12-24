//! The key event logs a Bombay application hosts, as the commit gate reaches them.

use std::convert::Infallible;
use std::error::Error;
use std::future::Future;

use bombay::durable::{
    Accepted, BackendSnapshots, Decision, Entities, EntityError, NoSnapshots, ReadWrite,
};
use bombay::ports::outbox::OutboxDraft;
use mnesis::Version;
use mnesis_store::SnapshotStore;
use mnesis_store::inbox::PolicyInbox;
use selo_core::ControllerAid;

use crate::cbor::KelCborCodec;
use crate::kel_entity::{KelAggregateState, KelEntity, KelRejection, SubmitKelEvent};
use crate::store_fault::StoreFault;

/// What a hosted key event log answers a submitted event with.
pub type KelDecision = Decision<KelAggregateState, KelRejection>;

/// Why a hosted key event log answered no read. Nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum KelReadFault {
    /// The log was running a command.
    #[error("the hosted key event log is busy")]
    Busy,
    /// The hosting did not run the read.
    #[error("the hosted key event log is unavailable")]
    Unavailable(#[source] StoreFault),
}

/// Why a hosted key event log answered a submitted event with no decision.
#[derive(Debug, thiserror::Error)]
pub enum KelDecisionFault {
    /// The log was running another command; this one did not run.
    #[error("the hosted key event log is busy")]
    Busy,
    /// The hosting stopped before it submitted any write.
    #[error("the hosted key event log did not run the decision")]
    NotRun(#[source] StoreFault),
    /// The hosting cannot establish that nothing was written.
    #[error("the hosted key event log cannot establish whether its write committed")]
    WriteUnresolved(#[source] StoreFault),
}

pub(super) mod sealed {
    /// Only the hostings this crate vouches for answer as hosted key event logs.
    pub trait Sealed {}
}

/// Read-only view of the key event logs one Bombay application hosts.
///
/// Implemented for both [`ReadOnlyEntities`](bombay::durable::ReadOnlyEntities) and
/// writable [`Entities`], so [`KelReadHandle`](super::KelReadHandle) can hold a
/// compile-time read-only handle that cannot commit, recover, or retire logs.
pub trait HostedKelLogReads: sealed::Sealed + Clone + Send + Sync + 'static {
    /// The committed log of `subject`.
    fn log_of(
        &self,
        subject: ControllerAid,
    ) -> impl Future<Output = Result<KelAggregateState, KelReadFault>> + Send;
}

/// The key event logs one Bombay application hosts with write authority.
///
/// A [`CommittedKelProof`](super::CommittedKelProof) is made from what these logs answer, so
/// the trait is sealed: only a Bombay hosting of [`KelEntity`] implements it, and no other
/// source of log state can stand behind a proof.
pub trait HostedKelLogs: HostedKelLogReads {
    /// Decide `submission` against the log of its subject, and commit what it decides.
    fn decide(
        &self,
        submission: SubmitKelEvent,
    ) -> impl Future<Output = Result<KelDecision, KelDecisionFault>> + Send;

    /// Decide `submission` and atomically persist `drafts` in the same `PolicyInbox` commit,
    /// automatically resolving [`EntityError::Uncertain`] via `recover_with_outbox`.
    fn decide_with_outbox(
        &self,
        submission: SubmitKelEvent,
        drafts: &[OutboxDraft],
    ) -> impl Future<Output = Result<KelDecision, KelDecisionFault>> + Send;
}

/// Why a Bombay hosting of key event logs on `Backend` returned no answer.
type HostingStop<Backend> = EntityError<Backend, KelEntity, KelCborCodec, Infallible>;

fn read_fault<Backend>(stop: HostingStop<Backend>) -> KelReadFault
where
    Backend: PolicyInbox + 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    match stop {
        EntityError::Busy => KelReadFault::Busy,
        unread => KelReadFault::Unavailable(StoreFault::new(unread)),
    }
}

/// Only a stop Bombay documents as preceding every write is reported as not run; any other
/// stop leaves the write unresolved, which costs the submitter one safe resubmission.
fn decision_fault<Backend>(stop: HostingStop<Backend>) -> KelDecisionFault
where
    Backend: PolicyInbox + 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    match stop {
        EntityError::Busy => KelDecisionFault::Busy,
        unwritten @ (EntityError::Allocation(_)
        | EntityError::Refused(_)
        | EntityError::ActivationIdsExhausted
        | EntityError::DispatchIdsExhausted
        | EntityError::Declined
        | EntityError::Interrupted(_)) => KelDecisionFault::NotRun(StoreFault::new(unwritten)),
        unresolved @ (EntityError::Uncertain { .. }
        | EntityError::UncertainDelivery { .. }
        | EntityError::WriterNotActive { .. }
        | EntityError::ReminderRefused(_)
        | EntityError::UncertainReminder { .. }
        | EntityError::ReceiptMismatch { .. }
        | EntityError::Duplicate(_)
        | EntityError::Issue(_)
        | EntityError::Advance(_)
        | EntityError::Store(_)
        | EntityError::StorePoisoned) => {
            KelDecisionFault::WriteUnresolved(StoreFault::new(unresolved))
        }
    }
}

/// Key event logs hosted without snapshots.
type ReplayedLogs<Backend, Access = ReadWrite> =
    Entities<KelEntity, Backend, KelCborCodec, Infallible, NoSnapshots, Access>;

/// Key event logs hosted with snapshots in the event store's own backend.
type SnapshottedLogs<Backend, Access = ReadWrite> =
    Entities<KelEntity, Backend, KelCborCodec, Infallible, BackendSnapshots, Access>;

impl<Backend: PolicyInbox + 'static, Access: 'static> sealed::Sealed
    for ReplayedLogs<Backend, Access>
{
}

impl<Backend, Access> HostedKelLogReads for ReplayedLogs<Backend, Access>
where
    Backend: PolicyInbox + Send + Sync + 'static,
    Access: 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    async fn log_of(&self, subject: ControllerAid) -> Result<KelAggregateState, KelReadFault> {
        self.get(subject).state().await.map_err(read_fault)
    }
}

impl<Backend> HostedKelLogs for ReplayedLogs<Backend, ReadWrite>
where
    Backend: PolicyInbox + Send + Sync + 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    async fn decide(&self, submission: SubmitKelEvent) -> Result<KelDecision, KelDecisionFault> {
        self.decide_with_outbox(submission, &[]).await
    }

    async fn decide_with_outbox(
        &self,
        submission: SubmitKelEvent,
        drafts: &[OutboxDraft],
    ) -> Result<KelDecision, KelDecisionFault> {
        let entity = self.get(submission.subject.clone());
        let outcome = if drafts.is_empty() {
            entity.handle(submission).await
        } else {
            entity.handle_with_outbox(submission, drafts).await
        };
        match outcome {
            Ok(decision) => Ok(decision),
            Err(EntityError::Uncertain { command, cause }) => {
                if let Ok(Some(recorded)) = entity.recover_with_outbox(command, &[], drafts).await
                    && let Ok(state) = entity.state().await
                {
                    return Ok(match recorded.accepted {
                        Accepted::Changed(()) => Decision::Changed(state),
                        Accepted::NoOp(()) => Decision::NoOp(state),
                    });
                }
                Err(decision_fault(EntityError::Uncertain { command, cause }))
            }
            Err(stop) => Err(decision_fault(stop)),
        }
    }
}

impl<Backend, Access> sealed::Sealed for SnapshottedLogs<Backend, Access>
where
    Backend: PolicyInbox + SnapshotStore<Vec<u8>, Version> + Send + Sync + 'static,
    Access: 'static,
{
}

impl<Backend, Access> HostedKelLogReads for SnapshottedLogs<Backend, Access>
where
    Backend: PolicyInbox + SnapshotStore<Vec<u8>, Version> + Send + Sync + 'static,
    Access: 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    async fn log_of(&self, subject: ControllerAid) -> Result<KelAggregateState, KelReadFault> {
        self.get(subject).state().await.map_err(read_fault)
    }
}

impl<Backend> HostedKelLogs for SnapshottedLogs<Backend, ReadWrite>
where
    Backend: PolicyInbox + SnapshotStore<Vec<u8>, Version> + Send + Sync + 'static,
    HostingStop<Backend>: Error + Send + Sync,
{
    async fn decide(&self, submission: SubmitKelEvent) -> Result<KelDecision, KelDecisionFault> {
        self.decide_with_outbox(submission, &[]).await
    }

    async fn decide_with_outbox(
        &self,
        submission: SubmitKelEvent,
        drafts: &[OutboxDraft],
    ) -> Result<KelDecision, KelDecisionFault> {
        let entity = self.get(submission.subject.clone());
        let outcome = if drafts.is_empty() {
            entity.handle(submission).await
        } else {
            entity.handle_with_outbox(submission, drafts).await
        };
        match outcome {
            Ok(decision) => Ok(decision),
            Err(EntityError::Uncertain { command, cause }) => {
                if let Ok(Some(recorded)) = entity.recover_with_outbox(command, &[], drafts).await
                    && let Ok(state) = entity.state().await
                {
                    return Ok(match recorded.accepted {
                        Accepted::Changed(()) => Decision::Changed(state),
                        Accepted::NoOp(()) => Decision::NoOp(state),
                    });
                }
                Err(decision_fault(EntityError::Uncertain { command, cause }))
            }
            Err(stop) => Err(decision_fault(stop)),
        }
    }
}

#[cfg(test)]
mod tests {
    use bombay::durable::EntityError;
    use bombay::entity::Refusal;
    use mnesis_inmemory::InMemoryStore;

    use super::{HostingStop, KelDecisionFault, KelReadFault, decision_fault, read_fault};

    type Stop = HostingStop<InMemoryStore>;

    /// Whether the hosting stop behind the storage fault behind `fault` is the `expected` one.
    fn caused_by(fault: &dyn std::error::Error, expected: fn(&Stop) -> bool) -> bool {
        fault
            .source()
            .and_then(std::error::Error::source)
            .and_then(|cause| cause.downcast_ref::<Stop>())
            .is_some_and(expected)
    }

    #[test]
    fn busy_entity_is_a_busy_log_for_reads_and_decisions() {
        let read = read_fault::<InMemoryStore>(EntityError::Busy);
        let decision = decision_fault::<InMemoryStore>(EntityError::Busy);

        assert!(matches!(read, KelReadFault::Busy), "answered {read:?}");
        assert!(
            matches!(decision, KelDecisionFault::Busy),
            "answered {decision:?}"
        );
    }

    #[test]
    fn stop_that_precedes_every_write_is_a_decision_that_did_not_run() {
        let stops: [Stop; 5] = [
            EntityError::Refused(Refusal::Shutdown),
            EntityError::Refused(Refusal::Draining),
            EntityError::ActivationIdsExhausted,
            EntityError::DispatchIdsExhausted,
            EntityError::Declined,
        ];

        let faults = stops.map(decision_fault::<InMemoryStore>);

        assert!(
            faults
                .iter()
                .all(|fault| matches!(fault, KelDecisionFault::NotRun(_))),
            "answered {faults:?}"
        );
        assert!(
            faults
                .first()
                .is_some_and(|shutdown| caused_by(shutdown, |stop| {
                    matches!(stop, EntityError::Refused(Refusal::Shutdown))
                })),
            "the stop is the fault's cause, and the faults are {faults:?}"
        );
    }

    #[test]
    fn stop_that_may_follow_a_write_leaves_the_write_unresolved() {
        let fault = decision_fault::<InMemoryStore>(EntityError::StorePoisoned);

        assert!(
            matches!(fault, KelDecisionFault::WriteUnresolved(_))
                && caused_by(&fault, |stop| matches!(stop, EntityError::StorePoisoned)),
            "answered {fault:?}"
        );
    }

    #[test]
    fn read_stopped_for_any_other_reason_is_an_unavailable_log() {
        let fault = read_fault::<InMemoryStore>(EntityError::StorePoisoned);

        assert!(
            matches!(fault, KelReadFault::Unavailable(_))
                && caused_by(&fault, |stop| matches!(stop, EntityError::StorePoisoned)),
            "answered {fault:?}"
        );
    }
}
