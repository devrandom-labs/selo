//! The gate and the read handle against hostings that stall, stop, or answer what they do
//! not hold. The hosting trait is sealed, so these scripted hostings exist only here.

#[path = "../../tests/kel_fixtures/mod.rs"]
mod kel_fixtures;

use std::convert::Infallible;
use std::error::Error;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::Decision;
use bombay::ports::outbox::OutboxDraft;
use keri_codec::SerializedEvent;
use mnesis::{AggregateState, Handle};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};

use self::kel_fixtures::{
    WitnessKey, WitnessSet, WitnessedLog, committed_record, controller_key, delegated_inception,
    digest_seal, event_seal, inception, interaction, signed_frame, subject_of, witness_key,
};
use super::hosted_logs::sealed::Sealed;
use super::{
    CommitKelEvent, CommittedKelProof, HostedKelLogReads, HostedKelLogs, KelCommitGate,
    KelCommitRefusal, KelCommitUncertainty, KelDecision, KelDecisionFault, KelProofRefusal,
    KelReadFault, KelReadHandle, ProveCommittedEvent, ReadKelLog, WitnessCommitTerms,
};
use crate::kel_entity::{
    KelAggregateState, KelEntity, KelEventLimit, KelLedgerEvent, KelLogHealth, KelRejection,
    SubmitKelEvent, WitnessAdmissionPolicy,
};
use crate::receipt_store::ReceiptCoordinate;
use crate::store_fault::StoreFault;

/// Why a test could not build its scenario or found another outcome than it requires.
type Failure = Box<dyn std::error::Error>;

type TestOutcome = Result<(), Failure>;

#[derive(Debug, thiserror::Error)]
#[error("the scripted hosting stopped")]
struct ScriptedStop;

/// How a scripted hosting answers a read.
#[derive(Clone, Copy)]
enum ScriptedRead {
    /// With the log it holds for the identifier asked for, or an empty one.
    Held,
    /// With the first log it holds, whichever identifier is asked for.
    FirstHeld,
    Busy,
    Unavailable,
}

/// How a scripted hosting answers a submitted event.
#[derive(Clone, Copy)]
enum ScriptedDecision {
    /// With what the aggregate decides against the log it holds; it keeps nothing.
    Decides,
    Busy,
    NotRun,
    WriteUnresolved,
    /// With a commit, and a state that holds no event.
    ClaimsUnheldCommit,
}

#[derive(Clone)]
struct HeldLog {
    subject: ControllerAid,
    log: KelAggregateState,
}

/// A hosting that answers as scripted and counts what it was asked.
#[derive(Clone)]
struct ScriptedLogs {
    held: Vec<HeldLog>,
    read: ScriptedRead,
    decision: ScriptedDecision,
    reads: Arc<AtomicUsize>,
    decisions: Arc<AtomicUsize>,
}

impl ScriptedLogs {
    fn holding(held: Vec<HeldLog>) -> Self {
        Self {
            held,
            read: ScriptedRead::Held,
            decision: ScriptedDecision::Decides,
            reads: Arc::new(AtomicUsize::new(0)),
            decisions: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reading(mut self, read: ScriptedRead) -> Self {
        self.read = read;
        self
    }

    fn deciding(mut self, decision: ScriptedDecision) -> Self {
        self.decision = decision;
        self
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn decisions(&self) -> usize {
        self.decisions.load(Ordering::SeqCst)
    }

    fn held_log(&self, subject: &ControllerAid) -> KelAggregateState {
        self.held
            .iter()
            .find(|held| held.subject == *subject)
            .map_or_else(KelAggregateState::initial, |held| held.log.clone())
    }

    fn first_held(&self) -> KelAggregateState {
        self.held
            .first()
            .map_or_else(KelAggregateState::initial, |held| held.log.clone())
    }

    fn decided(&self, submission: SubmitKelEvent) -> KelDecision {
        let log = self.held_log(&submission.subject);
        match KelEntity::handle(&log, submission) {
            Ok(Some(events)) => {
                Decision::Changed(events.iter().fold(log, KelAggregateState::apply))
            }
            Ok(None) => Decision::NoOp(log),
            Err(rejection) => Decision::Rejected(rejection),
        }
    }
}

impl Sealed for ScriptedLogs {}

impl HostedKelLogReads for ScriptedLogs {
    fn log_of(
        &self,
        subject: ControllerAid,
    ) -> impl Future<Output = Result<KelAggregateState, KelReadFault>> + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        ready(match self.read {
            ScriptedRead::Held => Ok(self.held_log(&subject)),
            ScriptedRead::FirstHeld => Ok(self.first_held()),
            ScriptedRead::Busy => Err(KelReadFault::Busy),
            ScriptedRead::Unavailable => {
                Err(KelReadFault::Unavailable(StoreFault::new(ScriptedStop)))
            }
        })
    }
}

impl HostedKelLogs for ScriptedLogs {
    fn decide(
        &self,
        submission: SubmitKelEvent,
    ) -> impl Future<Output = Result<KelDecision, KelDecisionFault>> + Send {
        self.decisions.fetch_add(1, Ordering::SeqCst);
        ready(match self.decision {
            ScriptedDecision::Decides => Ok(self.decided(submission)),
            ScriptedDecision::Busy => Err(KelDecisionFault::Busy),
            ScriptedDecision::NotRun => {
                Err(KelDecisionFault::NotRun(StoreFault::new(ScriptedStop)))
            }
            ScriptedDecision::WriteUnresolved => Err(KelDecisionFault::WriteUnresolved(
                StoreFault::new(ScriptedStop),
            )),
            ScriptedDecision::ClaimsUnheldCommit => {
                Ok(Decision::Changed(KelAggregateState::initial()))
            }
        })
    }

    fn decide_with_outbox(
        &self,
        submission: SubmitKelEvent,
        _drafts: &[OutboxDraft],
    ) -> impl Future<Output = Result<KelDecision, KelDecisionFault>> + Send {
        self.decide(submission)
    }
}

fn gate_over(logs: &ScriptedLogs, witness: &WitnessKey) -> KelCommitGate<ScriptedLogs> {
    KelCommitGate::new(
        logs.clone(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    )
}

/// Run `operation` on `backend`, the one way an actor's interpreter runs it.
async fn settle<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Outcome<Operation, Uncertainty>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    Backend::run(backend.prepare(), operation).await
}

/// Ask a gate over `logs` to commit `frame` to the log of `subject`.
async fn commit(
    logs: &ScriptedLogs,
    witness: &WitnessKey,
    subject: &ControllerAid,
    frame: &CesrFrame,
) -> Outcome<CommitKelEvent, KelCommitUncertainty> {
    let asked = CommitKelEvent {
        subject: subject.clone(),
        frame: frame.clone(),
    };
    settle(&mut gate_over(logs, witness), asked).await
}

/// Ask a reader over `logs` to prove `event` committed at `sn` of the log of `subject`.
async fn prove(
    logs: &ScriptedLogs,
    witness: &WitnessKey,
    subject: &ControllerAid,
    sn: u128,
    event: &SerializedEvent,
) -> Result<CommittedKelProof, KelProofRefusal> {
    let asked = ProveCommittedEvent {
        coordinate: ReceiptCoordinate {
            subject: subject.clone(),
            sn: SequenceNo::new(sn),
            event_said: EventSaid::new(event.said().clone()),
        },
    };
    let mut reader = KelReadHandle::new(logs.clone(), witness.aid.clone());
    let settled: Outcome<ProveCommittedEvent, Infallible> = settle(&mut reader, asked).await;
    match settled {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => Err(reason),
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

fn proved(
    settled: Outcome<CommitKelEvent, KelCommitUncertainty>,
) -> Result<CommittedKelProof, Failure> {
    match settled {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the commit must be proved, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the commit must be proved, and is uncertain: {reason:?}").into())
        }
    }
}

/// A refused commit: the operation handed back, and why it was refused.
struct Refused {
    operation: CommitKelEvent,
    reason: KelCommitRefusal,
}

fn refused(settled: Outcome<CommitKelEvent, KelCommitUncertainty>) -> Result<Refused, Failure> {
    match settled {
        Outcome::Rejected { operation, reason } => Ok(Refused { operation, reason }),
        Outcome::Completed(proof) => {
            Err(format!("the commit must be refused, and was proved: {proof:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the commit must be refused, and is uncertain: {reason:?}").into())
        }
    }
}

/// A commit left uncertain: the operation handed back, and why it is uncertain.
struct Unresolved {
    operation: CommitKelEvent,
    reason: KelCommitUncertainty,
}

fn unresolved(
    settled: Outcome<CommitKelEvent, KelCommitUncertainty>,
) -> Result<Unresolved, Failure> {
    match settled {
        Outcome::Uncertain { operation, reason } => Ok(Unresolved { operation, reason }),
        Outcome::Completed(proof) => {
            Err(format!("the commit must be uncertain, and was proved: {proof:?}").into())
        }
        Outcome::Rejected { reason, .. } => {
            Err(format!("the commit must be uncertain, and was refused: {reason:?}").into())
        }
    }
}

fn stopped_by_script(fault: &StoreFault) -> bool {
    fault
        .source()
        .is_some_and(|cause| cause.downcast_ref::<ScriptedStop>().is_some())
}

/// One identifier incepted with `witness` as its only witness, the log holding its
/// inception, and its first interaction.
struct Incepted {
    subject: ControllerAid,
    icp: SerializedEvent,
    icp_frame: CesrFrame,
    ixn_frame: CesrFrame,
    held: HeldLog,
}

fn incepted(witness: &WitnessKey) -> Result<Incepted, Failure> {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let icp = inception(&current, &next, WitnessSet::of(&[witness], 1))?;
    let subject = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &current, &[])?;
    let ixn = interaction(&icp, &subject, 1, vec![digest_seal(b"first")?])?;
    let mut log = WitnessedLog::new(
        subject.clone(),
        witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&icp_frame)?;
    Ok(Incepted {
        ixn_frame: signed_frame(&ixn, &current, &[])?,
        held: HeldLog {
            subject: subject.clone(),
            log: log.state,
        },
        subject,
        icp,
        icp_frame,
    })
}

/// `held` with a durable record that does not extend it, as a store that lost an event
/// would replay it.
fn failed_to_replay(mut held: HeldLog, stray: &SerializedEvent, frame: &CesrFrame) -> HeldLog {
    held.log = held
        .log
        .apply(&KelLedgerEvent::EventCommitted(committed_record(
            stray, 7, frame,
        )));
    held
}

#[tokio::test]
async fn event_the_log_already_holds_is_proved_without_being_decided_again() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![log.held.clone()]);

    let proof = proved(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert_eq!(proof.frame(), &log.icp_frame);
    assert_eq!(logs.reads(), 1);
    assert_eq!(logs.decisions(), 0);
    Ok(())
}

#[tokio::test]
async fn event_the_log_does_not_hold_is_decided_once() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![log.held.clone()]);

    let proof = proved(commit(&logs, &witness, &log.subject, &log.ixn_frame).await)?;

    assert_eq!(proof.frame(), &log.ixn_frame);
    assert_eq!(logs.reads(), 1);
    assert_eq!(logs.decisions(), 1);
    Ok(())
}

#[tokio::test]
async fn log_too_busy_to_be_read_refuses_the_commit_undecided() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).reading(ScriptedRead::Busy);

    let refusal = refused(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert!(
        matches!(refusal.reason, KelCommitRefusal::Busy),
        "the log was busy, and the gate answered {:?}",
        refusal.reason
    );
    assert_eq!(logs.decisions(), 0);
    Ok(())
}

#[tokio::test]
async fn log_too_busy_to_decide_refuses_the_commit() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).deciding(ScriptedDecision::Busy);

    let refusal = refused(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert!(
        matches!(refusal.reason, KelCommitRefusal::Busy),
        "the log was busy, and the gate answered {:?}",
        refusal.reason
    );
    assert_eq!(logs.decisions(), 1);
    Ok(())
}

#[tokio::test]
async fn read_the_hosting_did_not_run_refuses_the_commit_undecided() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).reading(ScriptedRead::Unavailable);

    let refusal = refused(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert!(
        matches!(&refusal.reason, KelCommitRefusal::Unavailable(fault) if stopped_by_script(fault)),
        "the hosting did not run the read, and the gate answered {:?}",
        refusal.reason
    );
    assert_eq!(logs.decisions(), 0);
    Ok(())
}

#[tokio::test]
async fn decision_the_hosting_did_not_run_refuses_the_commit_and_hands_it_back() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).deciding(ScriptedDecision::NotRun);

    let refusal = refused(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert_eq!(refusal.operation.subject, log.subject);
    assert_eq!(refusal.operation.frame, log.icp_frame);
    assert!(
        matches!(&refusal.reason, KelCommitRefusal::Unavailable(fault) if stopped_by_script(fault)),
        "the hosting did not run the decision, and the gate answered {:?}",
        refusal.reason
    );
    Ok(())
}

#[tokio::test]
async fn write_the_hosting_cannot_resolve_leaves_the_commit_uncertain() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).deciding(ScriptedDecision::WriteUnresolved);

    let stalled = unresolved(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert_eq!(stalled.operation.subject, log.subject);
    assert_eq!(stalled.operation.frame, log.icp_frame);
    assert!(
        matches!(
            &stalled.reason,
            KelCommitUncertainty::WriteUnresolved(fault) if stopped_by_script(fault)
        ),
        "the hosting cannot say whether it wrote, and the gate answered {:?}",
        stalled.reason
    );
    Ok(())
}

#[tokio::test]
async fn commit_the_answered_log_does_not_hold_is_uncertain_and_proves_nothing() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let logs = ScriptedLogs::holding(vec![]).deciding(ScriptedDecision::ClaimsUnheldCommit);

    let stalled = unresolved(commit(&logs, &witness, &log.subject, &log.icp_frame).await)?;

    assert!(
        matches!(
            stalled.reason,
            KelCommitUncertainty::CommitNotObserved(KelProofRefusal::NotCommitted {
                recorded: None
            })
        ),
        "the answered log holds no event, and the gate answered {:?}",
        stalled.reason
    );
    Ok(())
}

/// A delegator's inception, and the inception it delegates, both witnessed by `witness`.
struct Delegated {
    delegator: HeldLog,
    delegator_icp: SerializedEvent,
    delegator_icp_frame: CesrFrame,
    delegate: ControllerAid,
    dip: SerializedEvent,
    dip_frame: CesrFrame,
}

fn delegated(witness: &WitnessKey) -> Result<Delegated, Failure> {
    let (delegator_key, delegator_next) = (controller_key(20)?, controller_key(21)?);
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witnesses = WitnessSet::of(&[witness], 1);
    let delegator_icp = inception(&delegator_key, &delegator_next, witnesses.clone())?;
    let delegator = subject_of(&delegator_icp);
    let dip = delegated_inception(&delegator, &current, &next, witnesses)?;
    let delegate = subject_of(&dip);
    let delegator_icp_frame = signed_frame(&delegator_icp, &delegator_key, &[])?;
    let sealing = interaction(
        &delegator_icp,
        &delegator,
        1,
        vec![event_seal(&dip, &delegate, 0)],
    )?;
    let mut log = WitnessedLog::new(
        delegator.clone(),
        witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    log.submit(&delegator_icp_frame)?;
    log.submit(&signed_frame(&sealing, &delegator_key, &[])?)?;
    Ok(Delegated {
        delegator: HeldLog {
            subject: delegator,
            log: log.state,
        },
        dip_frame: signed_frame(&dip, &current, &[])?,
        delegator_icp,
        delegator_icp_frame,
        delegate,
        dip,
    })
}

#[tokio::test]
async fn delegated_inception_is_decided_on_a_read_of_its_delegators_log() -> TestOutcome {
    let witness = witness_key(40)?;
    let held = delegated(&witness)?;
    let logs = ScriptedLogs::holding(vec![held.delegator.clone()]);

    let proof = proved(commit(&logs, &witness, &held.delegate, &held.dip_frame).await)?;

    assert_eq!(proof.frame(), &held.dip_frame);
    assert_eq!(logs.reads(), 2);
    assert_eq!(logs.decisions(), 1);
    Ok(())
}

#[tokio::test]
async fn interaction_of_a_delegated_identifier_reads_only_its_own_log() -> TestOutcome {
    let witness = witness_key(40)?;
    let held = delegated(&witness)?;
    let decided = ScriptedLogs::holding(vec![held.delegator.clone()]).decided(SubmitKelEvent {
        subject: held.delegate.clone(),
        frame: held.dip_frame.clone(),
        witness: witness.aid.clone(),
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: KelEventLimit::new(NonZeroU32::MAX),
        delegation_anchor: held
            .delegator
            .log
            .anchor_for(&kel_fixtures::pre_verified(&held.dip_frame, None)?)?,
    });
    let Decision::Changed(delegate_log) = decided else {
        return Err(
            format!("the sealed inception must commit, and was answered {decided:?}").into(),
        );
    };
    let ixn = interaction(&held.dip, &held.delegate, 1, vec![digest_seal(b"first")?])?;
    let ixn_frame = signed_frame(&ixn, &controller_key(1)?, &[])?;
    let logs = ScriptedLogs::holding(vec![
        held.delegator.clone(),
        HeldLog {
            subject: held.delegate.clone(),
            log: delegate_log,
        },
    ]);

    let proof = proved(commit(&logs, &witness, &held.delegate, &ixn_frame).await)?;

    assert_eq!(proof.frame(), &ixn_frame);
    assert_eq!(logs.reads(), 1);
    Ok(())
}

#[tokio::test]
async fn delegator_log_that_failed_to_replay_refuses_the_delegated_event_undecided() -> TestOutcome
{
    let witness = witness_key(40)?;
    let held = delegated(&witness)?;
    let unreadable = failed_to_replay(
        held.delegator.clone(),
        &held.delegator_icp,
        &held.delegator_icp_frame,
    );
    let logs = ScriptedLogs::holding(vec![unreadable]);

    let refusal = refused(commit(&logs, &witness, &held.delegate, &held.dip_frame).await)?;

    assert!(
        matches!(
            refusal.reason,
            KelCommitRefusal::DelegatorLog(KelRejection::LogCorrupted)
        ),
        "the delegator's log failed to replay, and the gate answered {:?}",
        refusal.reason
    );
    assert_eq!(logs.decisions(), 0);
    Ok(())
}

#[tokio::test]
async fn reader_proves_nothing_from_the_log_of_another_identifier() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let (other_current, other_next) = (controller_key(5)?, controller_key(6)?);
    let other = subject_of(&inception(
        &other_current,
        &other_next,
        WitnessSet::of(&[&witness], 1),
    )?);
    let logs = ScriptedLogs::holding(vec![log.held.clone()]).reading(ScriptedRead::FirstHeld);

    let denied = prove(&logs, &witness, &other, 0, &log.icp).await;

    assert!(
        matches!(denied, Err(KelProofRefusal::LogOfAnotherIdentifier)),
        "the hosting answered with another identifier's log, and the reader answered {denied:?}"
    );
    Ok(())
}

#[tokio::test]
async fn reader_proves_nothing_from_a_log_that_failed_to_replay() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let unreadable = failed_to_replay(log.held.clone(), &log.icp, &log.icp_frame);
    let logs = ScriptedLogs::holding(vec![unreadable.clone()]);

    let denied = prove(&logs, &witness, &log.subject, 0, &log.icp).await;

    assert_eq!(unreadable.log.health(), KelLogHealth::Corrupted);
    assert_eq!(
        unreadable.log.records(),
        [committed_record(&log.icp, 0, &log.icp_frame)]
    );
    assert!(
        matches!(denied, Err(KelProofRefusal::LogCorrupted)),
        "the log failed to replay, and the reader answered {denied:?}"
    );
    Ok(())
}

#[tokio::test]
async fn reader_reports_a_busy_or_stopped_hosting_as_the_hosting_reported_it() -> TestOutcome {
    let witness = witness_key(40)?;
    let log = incepted(&witness)?;
    let busy = ScriptedLogs::holding(vec![log.held.clone()]).reading(ScriptedRead::Busy);
    let stopped = ScriptedLogs::holding(vec![log.held.clone()]).reading(ScriptedRead::Unavailable);

    let busy_proof = prove(&busy, &witness, &log.subject, 0, &log.icp).await;
    let stopped_proof = prove(&stopped, &witness, &log.subject, 0, &log.icp).await;
    let mut reader = KelReadHandle::new(busy.clone(), witness.aid.clone());
    let busy_read: Outcome<ReadKelLog, Infallible> = settle(
        &mut reader,
        ReadKelLog {
            subject: log.subject.clone(),
        },
    )
    .await;

    assert!(
        matches!(busy_proof, Err(KelProofRefusal::Busy)),
        "the log was busy, and the reader answered {busy_proof:?}"
    );
    assert!(
        matches!(
            &stopped_proof,
            Err(KelProofRefusal::Unavailable(fault)) if stopped_by_script(fault)
        ),
        "the hosting did not run the read, and the reader answered {stopped_proof:?}"
    );
    assert!(matches!(
        busy_read,
        Outcome::Rejected {
            reason: KelReadFault::Busy,
            ..
        }
    ));
    Ok(())
}
