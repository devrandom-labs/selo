//! The decision on an event that contests a sequence number the log already holds.

use keri::{DelegationError, KeyStateSnapshot, SameSnVerdict, StructuralError};
use keri_events::KeriEvent;
use selo_bombay::EscrowCause;
use selo_core::PreVerifiedEvent;
use selo_verify::{VerificationPolicy, Verifier};

use super::SubmitKelEvent;
use super::decision::{LogStanding, admit_after};
use super::log_state::{KelAggregateState, recorded_event};
use super::rejection::KelRejection;

/// Decide `event`, whose sequence number the log already holds an event at.
///
/// The judgment is taken against the head of the committed log, never against the log as it
/// stood at the contested position: a rotation supersedes only past the latest establishment
/// event, so keys a later rotation exposed cannot rewrite the events before it.
pub(super) fn decide_contest(
    state: &KelAggregateState,
    current: &KeyStateSnapshot,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<LogStanding, KelRejection> {
    let recorded = state
        .record_at(event.sn())
        .ok_or(KelRejection::LogCorrupted)?;
    // Decided here and not by the judgment below, which leaves a delegated rotation
    // contesting a delegated rotation undecided even when the two are one event.
    if &recorded.event_said == event.event_said() {
        return Ok(LogStanding::AlreadyCommitted);
    }
    let committed = recorded_event(recorded)?;
    let verdict = current
        .view()
        .judge_same_sn(event.frame().event(), committed.event(), &[])
        .map_err(KelRejection::Contest)?;
    match verdict {
        SameSnVerdict::Duplicate => Ok(LogStanding::AlreadyCommitted),
        SameSnVerdict::Yields => Err(KelRejection::RecoveryOutranked {
            sn: recorded.sn,
            recorded: recorded.event_said.clone(),
        }),
        SameSnVerdict::Undecided => {
            authenticate(state, event)?;
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::UnanchoredDelegation,
                awaited: DelegationError::EvidenceRequired.into(),
            })
        }
        // The judgment compared coordinates only. Reporting the controller as duplicitous
        // takes its signatures on the contesting event.
        SameSnVerdict::Duplicitous { .. } => {
            authenticate(state, event)?;
            Err(KelRejection::Duplicity {
                sn: recorded.sn,
                recorded: recorded.event_said.clone(),
            })
        }
        SameSnVerdict::Supersedes => supersede(state, event, submission),
    }
}

/// Validate a recovery rotation against the log as it stood before the rotation's sequence
/// number, as if the superseded events had never been committed.
fn supersede(
    state: &KelAggregateState,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<LogStanding, KelRejection> {
    let rewound = state
        .key_state_before(event.sn())
        .ok_or(KelRejection::LogCorrupted)?;
    admit_after(Some(&rewound), event, submission).map(|()| LogStanding::Supersedes)
}

/// Verify the controller's signatures on `event` against the authority that held when its
/// sequence number was first reached.
///
/// A second inception is refused without a verdict on its signatures: a self-addressing
/// identifier cannot have one, and a conflicting inception of a key-derived identifier
/// convicts nobody here.
fn authenticate(state: &KelAggregateState, event: &PreVerifiedEvent) -> Result<(), KelRejection> {
    let frame = event.frame();
    match frame.event() {
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => Err(KelRejection::Refused(
            StructuralError::DuplicateInception.into(),
        )),
        KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_) | KeriEvent::Interaction(_) => {
            let prior = state
                .key_state_before(event.sn())
                .ok_or(KelRejection::LogCorrupted)?;
            Verifier::new(VerificationPolicy::standard())
                .verify_against_prior_key_state(&prior, frame)
                .map(|_authenticated| ())
                .map_err(KelRejection::Unauthenticated)
        }
    }
}
