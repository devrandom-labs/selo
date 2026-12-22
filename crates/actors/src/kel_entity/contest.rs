//! The decision on an event that contests a sequence number the log already holds.

use keri::{DelegationError, KeyStateSnapshot, Rejection, SameSnVerdict};
use keri_events::KeriEvent;
use selo_bombay::EscrowCause;
use selo_core::PreVerifiedEvent;
use selo_verify::{VerificationPolicy, Verifier};

use super::SubmitKelEvent;
use super::decision::{LogStanding, admit_successor, successor_state};
use super::event_frame::parse_key_event;
use super::log_state::KelAggregateState;
use super::rejection::KelRejection;

/// Decide `event`, which the fold rejected as `contested` because the log already holds an
/// event at its sequence number.
///
/// The judgment is taken against the head of the committed log, never against the log as it
/// stood at the contested position: a rotation supersedes only past the latest establishment
/// event, so keys a later rotation exposed cannot rewrite the events before it.
pub(super) fn decide_contest(
    state: &KelAggregateState,
    current: &KeyStateSnapshot,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
    contested: Rejection,
) -> Result<LogStanding, KelRejection> {
    let Some(recorded) = state.record_at(event.sn()) else {
        return Err(KelRejection::Refused(contested));
    };
    let recorded_event =
        parse_key_event(&recorded.frame).map_err(|fault| KelRejection::RecordedFrame {
            sn: recorded.sn,
            fault,
        })?;
    let verdict = current
        .view()
        .judge_same_sn(event.frame().event(), recorded_event.event(), &[])
        .map_err(KelRejection::Contest)?;
    match verdict {
        SameSnVerdict::Duplicate => Ok(LogStanding::AlreadyCommitted),
        SameSnVerdict::Yields => Err(KelRejection::Refused(contested)),
        SameSnVerdict::Undecided => {
            authenticate(state, event, contested)?;
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::UnanchoredDelegation,
                awaited: DelegationError::EvidenceRequired.into(),
            })
        }
        // The judgment compared coordinates only. Reporting the controller as duplicitous
        // takes its signatures on the contesting event.
        SameSnVerdict::Duplicitous { .. } => {
            authenticate(state, event, contested)?;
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
    let verdict = successor_state(&rewound, event);
    admit_successor(&rewound, event, submission, verdict).map(|()| LogStanding::Supersedes)
}

/// Verify the controller's signatures on `event` against the authority that held when its
/// sequence number was first reached.
///
/// A second inception is refused as `contested` without a verdict on its signatures: a
/// self-addressing identifier cannot have one, and a conflicting inception of a key-derived
/// identifier convicts nobody here.
fn authenticate(
    state: &KelAggregateState,
    event: &PreVerifiedEvent,
    contested: Rejection,
) -> Result<(), KelRejection> {
    let frame = event.frame();
    match frame.event() {
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => {
            Err(KelRejection::Refused(contested))
        }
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
