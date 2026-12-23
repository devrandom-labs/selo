//! The decision a key event log takes on one submitted event.

use keri::{Disposition, EvidenceKind, KeyState, KeyStateSnapshot, Rejection};
use keri_events::KeriEvent;
use mnesis::{Events, events};
use selo_bombay::EscrowCause;
use selo_core::{PreVerifiedEvent, PreVerifiedEventError};

use super::SubmitKelEvent;
use super::admission::{ReceiptStanding, admit};
use super::contest::decide_contest;
use super::delegation::delegated_state;
use super::event_frame::{parse_key_event, signed_view};
use super::ledger::{CommittedKelRecord, KelLedgerEvent, SupersededKelTransition};
use super::log_state::{KelAggregateState, KelLogHealth, folded};
use super::rejection::KelRejection;

/// Where a valid submitted event stands against the committed log.
pub(super) enum LogStanding {
    /// It is the next event of the log.
    Extends,
    /// It is a recovery rotation replacing the committed events from its position on.
    Supersedes,
    /// It is already committed at its position.
    AlreadyCommitted,
}

pub(super) fn decide(
    state: &KelAggregateState,
    submission: &SubmitKelEvent,
) -> Result<Option<Events<KelLedgerEvent>>, KelRejection> {
    if state.health() == KelLogHealth::Corrupted {
        return Err(KelRejection::LogCorrupted);
    }
    let delegator = state.delegator().map_err(|refusal| {
        KelRejection::Inadmissible(PreVerifiedEventError::NamedDelegator(refusal))
    })?;
    let parsed = parse_key_event(&submission.frame).map_err(KelRejection::Frame)?;
    let event = PreVerifiedEvent::admit(parsed, delegator).map_err(KelRejection::Inadmissible)?;
    if event.subject() != &submission.subject {
        return Err(KelRejection::OtherSubject {
            named: event.subject().clone(),
        });
    }
    let standing = match state.key_state() {
        None => admit_after(None, &event, submission).map(|()| LogStanding::Extends),
        Some(current) => decide_successor(state, current, &event, submission),
    }?;
    let record = CommittedKelRecord {
        sn: event.sn(),
        event_said: event.event_said().clone(),
        frame: submission.frame.clone(),
    };
    Ok(match standing {
        LogStanding::Extends => Some(events![KelLedgerEvent::EventCommitted(record)]),
        LogStanding::Supersedes => Some(events![KelLedgerEvent::EventSuperseded(
            SupersededKelTransition {
                from_sn: record.sn,
                replacement: record,
            }
        )]),
        LogStanding::AlreadyCommitted => None,
    })
}

/// Decide an event against the key state `current` the committed log establishes.
fn decide_successor(
    state: &KelAggregateState,
    current: &KeyStateSnapshot,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<LogStanding, KelRejection> {
    // An event at or below the head contests a committed position whatever else it lacks:
    // a resubmitted delegated event is recognised before any delegator evidence is asked for.
    if event.sn().value() <= current.view().sn().value() {
        return decide_contest(state, current, event, submission);
    }
    // A full log still answers a contest: a duplicate changes nothing and a recovery
    // rotation only shortens it.
    if !submission.event_limit.admits_another(state.len()) {
        return Err(KelRejection::EventLimitReached {
            limit: submission.event_limit,
        });
    }
    admit_after(Some(current), event, submission).map(|()| LogStanding::Extends)
}

/// Whether this witness commits `event` after the log that established `prior`: the event
/// must be valid there, and the witness must admit it.
pub(super) fn admit_after(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<(), KelRejection> {
    match validated_state(prior, event, submission) {
        Ok(next) => admit(
            &next,
            &submission.witness,
            submission.admission,
            ReceiptStanding::Met,
        ),
        Err(rejection) => {
            let shortfall = receipt_shortfall(rejection)?;
            // Every other check passed before the shortfall was reported, so the event's
            // effect on the key state is known without validating it again.
            let Some(next) = folded(prior.cloned(), event.frame().event()) else {
                return Err(KelRejection::Refused(shortfall));
            };
            admit(
                &next,
                &submission.witness,
                submission.admission,
                ReceiptStanding::Below { shortfall },
            )
        }
    }
}

/// The key state `event` leaves `prior` in, as the validating fold decides it.
fn validated_state(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<KeyStateSnapshot, Rejection> {
    let signed = signed_view(event.frame());
    match (event.frame().event(), prior) {
        (KeriEvent::DelegatedInception(_) | KeriEvent::DelegatedRotation(_), prior) => {
            delegated_state(prior, event, submission.delegation_anchor.as_ref())
        }
        (KeriEvent::Inception(_) | KeriEvent::Rotation(_) | KeriEvent::Interaction(_), None) => {
            KeyState::incept(&signed).map(|incepted| KeyStateSnapshot::from(&incepted))
        }
        (
            KeriEvent::Inception(_) | KeriEvent::Rotation(_) | KeriEvent::Interaction(_),
            Some(prior),
        ) => prior
            .view()
            .ingest(&signed)
            .map(|next| KeyStateSnapshot::from(&next)),
    }
}

/// `rejection` when it reports only that too few witnesses receipted an otherwise valid
/// event; any other rejection as the refusal it means for the submitter.
fn receipt_shortfall(rejection: Rejection) -> Result<Rejection, KelRejection> {
    let cause = match rejection.disposition() {
        Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. }) => return Ok(rejection),
        Disposition::Awaiting(EvidenceKind::PriorEvents { .. }) => EscrowCause::OutOfOrder,
        Disposition::Awaiting(EvidenceKind::Signatures) => EscrowCause::PartialSignatures,
        Disposition::Awaiting(EvidenceKind::DelegationEvidence) => {
            EscrowCause::UnanchoredDelegation
        }
        Disposition::Terminal
        | Disposition::Contested
        | Disposition::Awaiting(
            EvidenceKind::CredentialSchema
            | EvidenceKind::CredentialTelState
            | EvidenceKind::CredentialChain
            | EvidenceKind::IpexPrior
            | EvidenceKind::IpexSenderState
            | EvidenceKind::IpexCredential
            | EvidenceKind::IpexPathedProof
            | EvidenceKind::IpexAnchorState
            | EvidenceKind::DiscoverySignerState
            | EvidenceKind::DiscoverySubjectState
            | EvidenceKind::KramSenderState
            | EvidenceKind::RegistryState
            | EvidenceKind::IssuerState
            | EvidenceKind::KelAnchor
            | EvidenceKind::BackerReceipts { .. }
            | EvidenceKind::ReceiptorEstablishment
            | EvidenceKind::TelAnchor { .. },
        ) => return Err(KelRejection::Refused(rejection)),
    };
    Err(KelRejection::AwaitingEvidence {
        cause,
        awaited: rejection,
    })
}
