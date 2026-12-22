//! The decision a key event log takes on one submitted event.

use keri::{Disposition, EvidenceKind, KeyState, KeyStateSnapshot, Rejection, Signed};
use keri_events::KeriEvent;
use mnesis::{Events, events};
use selo_bombay::EscrowCause;
use selo_core::{PreVerifiedEvent, PreVerifiedEventError};

use super::SubmitKelEvent;
use super::admission::{ReceiptStanding, admit};
use super::event_frame::{parse_key_event, signed_view};
use super::ledger::{CommittedKelRecord, KelLedgerEvent};
use super::log_state::{KelAggregateState, KelLogHealth};
use super::rejection::KelRejection;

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
    let signed = signed_view(event.frame());
    match state.key_state() {
        None => decide_inception(&signed, submission),
        Some(current) => decide_successor(state, current, &signed, submission),
    }?;
    Ok(Some(events![KelLedgerEvent::EventCommitted(
        CommittedKelRecord {
            sn: event.sn(),
            event_said: event.event_said().clone(),
            frame: submission.frame.clone(),
        }
    )]))
}

/// Decide the first event of a log.
fn decide_inception(signed: &Signed<'_>, submission: &SubmitKelEvent) -> Result<(), KelRejection> {
    match KeyState::incept(signed) {
        Ok(incepted) => admit(
            &KeyStateSnapshot::from(&incepted),
            &submission.witness,
            submission.admission,
            ReceiptStanding::Met,
        ),
        Err(rejection) => {
            let shortfall = receipt_shortfall(rejection)?;
            let KeriEvent::Inception(icp) = signed.event() else {
                return Err(KelRejection::Refused(shortfall));
            };
            admit(
                &KeyStateSnapshot::genesis(icp),
                &submission.witness,
                submission.admission,
                ReceiptStanding::Below { shortfall },
            )
        }
    }
}

/// Decide an event against the key state `current` the committed log establishes.
fn decide_successor<'e>(
    state: &KelAggregateState,
    current: &'e KeyStateSnapshot,
    signed: &Signed<'e>,
    submission: &SubmitKelEvent,
) -> Result<(), KelRejection> {
    let verdict = current
        .view()
        .ingest(signed)
        .map(|next| KeyStateSnapshot::from(&next));
    let verdict = match verdict {
        Err(rejection) if rejection.disposition() == Disposition::Contested => {
            return Err(KelRejection::Refused(rejection));
        }
        settled => settled,
    };
    if !submission.event_limit.admits_another(state.len()) {
        return Err(KelRejection::EventLimitReached {
            limit: submission.event_limit,
        });
    }
    match verdict {
        Ok(next) => admit(
            &next,
            &submission.witness,
            submission.admission,
            ReceiptStanding::Met,
        ),
        Err(rejection) => {
            let shortfall = receipt_shortfall(rejection)?;
            // Every other check passed before receipts were counted, so the event's effect
            // on the key state is known without validating it again.
            admit(
                &current.clone().advance(signed.event()),
                &submission.witness,
                submission.admission,
                ReceiptStanding::Below { shortfall },
            )
        }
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
