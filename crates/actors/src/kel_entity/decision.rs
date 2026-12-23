//! The decision a key event log takes on one submitted event.

use keri::{Authority, Disposition, EvidenceKind, KeyState, KeyStateSnapshot, Rejection};
use keri_events::{KeriEvent, VerifyingKey};
use mnesis::{Events, events};
use selo_bombay::EscrowCause;
use selo_core::{CommitmentMatch, PreVerifiedEvent, verify_pre_rotation_commitment};

use super::SubmitKelEvent;
use super::admission::{ReceiptStanding, admit};
use super::contest::decide_contest;
use super::delegation::delegated_state;
use super::event_frame::signed_view;
use super::ledger::{CommittedKelRecord, KelLedgerEvent, SupersededKelTransition};
use super::log_state::{KelAggregateState, folded};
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
    let event = state.submitted_event(&submission.subject, &submission.frame)?;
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
            let shortfall = receipt_shortfall(prior, event, submission, rejection)?;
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

/// Verify whether `rot_keys` opens `prior`'s pre-rotation commitment (`prior.next_keys()`).
fn opens_prior_next_keys(prior: &KeyStateSnapshot, rot_keys: &[VerifyingKey]) -> bool {
    let prior_next = prior.view().next_keys();
    rot_keys.iter().any(|revealed| {
        prior_next.iter().any(|commitment| {
            matches!(
                verify_pre_rotation_commitment(revealed, commitment),
                Ok(CommitmentMatch::Matched)
            )
        })
    })
}

/// Verify controller authority before parking an out-of-order event in escrow so
/// unauthenticated submissions can neither exhaust escrow quotas nor poison
/// `(awaited, sn, SAID)` slots (`Sharp Edge #3`).
///
/// - Interactions (`ixn`) must verify against `prior.view().keys()` + `prior.view().threshold()`.
/// - Out-of-order rotations (`rot`/`drt` at `sn > head + 1`) must reveal keys that open
///   `prior.view().next_keys()` and satisfy the rotation's signing threshold; arbitrary
///   attacker self-signed rotations are refused immediately before touching escrow.
fn verify_out_of_order_signatures(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    rejection: Rejection,
) -> Result<Rejection, KelRejection> {
    let body = event.frame().body();
    let sigs = event.frame().controller_sigs();
    match event.frame().event() {
        KeriEvent::Interaction(_) => {
            let Some(prior_state) = prior else {
                return Err(KelRejection::Refused(rejection));
            };
            let view = prior_state.view();
            Authority::new(view.keys(), view.threshold())
                .verify(body, sigs)
                .map_err(KelRejection::Refused)?;
            Ok(rejection)
        }
        KeriEvent::Rotation(rot) => {
            let Some(prior_state) = prior else {
                return Err(KelRejection::Refused(rejection));
            };
            if !opens_prior_next_keys(prior_state, rot.keys()) {
                return Err(KelRejection::Refused(rejection));
            }
            Authority::new(rot.keys(), rot.threshold())
                .verify(body, sigs)
                .map_err(KelRejection::Refused)?;
            Ok(rejection)
        }
        KeriEvent::DelegatedRotation(drt) => {
            let Some(prior_state) = prior else {
                return Err(KelRejection::Refused(rejection));
            };
            let rot = drt.rotation();
            if !opens_prior_next_keys(prior_state, rot.keys()) {
                return Err(KelRejection::Refused(rejection));
            }
            Authority::new(rot.keys(), rot.threshold())
                .verify(body, sigs)
                .map_err(KelRejection::Refused)?;
            Ok(rejection)
        }
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => Ok(rejection),
    }
}

/// Verify that a next-in-line rotation reporting `Awaiting(Signatures)` actually exposes
/// keys committed in `prior.next_keys()`, preventing attackers from parking arbitrary
/// self-signed rotations under `PartialSignatures` (`Sharp Edge #3`).
fn verify_partial_signature_authority(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    rejection: Rejection,
) -> Result<Rejection, KelRejection> {
    let rot_keys = match event.frame().event() {
        KeriEvent::Rotation(rot) => rot.keys(),
        KeriEvent::DelegatedRotation(drt) => drt.rotation().keys(),
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) | KeriEvent::Interaction(_) => {
            return Ok(rejection);
        }
    };
    let Some(prior_state) = prior else {
        return Err(KelRejection::Refused(rejection));
    };
    if !opens_prior_next_keys(prior_state, rot_keys) {
        return Err(KelRejection::Refused(rejection));
    }
    Ok(rejection)
}

/// Check witness admission before parking an unanchored delegation or out-of-order
/// establishment event so non-designated throwaway events are refused immediately
/// rather than consuming escrow quota (`Sharp Edge #3`).
fn check_escrow_designation(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
) -> Result<(), KelRejection> {
    if let Some(next) = folded(prior.cloned(), event.frame().event()) {
        admit(
            &next,
            &submission.witness,
            submission.admission,
            ReceiptStanding::Met,
        )?;
    }
    Ok(())
}

/// `rejection` when it reports only that too few witnesses receipted an otherwise valid
/// event; any other rejection as the refusal it means for the submitter.
fn receipt_shortfall(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    submission: &SubmitKelEvent,
    rejection: Rejection,
) -> Result<Rejection, KelRejection> {
    let (cause, awaited) = match rejection.disposition() {
        Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. }) => return Ok(rejection),
        Disposition::Awaiting(EvidenceKind::PriorEvents { .. }) => {
            let awaited = verify_out_of_order_signatures(prior, event, rejection)?;
            check_escrow_designation(prior, event, submission)?;
            (EscrowCause::OutOfOrder, awaited)
        }
        Disposition::Awaiting(EvidenceKind::Signatures) => {
            let awaited = verify_partial_signature_authority(prior, event, rejection)?;
            check_escrow_designation(prior, event, submission)?;
            (EscrowCause::PartialSignatures, awaited)
        }
        Disposition::Awaiting(EvidenceKind::DelegationEvidence) => {
            check_escrow_designation(prior, event, submission)?;
            (EscrowCause::UnanchoredDelegation, rejection)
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
    Err(KelRejection::AwaitingEvidence { cause, awaited })
}
