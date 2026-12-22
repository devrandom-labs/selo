//! Controller-signature authentication of candidate events against the
//! authority and next-key commitment an accepted log recorded.

use cesr::core::primitives::Siger;
use keri::{Authority, Commitment, Establishment, Rejection, StructuralError};
use keri_events::{KeriEvent, RotationEvent};

use crate::error::VerifyError;
use crate::kel::{EventCategory, VerifiedEvent, VerifiedKel, classify_event};
use crate::kel_stream::PendingEvent;
use crate::signature_budget::SignatureBudget;

/// Fail closed if a non-adjacent duplicate carries altered bytes or invalid signatures/wigs.
pub(crate) fn verify_non_adjacent_duplicate(
    pending: &PendingEvent<'_>,
    recorded: &VerifiedEvent,
    kel: &VerifiedKel,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    if pending.body_bytes != recorded.body_bytes() {
        return Err(VerifyError::ConflictingEventBody);
    }
    if !pending.sigs.is_empty() {
        budget.consume(pending.sigs.len())?;
        authenticate_controller_sigs(kel, pending).map_err(VerifyError::Rejected)?;
    }
    if !pending.wigs.is_empty() {
        let witnessing = recorded.witnessing();
        for wig in &pending.wigs {
            budget.consume(1)?;
            witnessing
                .receipt(&pending.body_bytes, wig)
                .map_err(VerifyError::Receipt)?;
        }
    }
    Ok(())
}

/// Authenticate a conflicting same-sn candidate before reporting `DuplicitousEvent`.
///
/// Unauthenticated or forged junk packets fail with [`VerifyError::UnauthenticatedConflict`],
/// preserving authoritative-fact conservation (Law 3).
pub(crate) fn authenticate_conflict_candidate(
    kel: &VerifiedKel,
    pending: &PendingEvent<'_>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    budget.consume(pending.sigs.len())?;
    let sn = pending.coordinate.sn().value();
    authenticate_controller_sigs(kel, pending)
        .map_err(|cause| VerifyError::UnauthenticatedConflict { sn, cause })
}

fn authenticate_controller_sigs(
    kel: &VerifiedKel,
    pending: &PendingEvent<'_>,
) -> Result<(), Rejection> {
    match &pending.event {
        KeriEvent::Inception(icp) => {
            authenticate_genesis_candidate(icp, &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::DelegatedInception(dip) => {
            authenticate_genesis_candidate(dip.inception(), &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::Interaction(_) => {
            let prior_est = historical_establishment_before(kel, pending.coordinate.sn().value())
                .ok_or(Rejection::Structural(StructuralError::NotInception))?;
            establishment_authority(prior_est)
                .ok_or(Rejection::Structural(StructuralError::NotInception))?
                .verify(&pending.body_bytes, &pending.sigs)
                .map(|_| ())
        }
        KeriEvent::Rotation(rot) => {
            authenticate_rotation_candidate(kel, rot, &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::DelegatedRotation(drt) => {
            authenticate_rotation_candidate(kel, drt.rotation(), &pending.body_bytes, &pending.sigs)
        }
    }
}

fn authenticate_genesis_candidate(
    icp: &keri_events::InceptionEvent<'_>,
    body_bytes: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    let sn = icp.sn().value();
    if sn != 0 {
        return Err(Rejection::Structural(StructuralError::NonZeroGenesisSn {
            sn,
        }));
    }
    icp.check_identity()?;
    icp.authority().well_formed()?;
    icp.authority().verify(body_bytes, sigs).map(|_| ())
}

fn authenticate_rotation_candidate(
    kel: &VerifiedKel,
    rot: &RotationEvent<'_>,
    body_bytes: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    let prior_est = historical_establishment_before(kel, rot.sn().value())
        .ok_or(Rejection::Structural(StructuralError::NotInception))?;
    rot.authority().well_formed()?;
    let commitment = establishment_commitment(prior_est)?;
    commitment.verify_opening(&rot.authority(), body_bytes, sigs)
}

/// Find the latest surviving establishment event strictly before `target_sn`.
fn historical_establishment_before(
    kel: &VerifiedKel,
    target_sn: u128,
) -> Option<&KeriEvent<'static>> {
    let limit = usize::try_from(target_sn).ok()?;
    let prefix = kel.events().get(..limit)?;
    prefix
        .iter()
        .rev()
        .map(VerifiedEvent::event)
        .find(|ev| classify_event(ev) == EventCategory::Establishment)
}

pub(crate) fn establishment_authority<'a>(event: &'a KeriEvent<'a>) -> Option<Authority<'a>> {
    match event {
        KeriEvent::Inception(icp) => Some(icp.authority()),
        KeriEvent::DelegatedInception(dip) => Some(dip.inception().authority()),
        KeriEvent::Rotation(rot) => Some(rot.authority()),
        KeriEvent::DelegatedRotation(drt) => Some(drt.rotation().authority()),
        KeriEvent::Interaction(_) => None,
    }
}

fn establishment_commitment<'a>(event: &'a KeriEvent<'a>) -> Result<Commitment<'a>, Rejection> {
    match event {
        KeriEvent::Inception(icp) => Ok(Commitment::new(icp.next_keys(), icp.next_threshold())),
        KeriEvent::DelegatedInception(dip) => Ok(Commitment::new(
            dip.inception().next_keys(),
            dip.inception().next_threshold(),
        )),
        KeriEvent::Rotation(rot) => Ok(Commitment::new(rot.next_keys(), rot.next_threshold())),
        KeriEvent::DelegatedRotation(drt) => Ok(Commitment::new(
            drt.rotation().next_keys(),
            drt.rotation().next_threshold(),
        )),
        KeriEvent::Interaction(_) => Err(Rejection::Structural(StructuralError::NotInception)),
    }
}
