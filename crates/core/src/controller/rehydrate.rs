//! Rebuilds a controller's ledger from a verified key event log and what was persisted
//! about its last or pending rotation.

use core::convert::Infallible;
use keri_events::KeriEvent;
use selo_verify::VerifiedKel;

use crate::error::{ControllerError, RotationTransitionError};
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo};
use crate::rotation::{
    LastPromotedRotation, PendingRotation, RotationKind, RotationLedger, RotationPhase,
};

use super::ControllerLedger;

pub(super) fn validate_last_promoted_in_kel(
    verified_kel: &VerifiedKel,
    last_promoted: Option<&LastPromotedRotation>,
) -> Result<(), ControllerError<Infallible>> {
    let Some(promoted) = last_promoted else {
        return Ok(());
    };
    let Some(ev) = verified_kel.event_at(promoted.committed_sn().value()) else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    if !matches!(
        ev.event(),
        KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
    ) {
        return Err(ControllerError::InvalidRehydrationState);
    }
    if ev.coordinate().said() != promoted.rotation_said().as_said() {
        return Err(ControllerError::InvalidRehydrationState);
    }
    let expected_gen = count_rotations_up_to(verified_kel, promoted.committed_sn())?;
    if promoted.promoted_generation() != expected_gen {
        return Err(ControllerError::InvalidRehydrationState);
    }
    Ok(())
}

pub(super) fn rehydrate_idle(
    verified_kel: &VerifiedKel,
    aid: ControllerAid,
    delegator: Option<ControllerAid>,
    last_promoted: Option<LastPromotedRotation>,
) -> Result<ControllerLedger, ControllerError<Infallible>> {
    let state = verified_kel.state();
    let committed_sn = SequenceNo::new(state.sn().value());
    let active_generation = count_rotations_up_to(verified_kel, committed_sn)?;
    let rotation_ledger = RotationLedger::from_parts(
        RotationPhase::Idle {
            active_generation,
            committed_sn,
        },
        last_promoted
            .as_ref()
            .map(LastPromotedRotation::ledger_record),
        None,
    )
    .map_err(|source| ControllerError::Transition { source })?;
    Ok(ControllerLedger {
        aid,
        delegator,
        latest_said: EventSaid::new(state.latest_said().clone().into_static()),
        last_est_said: EventSaid::new(state.last_establishment().said.clone().into_static()),
        rotation_ledger,
        pending_rotation: None,
        last_promoted,
    })
}

pub(super) fn rehydrate_prepared(
    verified_kel: &VerifiedKel,
    aid: ControllerAid,
    delegator: Option<ControllerAid>,
    pending: PendingRotation,
    last_promoted: Option<LastPromotedRotation>,
) -> Result<ControllerLedger, ControllerError<Infallible>> {
    if pending.aid() != &aid {
        return Err(ControllerError::AidMismatch);
    }
    let expected_kind = if delegator.is_some() {
        RotationKind::Delegated
    } else {
        RotationKind::Direct
    };
    if pending.kind() != expected_kind {
        return Err(ControllerError::DelegatorMismatch);
    }
    let Some(prior_sn) = pending
        .next_sn()
        .value()
        .checked_sub(1)
        .map(SequenceNo::new)
    else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    let Some(prior_ev) = verified_kel.event_at(prior_sn.value()) else {
        return Err(ControllerError::InvalidRehydrationState);
    };
    if prior_ev.coordinate().said() != pending.prior_said().as_said() {
        return Err(ControllerError::KelHeadMismatch);
    }
    let active_generation = count_rotations_up_to(verified_kel, prior_sn)?;
    let last_est_said = latest_establishment_said_up_to(verified_kel, prior_sn)?;
    let rotation_ledger = RotationLedger::from_parts(
        RotationPhase::Prepared {
            active_generation,
            committed_sn: prior_sn,
            command_id: pending.command_id(),
            next_sn: pending.next_sn(),
        },
        last_promoted
            .as_ref()
            .map(LastPromotedRotation::ledger_record),
        None,
    )
    .map_err(|source| ControllerError::Transition { source })?;
    Ok(ControllerLedger {
        aid,
        delegator,
        latest_said: EventSaid::new(prior_ev.coordinate().said().clone()),
        last_est_said,
        rotation_ledger,
        pending_rotation: Some(pending),
        last_promoted,
    })
}

pub(super) fn count_rotations_up_to(
    verified_kel: &VerifiedKel,
    max_sn: SequenceNo,
) -> Result<u64, ControllerError<Infallible>> {
    let mut rotations: u64 = 0;
    for ev in verified_kel.events() {
        if ev.coordinate().sn().value() > max_sn.value() {
            break;
        }
        if matches!(
            ev.event(),
            KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
        ) {
            rotations = rotations
                .checked_add(1)
                .ok_or(ControllerError::Transition {
                    source: RotationTransitionError::GenerationOverflow,
                })?;
        }
    }
    Ok(rotations)
}

pub(super) fn latest_establishment_said_up_to(
    verified_kel: &VerifiedKel,
    max_sn: SequenceNo,
) -> Result<EventSaid, ControllerError<Infallible>> {
    let mut latest: Option<EventSaid> = None;
    for ev in verified_kel.events() {
        let sn = ev.coordinate().sn().value();
        if sn > max_sn.value() {
            break;
        }
        if matches!(
            ev.event(),
            KeriEvent::Inception(_)
                | KeriEvent::DelegatedInception(_)
                | KeriEvent::Rotation(_)
                | KeriEvent::DelegatedRotation(_)
        ) {
            latest = Some(EventSaid::new(ev.coordinate().said().clone()));
        }
    }
    latest.ok_or(ControllerError::InvalidRehydrationState)
}
