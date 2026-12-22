//! Witness set and threshold governing one candidate event, and the witness
//! receipts counted toward it.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use cesr::core::primitives::Siger;
use keri::{
    DelegationError, KeyState, ReceiptedEvent, Rejection, StructuralError, WitnessIndex,
    WitnessSetError, Witnessing,
};
use keri_codec::ReceiptMessage;
use keri_events::member_set::MemberSet;
use keri_events::{BasicPrefix, KeriEvent, RotationEvent, Toad};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::kel_stream::PendingEvent;
use crate::receipt::{
    WitnessThresholdVerdict, check_witness_thresholds, verify_stream_detached_receipts,
};
use crate::signature_budget::SignatureBudget;

/// Governing witness set and TOAD resolved for a candidate event.
pub(crate) struct GoverningWitnesses {
    pub(crate) witnesses: Vec<BasicPrefix<'static>>,
    pub(crate) toad: Toad,
}

pub(crate) fn resolve_governing_witnesses(
    prior_state: &KeyState<'_>,
    event: &KeriEvent<'_>,
) -> Result<GoverningWitnesses, VerifyError> {
    match event {
        KeriEvent::Interaction(_) => Ok(GoverningWitnesses {
            witnesses: prior_state
                .witnesses()
                .iter()
                .map(|w| w.clone().into_static())
                .collect(),
            toad: prior_state.witness_threshold(),
        }),
        KeriEvent::Rotation(rot) => resolve_rotation_witnesses(prior_state, rot),
        KeriEvent::DelegatedRotation(drt) => {
            resolve_rotation_witnesses(prior_state, drt.rotation())
        }
        KeriEvent::Inception(_) => Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::DuplicateInception,
        ))),
        KeriEvent::DelegatedInception(_) => Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::EvidenceRequired,
        ))),
    }
}

fn resolve_rotation_witnesses(
    prior_state: &KeyState<'_>,
    rot: &RotationEvent<'_>,
) -> Result<GoverningWitnesses, VerifyError> {
    let removals = rot.witness_removals();
    let additions = rot.witness_additions();
    MemberSet::check_witness_deltas(removals, additions, "witness removals", "witness additions")
        .map_err(|err| VerifyError::Rejected(Rejection::WitnessSet(WitnessSetError::from(err))))?;
    for removal in removals {
        if !prior_state.witnesses().contains(removal) {
            return Err(VerifyError::Rejected(Rejection::WitnessSet(
                WitnessSetError::RemovalNotCurrent,
            )));
        }
    }
    for addition in additions {
        if prior_state.witnesses().contains(addition) {
            return Err(VerifyError::Rejected(Rejection::WitnessSet(
                WitnessSetError::AdditionAlreadyPresent,
            )));
        }
    }
    let mut resolved: Vec<BasicPrefix<'static>> = prior_state
        .witnesses()
        .iter()
        .filter(|w| !removals.contains(w))
        .map(|w| w.clone().into_static())
        .collect();
    resolved.extend(additions.iter().map(|w| w.clone().into_static()));
    Ok(GoverningWitnesses {
        witnesses: resolved,
        toad: rot.witness_threshold(),
    })
}

pub(crate) fn verify_attached_receipts<'a>(
    receipted: &ReceiptedEvent<'_>,
    witnessing: &Witnessing<'_>,
    detached: Option<&'a Vec<ReceiptMessage<'a>>>,
    verified_witnesses: &mut BTreeSet<WitnessIndex>,
    budget: &mut SignatureBudget,
) -> Result<Vec<Siger<'a>>, VerifyError> {
    let Some(receipts) = detached else {
        return Ok(Vec::new());
    };
    verify_stream_detached_receipts(receipted, witnessing, receipts, verified_witnesses, budget)
}

pub(crate) fn combine_wigs<'a>(inline: &[Siger<'a>], detached: &[Siger<'a>]) -> Vec<Siger<'a>> {
    [inline, detached].concat()
}

pub(crate) fn receipted_from_pending<'a>(pending: &'a PendingEvent<'_>) -> ReceiptedEvent<'a> {
    ReceiptedEvent {
        prefix: pending.event.prefix(),
        sn: pending.event.sn(),
        said: pending.event.said(),
        signed_bytes: &pending.body_bytes,
    }
}

pub(crate) fn verify_event_witness_thresholds(
    distinct_verified: usize,
    governing_toad: u32,
    policy: VerificationPolicy,
) -> Result<(), VerifyError> {
    match check_witness_thresholds(
        distinct_verified,
        governing_toad,
        policy.min_witness_count(),
    ) {
        WitnessThresholdVerdict::Satisfied => Ok(()),
        WitnessThresholdVerdict::BelowGoverningToad { valid, required } => Err(
            VerifyError::Rejected(Rejection::InsufficientWitnessReceipts { valid, required }),
        ),
        WitnessThresholdVerdict::BelowPolicyMinimum => Err(VerifyError::InsufficientWitnessPolicy),
    }
}
