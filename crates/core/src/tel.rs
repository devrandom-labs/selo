//! Stages registry events (TEL) by anchoring them in the issuer's key event log.
//!
//! A registry event counts once an event of the issuer's log seals it. Staging signs that
//! interaction, then frames each registry event with a reference to it.

use alloc::vec::Vec;

use bytes::Bytes;
use cesr::core::primitives::Number;
use cesr_stream::group::{BlindedStateQuadruples, BoundStateSextuples, ControllerIdxSigs};
use keri_codec::{Serialize as _, SerializedBlindableEvent, TelSource};
use keri_events::{Identifier, Said, Seal, TelEvent};
use selo_verify::VerifiedKel;

use crate::CesrFrame;
use crate::controller::{AnchoredInteraction, ControllerLedger, interact, locate_active_key_index};
use crate::custody::Signer;
use crate::error::ControllerError;

/// Most blindable registry events one interaction anchors.
const MAX_BLINDABLE_BATCH_EVENTS: usize = 64;

/// A V1 registry event and the interaction that anchors it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedV1TelEvent {
    /// Signed registry event naming its anchor.
    pub tel_frame: CesrFrame,
    /// Interaction to commit to the issuer's log.
    pub anchored_interaction: AnchoredInteraction,
}

/// One blindable registry event to stage, with the disclosures to attach to it.
#[derive(Clone, Copy)]
pub struct BlindableTelBatchItem<'a> {
    /// The `rip`, `bup` or `upd` event.
    pub event: &'a SerializedBlindableEvent,
    /// Openings of blinded states.
    pub blinded: Option<&'a BlindedStateQuadruples>,
    /// Openings of blinded states bound to a key event.
    pub bound: Option<&'a BoundStateSextuples>,
}

/// Blindable registry events and the one interaction that anchors them all.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedBlindableTelBatch {
    /// Signed registry events in the order given, each naming the anchor.
    pub tel_frames: Vec<CesrFrame>,
    /// Interaction to commit to the issuer's log.
    pub anchored_interaction: AnchoredInteraction,
}

/// Anchor one V1 registry event (`vcp`, `vrt`, `iss`, `rev`, `bis` or `brv`).
///
/// `controller` keeps the interaction pending, as [`interact`] does, but only on success.
///
/// # Errors
/// Returns [`ControllerError`] if the interaction is refused, or if the registry event cannot
/// be serialized, signed or framed.
pub fn stage_v1_tel_event<S: Signer>(
    controller: &mut ControllerLedger,
    signer: &S,
    verified_kel: &VerifiedKel,
    tel_event: &TelEvent<'_>,
) -> Result<StagedV1TelEvent, ControllerError<S::Error>> {
    let serialized = tel_event
        .serialize()
        .map_err(|source| ControllerError::Codec { source })?;
    let seal = event_seal(sealed_prefix(tel_event), tel_event.sn(), tel_event.said());
    let mut advanced = controller.clone();
    let anchored_interaction = interact(&mut advanced, signer, verified_kel, Vec::from([seal]))?;
    let signatures = sign_registry_event(signer, verified_kel, serialized.as_bytes())?;
    let raw = serialized
        .frame_tel_v1(
            Some(&signatures),
            Some(&anchor_source(&anchored_interaction)),
            None,
        )
        .map_err(|source| ControllerError::WireFraming { source })?;
    let tel_frame =
        CesrFrame::new(Bytes::from(raw)).map_err(|source| ControllerError::Frame { source })?;
    *controller = advanced;
    Ok(StagedV1TelEvent {
        tel_frame,
        anchored_interaction,
    })
}

/// Anchor 1 to 64 blindable registry events in one interaction.
///
/// `controller` keeps the interaction pending, as [`interact`] does, but only on success.
///
/// # Errors
/// Returns [`ControllerError::TelBatchSize`] if `items` is empty or too long, and another
/// [`ControllerError`] if the interaction is refused or a registry event cannot be signed or
/// framed.
pub fn stage_blindable_tel_batch<S: Signer>(
    controller: &mut ControllerLedger,
    signer: &S,
    verified_kel: &VerifiedKel,
    items: &[BlindableTelBatchItem<'_>],
) -> Result<StagedBlindableTelBatch, ControllerError<S::Error>> {
    if !(1..=MAX_BLINDABLE_BATCH_EVENTS).contains(&items.len()) {
        return Err(ControllerError::TelBatchSize {
            count: items.len(),
            max: MAX_BLINDABLE_BATCH_EVENTS,
        });
    }
    let seals = items
        .iter()
        .map(|item| event_seal(item.event.registry(), item.event.sn(), item.event.said()))
        .collect();
    let mut advanced = controller.clone();
    let anchored_interaction = interact(&mut advanced, signer, verified_kel, seals)?;
    let source = anchor_source(&anchored_interaction);
    let tel_frames = items
        .iter()
        .map(|item| frame_blindable_event(item, signer, verified_kel, &source))
        .collect::<Result<Vec<_>, _>>()?;
    *controller = advanced;
    Ok(StagedBlindableTelBatch {
        tel_frames,
        anchored_interaction,
    })
}

fn frame_blindable_event<S: Signer>(
    item: &BlindableTelBatchItem<'_>,
    signer: &S,
    verified_kel: &VerifiedKel,
    source: &TelSource<'_>,
) -> Result<CesrFrame, ControllerError<S::Error>> {
    let signatures = sign_registry_event(signer, verified_kel, item.event.as_bytes())?;
    let raw = item
        .event
        .frame_v2(
            Some(source),
            Some(&signatures),
            item.blinded,
            item.bound,
            None,
        )
        .map_err(|source| ControllerError::WireFraming { source })?;
    CesrFrame::new(Bytes::from(raw)).map_err(|source| ControllerError::Frame { source })
}

/// The log a V1 registry event belongs to: the registry's own, or that of one credential.
fn sealed_prefix<'e>(event: &'e TelEvent<'_>) -> &'e Said<'e> {
    match event {
        TelEvent::RegistryInception(inception) => inception.said(),
        TelEvent::RegistryRotation(rotation) => rotation.registry(),
        TelEvent::Issue(issue) => issue.credential_said(),
        TelEvent::Revoke(revoke) => revoke.credential_said(),
        TelEvent::BackedIssue(issue) => issue.credential_said(),
        TelEvent::BackedRevoke(revoke) => revoke.credential_said(),
    }
}

fn event_seal(log: &Said<'_>, sn: Number, said: &Said<'_>) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(log.clone().into_static()),
        s: sn,
        d: said.clone().into_static(),
    }
}

fn anchor_source(anchor: &AnchoredInteraction) -> TelSource<'static> {
    TelSource::new(
        Number::from(anchor.sn),
        anchor.interaction_said.as_said().clone(),
    )
}

fn sign_registry_event<S: Signer>(
    signer: &S,
    verified_kel: &VerifiedKel,
    body: &[u8],
) -> Result<ControllerIdxSigs, ControllerError<S::Error>> {
    let verifying_key = signer
        .current_verifying_key()
        .map_err(|source| ControllerError::Custody { source })?;
    let index = locate_active_key_index(verified_kel.state().keys(), &verifying_key)?;
    let signature = signer
        .sign_indexed(body, index, Some(index))
        .map_err(|source| ControllerError::Custody { source })?;
    ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&signature))
        .map_err(|source| ControllerError::SignatureGroup { source })
}
