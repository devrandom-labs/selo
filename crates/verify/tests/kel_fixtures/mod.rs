//! Deterministic controller keys and signed KERI frames shared by integration tests.
#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these fixtures"
)]

use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV2;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use cesr::crypto::{SignatureAlgorithm, SigningKeyMaterial, digest};
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::version::{CesrEncode, V2};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, InceptionBuilder, InteractionBuilder,
    ParsedCesrFrame, RotationBuilder, SerializedEvent,
};
use keri_events::{ConfigTrait, Digest, Identifier, Said, Seal, SigningThreshold, VerifyingKey};
use selo_verify::{VerificationPolicy, Verifier};

pub(crate) type FixtureError = Box<dyn std::error::Error>;

/// One controller signing key with its transferable verifying key and the
/// `BLAKE3-512` pre-rotation commitment to it.
pub(crate) struct ControllerKey {
    pub(crate) signing: SigningKeyMaterial,
    pub(crate) verifying: VerifyingKey<'static>,
    pub(crate) commitment: Digest<'static>,
}

/// Derive a controller key for `algorithm` from a seed filled with `seed_byte`.
pub(crate) fn controller_key(
    algorithm: SignatureAlgorithm,
    seed_byte: u8,
) -> Result<ControllerKey, FixtureError> {
    let seed = vec![seed_byte; algorithm.seed_len()];
    let signing = SigningKeyMaterial::from_seed(algorithm, &seed)?;
    let verifying = VerifyingKey::from_matter(signing.verfer(algorithm.verkey_code())?);
    let commitment = Digest::from_matter(digest(DigestCode::Blake3_512, &verifying.to_qb64b())?);
    Ok(ControllerKey {
        signing,
        verifying,
        commitment,
    })
}

/// Derive an Ed25519 controller key from a seed filled with `seed_byte`.
pub(crate) fn ed25519_key(seed_byte: u8) -> Result<ControllerKey, FixtureError> {
    controller_key(SignatureAlgorithm::Ed25519, seed_byte)
}

/// Frame `event` with one controller signature by `signer` at key index `0`.
pub(crate) fn sign_frame(
    event: &SerializedEvent,
    signer: &ControllerKey,
) -> Result<Vec<u8>, FixtureError> {
    let sig = signer
        .signing
        .sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    Ok(event.frame_v1(&sigs, None)?)
}

/// Frame `event` with one controller signature per `(signer, key index)` pair.
pub(crate) fn sign_frame_at_indices(
    event: &SerializedEvent,
    signers: &[(&ControllerKey, u32)],
) -> Result<Vec<u8>, FixtureError> {
    let signatures = signers
        .iter()
        .map(|(signer, index)| {
            signer
                .signing
                .sign_indexed(event.as_bytes(), *index, IndexMode::Both)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(&signatures)?;
    Ok(event.frame_v1(&sigs, None)?)
}

/// `body` followed by one CESR genus 2.00 attachment group holding one
/// controller signature per `(signer, key index)` pair.
pub(crate) fn sign_genus_2_frame(
    body: &[u8],
    signers: &[(&ControllerKey, u32)],
) -> Result<Vec<u8>, FixtureError> {
    let signatures = signers
        .iter()
        .map(|(signer, index)| signer.signing.sign_indexed(body, *index, IndexMode::Both))
        .collect::<Result<Vec<_>, _>>()?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(&signatures)?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&sigs, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body.to_vec();
    wire.extend_from_slice(&CounterCodeV2::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(wire)
}

/// Single-key, single-commitment transferable inception.
pub(crate) fn inception(
    current: &ControllerKey,
    next: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

/// Single-key inception that commits to no next key, so its state cannot rotate.
pub(crate) fn abandoned_inception(
    current: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?)
}

/// Single-key transferable inception that forbids interaction events.
pub(crate) fn establishment_only_inception(
    current: &ControllerKey,
    next: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .config(vec![ConfigTrait::EstOnly])
        .build()?)
}

/// Single-key, single-commitment inception delegated by `delegator`.
pub(crate) fn delegated_inception(
    delegator: &Identifier<'static>,
    current: &ControllerKey,
    next: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(DelegatedInceptionBuilder::new(delegator.clone())
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

/// Single-key delegated rotation at `sn` exposing `current` and committing to `next`.
pub(crate) fn delegated_rotation(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    current: &ControllerKey,
    next: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(DelegatedRotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .keys(vec![current.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

/// Interaction at `sn` chained onto `prior_said`, anchoring `anchors`.
pub(crate) fn interaction(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, FixtureError> {
    Ok(InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .sn(sn)
        .anchors(anchors)
        .build()?)
}

/// Single-key rotation at `sn` exposing `current` and committing to `next`.
pub(crate) fn rotation(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    current: &ControllerKey,
    next: &ControllerKey,
) -> Result<SerializedEvent, FixtureError> {
    Ok(RotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .keys(vec![current.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

/// Digest seal over `payload`, used to make two interactions at one `sn` differ.
pub(crate) fn digest_seal(payload: &[u8]) -> Result<Seal<'static>, FixtureError> {
    Ok(Seal::Digest {
        d: Said::from_matter(digest(DigestCode::Blake3_256, payload)?),
    })
}

/// Event seal `{i, s, d}` naming `event` at `sn` under `prefix`.
pub(crate) fn event_seal(
    event: &SerializedEvent,
    prefix: &Identifier<'static>,
    sn: u128,
) -> Seal<'static> {
    Seal::Event {
        i: prefix.clone(),
        s: Number::new(sn),
        d: event.said().clone(),
    }
}

/// Parse `raw` as one owned frame under the standard verifier policy.
pub(crate) fn parse_frame(raw: &[u8]) -> Result<ParsedCesrFrame, FixtureError> {
    Ok(Verifier::new(VerificationPolicy::standard())
        .parse_event_frame(Bytes::copy_from_slice(raw))?)
}

/// Concatenate frames into one stream.
pub(crate) fn stream(frames: &[&[u8]]) -> Vec<u8> {
    frames.concat()
}
