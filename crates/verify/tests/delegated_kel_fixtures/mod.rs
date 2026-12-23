//! Freshly generated controller keys and signed KERI 1.0 frames for delegated key event
//! log tests: inceptions, delegated inceptions and rotations, and anchoring interactions.
#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these fixtures"
)]

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, InceptionBuilder, InteractionBuilder,
    Serialize, SerializedEvent,
};
use keri_events::{
    BasicPrefix, Digest, Identifier, Receipt, Said, Seal, SigningThreshold, VerifyingKey,
};

pub(crate) struct GeneratedKey {
    pub(crate) pair: KeyPair<Ed25519>,
    pub(crate) vk: VerifyingKey<'static>,
    pub(crate) next_digest: Digest<'static>,
}

pub(crate) fn gen_key() -> Result<GeneratedKey, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(digest(DigestCode::Blake3_512, &vk.to_qb64b())?);
    Ok(GeneratedKey {
        pair,
        vk,
        next_digest,
    })
}

pub(crate) struct GeneratedWitness {
    pub(crate) pair: KeyPair<Ed25519>,
    pub(crate) prefix: BasicPrefix<'static>,
}

pub(crate) fn gen_witness() -> Result<GeneratedWitness, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok(GeneratedWitness { pair, prefix })
}

pub(crate) fn sign_event(
    event: &SerializedEvent,
    controller: &KeyPair<Ed25519>,
    witnesses: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig = controller.sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    if witnesses.is_empty() {
        return Ok(event.frame_v1(&sigs, None)?);
    }
    let mut wig_list = Vec::with_capacity(witnesses.len());
    for &(idx, wit) in witnesses {
        wig_list.push(wit.sign_indexed(event.as_bytes(), idx, IndexMode::CurrentOnly)?);
    }
    let wigs = WitnessIdxSigs::from_indexed_signatures(&wig_list)?;
    Ok(event.frame_v1(&sigs, Some(&wigs))?)
}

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

pub(crate) fn build_detached_wig_rct(
    prefix: &Identifier<'static>,
    sn: u128,
    said: &Said<'static>,
    event_bytes: &[u8],
    witness_index: u32,
    witness_key: &KeyPair<Ed25519>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let rct = Receipt::new(prefix.clone(), Number::new(sn), said.clone());
    let serialized = rct.serialize()?;
    let wig = witness_key.sign_indexed(event_bytes, witness_index, IndexMode::CurrentOnly)?;
    let wigs = WitnessIdxSigs::from_indexed_signatures(std::slice::from_ref(&wig))?;
    Ok(serialized.frame_v1(None, Some(&wigs), None)?)
}

pub(crate) fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

pub(crate) fn build_simple_icp(
    cur: &GeneratedKey,
    next: &GeneratedKey,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InceptionBuilder::new()
        .keys(vec![cur.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

pub(crate) fn build_simple_dip(
    delegator: &Identifier<'static>,
    cur: &GeneratedKey,
    next: &GeneratedKey,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(DelegatedInceptionBuilder::new(delegator.clone())
        .keys(vec![cur.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

pub(crate) fn build_simple_drt(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    cur: &GeneratedKey,
    next: &GeneratedKey,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(DelegatedRotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .keys(vec![cur.vk.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .anchors(anchors)
        .build()?)
}

pub(crate) fn build_anchor_ixn(
    prefix: &Identifier<'static>,
    prior_said: &Said<'static>,
    sn: u128,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior_said.clone())
        .sn(sn)
        .anchors(anchors)
        .build()?)
}
