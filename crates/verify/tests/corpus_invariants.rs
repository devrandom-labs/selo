//! Pinned `keripy` golden corpus & post-quantum pre-rotation verification tests.

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{InceptionBuilder, RotationBuilder};
use keri_events::{Digest, SigningThreshold, VerifyingKey};
use selo_verify::{VerificationPolicy, Verifier, VerifyError};

const INVALID_BASIC_KEY: &[u8] = include_bytes!("corpus/invalid-basic-key.cesr");
const ISSUER_ICP: &[u8] = include_bytes!("corpus/issuer-icp.cesr");
const ISSUER_IXN: &[u8] = include_bytes!("corpus/issuer-ixn.cesr");
const ISSUER_IXN_2: &[u8] = include_bytes!("corpus/issuer-ixn-2.cesr");
const ISSUER_ROT: &[u8] = include_bytes!("corpus/issuer-rot.cesr");
const WITNESS_QUORUM_FULL: &[u8] = include_bytes!("corpus/witness-quorum-full.cesr");

/// A21 security gate: a basic AID belonging to one key must NEVER be accepted
/// when controlled and signed by a different key (previously ignored on keri-rs 0.0.15).
#[test]
fn basic_prefix_cannot_be_controlled_by_an_unrelated_signed_key() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let outcome = verifier.verify_kel_stream(INVALID_BASIC_KEY);
    assert!(
        outcome.is_err(),
        "wrong-key basic inception must be rejected by keri-rs 0.1.0"
    );
}

#[test]
fn pinned_issuer_icp_ixn_chain_and_rot_verify() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard());

    let mut ixn_stream = Vec::new();
    ixn_stream.extend_from_slice(ISSUER_ICP);
    ixn_stream.extend_from_slice(ISSUER_IXN);
    ixn_stream.extend_from_slice(ISSUER_IXN_2);
    let ixn_verified = verifier.verify_kel_stream(&ixn_stream)?;
    assert_eq!(ixn_verified.event_count(), 3);
    assert_eq!(ixn_verified.state().sn().value(), 2);

    let mut rot_stream = Vec::new();
    rot_stream.extend_from_slice(ISSUER_ICP);
    rot_stream.extend_from_slice(ISSUER_ROT);
    let rot_verified = verifier.verify_kel_stream(&rot_stream)?;
    assert_eq!(rot_verified.event_count(), 2);
    assert_eq!(rot_verified.state().sn().value(), 1);
    Ok(())
}

#[test]
fn pinned_witness_quorum_enforces_policy_floor() -> Result<(), VerifyError> {
    let strict = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let verified = strict.verify_kel_stream(WITNESS_QUORUM_FULL)?;
    assert_eq!(verified.state().witness_threshold().value(), 2);

    let too_strict = Verifier::new(VerificationPolicy::standard().min_witnesses(3));
    let rejected = too_strict.verify_kel_stream(WITNESS_QUORUM_FULL);
    assert!(matches!(
        rejected,
        Err(VerifyError::InsufficientWitnessPolicy)
    ));
    Ok(())
}

/// Proves HLD §4.2 Day-1 post-quantum readiness: `BLAKE3-512` (64-byte) pre-rotation
/// commitments in `icp` open cleanly during `rot` under `cesr-rs 0.12.0` + `keri-rs 0.1.0`.
#[test]
fn blake3_512_pre_rotation_commitment_opens_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let k0 = KeyPair::<Ed25519>::generate()?;
    let k1 = KeyPair::<Ed25519>::generate()?;
    let k2 = KeyPair::<Ed25519>::generate()?;

    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let vk1 = VerifyingKey::from_matter(k1.verfer(VerKeyCode::Ed25519)?.into_static());
    let vk2 = VerifyingKey::from_matter(k2.verfer(VerKeyCode::Ed25519)?.into_static());

    let next_d1 = Digest::from_matter(digest(DigestCode::Blake3_512, &vk1.to_qb64b())?);
    let next_d2 = Digest::from_matter(digest(DigestCode::Blake3_512, &vk2.to_qb64b())?);
    assert_eq!(*next_d1.code(), DigestCode::Blake3_512);

    let icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_d1])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let icp_sig = k0.sign_indexed(icp.as_bytes(), 0, IndexMode::Both)?;
    let icp_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&icp_sig))?;
    let icp_frame = icp.frame_v1(&icp_sigs, None)?;

    let prefix = icp
        .identifier()
        .ok_or("inception must yield self-addressing identifier")?;
    let rot = RotationBuilder::new()
        .prefix(prefix)
        .prior_event_said(icp.said().clone())
        .keys(vec![vk1])
        .prior_witnesses(vec![])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_d2])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let rot_sig = k1.sign_indexed(rot.as_bytes(), 0, IndexMode::Both)?;
    let rot_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&rot_sig))?;
    let rot_frame = rot.frame_v1(&rot_sigs, None)?;

    let mut stream = Vec::new();
    stream.extend_from_slice(&icp_frame);
    stream.extend_from_slice(&rot_frame);

    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel = verifier.verify_kel_stream(&stream)?;
    assert_eq!(kel.event_count(), 2);
    assert_eq!(kel.state().sn().value(), 1);
    Ok(())
}
