//! Pinned `keripy` golden corpus & post-quantum pre-rotation verification tests.

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::ControllerIdxSigs;
use keri::Rejection;
use keri_codec::{InceptionBuilder, RotationBuilder};
use keri_events::{Digest, SigningThreshold, VerifyingKey};
use selo_verify::{VerificationPolicy, Verifier, VerifyError};

const GROUP_REKEY_ICP_FULL: &[u8] = include_bytes!("corpus/group-rekey-icp-full.cesr");
const GROUP_REKEY_IXN_FULL: &[u8] = include_bytes!("corpus/group-rekey-ixn-full.cesr");
const GROUP_REKEY_IXN_OLD_AUTHORITY: &[u8] =
    include_bytes!("corpus/group-rekey-ixn-old-authority.cesr");
const GROUP_REKEY_ROT_FULL: &[u8] = include_bytes!("corpus/group-rekey-rot-full.cesr");
const GROUP_REKEY_ROT_NEW_RECEIPT: &[u8] =
    include_bytes!("corpus/group-rekey-rot-new-receipt.cesr");
const GROUP_REKEY_ROT_OLD_RECEIPT: &[u8] =
    include_bytes!("corpus/group-rekey-rot-old-receipt.cesr");
const GROUP_REKEY_ROT_SHARE_0: &[u8] = include_bytes!("corpus/group-rekey-rot-share-0.cesr");
const GROUP_REKEY_ROT_SHARE_1: &[u8] = include_bytes!("corpus/group-rekey-rot-share-1.cesr");
const GROUP_REKEY_ROT_WRONG_ONDEX: &[u8] =
    include_bytes!("corpus/group-rekey-rot-wrong-ondex.cesr");
const HOLDER_ICP: &[u8] = include_bytes!("corpus/holder-icp.cesr");
const HOLDER_IXN: &[u8] = include_bytes!("corpus/holder-ixn.cesr");
const INVALID_BASIC_KEY: &[u8] = include_bytes!("corpus/invalid-basic-key.cesr");
const ISSUER_ICP: &[u8] = include_bytes!("corpus/issuer-icp.cesr");
const ISSUER_IXN: &[u8] = include_bytes!("corpus/issuer-ixn.cesr");
const ISSUER_IXN_2: &[u8] = include_bytes!("corpus/issuer-ixn-2.cesr");
const ISSUER_IXN_ALT: &[u8] = include_bytes!("corpus/issuer-ixn-alt.cesr");
const ISSUER_ROT: &[u8] = include_bytes!("corpus/issuer-rot.cesr");
const MULTISIG_ICP_FULL: &[u8] = include_bytes!("corpus/multisig-icp-full.cesr");
const MULTISIG_ICP_SHARE_0: &[u8] = include_bytes!("corpus/multisig-icp-share-0.cesr");
const MULTISIG_ICP_SHARE_1: &[u8] = include_bytes!("corpus/multisig-icp-share-1.cesr");
const RECOVERY_IXN_1: &[u8] = include_bytes!("corpus/recovery-ixn-1.cesr");
const RECOVERY_IXN_2: &[u8] = include_bytes!("corpus/recovery-ixn-2.cesr");
const RECOVERY_NEW_IXN_2: &[u8] = include_bytes!("corpus/recovery-new-ixn-2.cesr");
const RECOVERY_ROT_ALTERNATE: &[u8] = include_bytes!("corpus/recovery-rot-alternate.cesr");
const RECOVERY_ROT_FULL: &[u8] = include_bytes!("corpus/recovery-rot-full.cesr");
const WITNESS_CHANGE_ICP: &[u8] = include_bytes!("corpus/witness-change-icp.cesr");
const WITNESS_CHANGE_ROT_CONTROLLER: &[u8] =
    include_bytes!("corpus/witness-change-rot-controller.cesr");
const WITNESS_CHANGE_ROT_FULL: &[u8] = include_bytes!("corpus/witness-change-rot-full.cesr");
const WITNESS_CHANGE_ROT_NEW_RECEIPT: &[u8] =
    include_bytes!("corpus/witness-change-rot-new-receipt.cesr");
const WITNESS_CHANGE_ROT_OLD_RECEIPT: &[u8] =
    include_bytes!("corpus/witness-change-rot-old-receipt.cesr");
const WITNESS_ICP_CONTROLLER: &[u8] = include_bytes!("corpus/witness-icp-controller.cesr");
const WITNESS_ICP_FORGED_RECEIPT: &[u8] = include_bytes!("corpus/witness-icp-forged-receipt.cesr");
const WITNESS_ICP_FULL: &[u8] = include_bytes!("corpus/witness-icp-full.cesr");
const WITNESS_ICP_RECEIPT: &[u8] = include_bytes!("corpus/witness-icp-receipt.cesr");
const WITNESS_QUORUM_CONTROLLER: &[u8] = include_bytes!("corpus/witness-quorum-controller.cesr");
const WITNESS_QUORUM_FULL: &[u8] = include_bytes!("corpus/witness-quorum-full.cesr");
const WITNESS_QUORUM_RECEIPT_0: &[u8] = include_bytes!("corpus/witness-quorum-receipt-0.cesr");
const WITNESS_QUORUM_RECEIPT_2: &[u8] = include_bytes!("corpus/witness-quorum-receipt-2.cesr");

fn concat_frames(frames: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        out.extend_from_slice(frame);
    }
    out
}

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

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_holder_nontransferable_accepts_icp_and_rejects_ixn() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let icp = verifier.verify_kel_stream(HOLDER_ICP)?;
    assert_eq!(icp.event_count(), 1);
    assert!(!icp.state().is_transferable());

    let err = verifier.verify_kel_stream(&concat_frames(&[HOLDER_ICP, HOLDER_IXN]));
    assert!(matches!(
        err,
        Err(VerifyError::Rejected(Rejection::NonTransferableState))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_issuer_conflicting_ixn_is_authenticated_duplicity() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let stream = concat_frames(&[ISSUER_ICP, ISSUER_IXN, ISSUER_IXN_ALT]);
    let err = verifier.verify_kel_stream(&stream);
    assert!(matches!(
        err,
        Err(VerifyError::DuplicitousEvent { sn: 1, .. })
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_multisig_full_and_split_shares_verify() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let full = verifier.verify_kel_stream(MULTISIG_ICP_FULL)?;
    assert_eq!(full.event_count(), 1);

    let single_0 = verifier.verify_kel_stream(MULTISIG_ICP_SHARE_0);
    assert!(matches!(
        single_0,
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 1
        }))
    ));
    let single_1 = verifier.verify_kel_stream(MULTISIG_ICP_SHARE_1);
    assert!(matches!(
        single_1,
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 1
        }))
    ));

    let combined = verifier.verify_kel_stream(&concat_frames(&[
        MULTISIG_ICP_SHARE_0,
        MULTISIG_ICP_SHARE_1,
    ]))?;
    assert_eq!(combined.event_count(), 1);
    assert_eq!(combined.state().latest_said(), full.state().latest_said());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_single_witness_full_split_and_forged_receipt() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let full = verifier.verify_kel_stream(WITNESS_ICP_FULL)?;
    assert_eq!(full.event_count(), 1);
    assert_eq!(full.events()[0].verified_witness_count(), 1);

    let controller_only = verifier.verify_kel_stream(WITNESS_ICP_CONTROLLER);
    assert!(matches!(
        controller_only,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 0,
                required: 1
            }
        ))
    ));

    let receipt_only = verifier.verify_kel_stream(WITNESS_ICP_RECEIPT);
    assert!(matches!(
        receipt_only,
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 0
        }))
    ));

    let split = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_ICP_CONTROLLER,
        WITNESS_ICP_RECEIPT,
    ]))?;
    assert_eq!(split.events()[0].verified_witness_count(), 1);

    let forged = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_ICP_CONTROLLER,
        WITNESS_ICP_FORGED_RECEIPT,
    ]));
    assert!(matches!(
        forged,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 0,
                required: 1
            }
        ))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_witness_quorum_split_and_duplicate_index_rejected() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let single = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_QUORUM_CONTROLLER,
        WITNESS_QUORUM_RECEIPT_0,
    ]));
    assert!(matches!(
        single,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 1,
                required: 2
            }
        ))
    ));

    // Duplicate witness index 0 must never satisfy toad=2.
    let duplicate = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_QUORUM_CONTROLLER,
        WITNESS_QUORUM_RECEIPT_0,
        WITNESS_QUORUM_RECEIPT_0,
    ]));
    assert!(matches!(
        duplicate,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 1,
                required: 2
            }
        ))
    ));

    let quorum = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_QUORUM_CONTROLLER,
        WITNESS_QUORUM_RECEIPT_0,
        WITNESS_QUORUM_RECEIPT_2,
    ]))?;
    assert_eq!(quorum.events()[0].verified_witness_count(), 2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_witness_change_accepts_new_and_rejects_old_receipt() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let full = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_CHANGE_ICP,
        WITNESS_CHANGE_ROT_FULL,
    ]))?;
    assert_eq!(full.event_count(), 2);
    assert_eq!(full.events()[1].verified_witness_count(), 1);

    let split_new = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_CHANGE_ICP,
        WITNESS_CHANGE_ROT_CONTROLLER,
        WITNESS_CHANGE_ROT_NEW_RECEIPT,
    ]))?;
    assert_eq!(split_new.state().latest_said(), full.state().latest_said());

    let split_old = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_CHANGE_ICP,
        WITNESS_CHANGE_ROT_CONTROLLER,
        WITNESS_CHANGE_ROT_OLD_RECEIPT,
    ]));
    assert!(matches!(
        split_old,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 0,
                required: 1
            }
        ))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_group_rekey_full_split_wrong_ondex_old_receipt_and_old_authority()
-> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let full = verifier.verify_kel_stream(&concat_frames(&[
        GROUP_REKEY_ICP_FULL,
        GROUP_REKEY_ROT_FULL,
        GROUP_REKEY_IXN_FULL,
    ]))?;
    assert_eq!(full.event_count(), 3);
    assert_eq!(full.state().sn().value(), 2);

    let split = verifier.verify_kel_stream(&concat_frames(&[
        GROUP_REKEY_ICP_FULL,
        GROUP_REKEY_ROT_SHARE_0,
        GROUP_REKEY_ROT_SHARE_1,
        GROUP_REKEY_ROT_NEW_RECEIPT,
        GROUP_REKEY_IXN_FULL,
    ]))?;
    assert_eq!(split.state().latest_said(), full.state().latest_said());

    let old_receipt = verifier.verify_kel_stream(&concat_frames(&[
        GROUP_REKEY_ICP_FULL,
        GROUP_REKEY_ROT_SHARE_0,
        GROUP_REKEY_ROT_SHARE_1,
        GROUP_REKEY_ROT_OLD_RECEIPT,
    ]));
    assert!(matches!(
        old_receipt,
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 0,
                required: 1
            }
        ))
    ));

    let wrong_ondex = verifier.verify_kel_stream(&concat_frames(&[
        GROUP_REKEY_ICP_FULL,
        GROUP_REKEY_ROT_WRONG_ONDEX,
    ]));
    assert!(matches!(
        wrong_ondex,
        Err(VerifyError::Rejected(
            Rejection::PriorNextThresholdUnsatisfied { .. }
        ))
    ));

    let old_authority = verifier.verify_kel_stream(&concat_frames(&[
        GROUP_REKEY_ICP_FULL,
        GROUP_REKEY_ROT_FULL,
        GROUP_REKEY_IXN_OLD_AUTHORITY,
    ]));
    assert!(matches!(
        old_authority,
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 0
        }))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_recovery_rot_supersedes_ixn_and_rejects_alternate_rot() -> Result<(), VerifyError> {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let recovered = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_CHANGE_ICP,
        RECOVERY_IXN_1,
        RECOVERY_IXN_2,
        RECOVERY_ROT_FULL,
        RECOVERY_NEW_IXN_2,
    ]))?;
    assert_eq!(recovered.event_count(), 3);
    assert_eq!(recovered.state().sn().value(), 2);
    assert_eq!(recovered.state().last_establishment().sn.value(), 1);

    // Rule A1: an alternate rot contesting an already-accepted rot at sn=1 is duplicitous.
    let contested = verifier.verify_kel_stream(&concat_frames(&[
        WITNESS_CHANGE_ICP,
        RECOVERY_IXN_1,
        RECOVERY_IXN_2,
        RECOVERY_ROT_FULL,
        RECOVERY_NEW_IXN_2,
        RECOVERY_ROT_ALTERNATE,
    ]));
    assert!(matches!(
        contested,
        Err(VerifyError::DuplicitousEvent { sn: 1, .. })
    ));
    Ok(())
}
