//! Systematic adversarial negative-mutation corpus & ECDSA P-256 malleability law suite.
//!
//! Proves:
//! - `sn` gap, `p` mismatch, `toad` off-by-1, duplicate witness index
//! - Real ECDSA P-256 (`Secp256r1`) verification is strict low-S: the high-S malleable
//!   twin `(r, n - s)` is rejected as a controller signature, witness signature, receipt
//!   couple, and envelope signature, so one signer never counts twice
//! - Trailing garbage bytes rejected across every single-frame and stream entry point
//! - Frame, event, coalesced-signature, and cumulative verification-budget `DoS` limits
//! - Non-adjacent forged duplicate frames rejected fail-closed

extern crate alloc;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, SignatureCode, VerKeyCode};
use cesr::core::primitives::{Cigar, Number, Siger};
use cesr::crypto::{
    Ed25519, IndexedVerifyError, KeyPair, Secp256r1, SignatureError, VerificationError, digest,
    verify,
};
use cesr_stream::group::{ControllerIdxSigs, NonTransReceiptCouples, WitnessIdxSigs};
use keri::{ReceiptError, Rejection};
use keri_codec::{
    Exn, InceptionBuilder, InteractionBuilder, RotationBuilder, Serialize, SerializedEvent,
    SerializedReceipt,
};
use keri_events::acdc::SadBlock;
use keri_events::{BasicPrefix, Digest, Receipt, Said, SigningThreshold, VerifyingKey};
use selo_verify::{VerificationPolicy, VerifiedEvent, Verifier, VerifyError, WitnessReceiptSet};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

/// NIST P-256 curve order `n` in big-endian bytes.
const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Compute the malleable ECDSA P-256 twin `(r, n - s)` from raw 64-byte `(r || s)`.
fn p256_malleable_twin_raw(raw_sig: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if raw_sig.len() != 64 {
        return Err("expected 64-byte raw P-256 signature".into());
    }
    let mut twin = Vec::with_capacity(64);
    twin.extend_from_slice(&raw_sig[..32]);
    let s = &raw_sig[32..64];
    let mut neg_s = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let n_byte = u16::from(P256_ORDER_N[i]);
        let s_byte = u16::from(s[i]) + borrow;
        if n_byte >= s_byte {
            neg_s[i] = u8::try_from(n_byte - s_byte)?;
            borrow = 0;
        } else {
            neg_s[i] = u8::try_from(256 + n_byte - s_byte)?;
            borrow = 1;
        }
    }
    twin.extend_from_slice(&neg_s);
    Ok(twin)
}

fn p256_twin_siger(
    sig: &Siger<'_>,
    code: IndexedSigCode,
    index: u32,
) -> Result<Siger<'static>, Box<dyn std::error::Error>> {
    let twin_raw = p256_malleable_twin_raw(sig.raw())?;
    let built = IndexerBuilder::new()
        .with_code(code)
        .with_index(index)?
        .with_raw(alloc::borrow::Cow::Owned(twin_raw))?;
    Ok(Siger::new(built))
}

fn p256_twin_cigar(sig: &Cigar<'_>) -> Result<Cigar<'static>, Box<dyn std::error::Error>> {
    let twin_raw = p256_malleable_twin_raw(sig.raw())?;
    let built = MatterBuilder::new()
        .with_code(SignatureCode::ECDSA256r1Sig)
        .with_raw(alloc::borrow::Cow::Owned(twin_raw))?
        .build()?;
    Ok(built)
}

fn sign_ed(
    event: &SerializedEvent,
    key: &KeyPair<Ed25519>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig = key.sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    Ok(event.frame_v1(&sigs, None)?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn p256_high_s_twin_is_rejected_as_controller_and_witness_signature() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let ctrl_0 = KeyPair::<Secp256r1>::generate()?;
    let ctrl_1 = KeyPair::<Secp256r1>::generate()?;
    let next_0 = KeyPair::<Secp256r1>::generate()?;
    let wit_0 = KeyPair::<Secp256r1>::generate()?;

    let vk0 = VerifyingKey::from_matter(ctrl_0.verfer(VerKeyCode::ECDSA256r1)?.into_static());
    let vk1 = VerifyingKey::from_matter(ctrl_1.verfer(VerKeyCode::ECDSA256r1)?.into_static());
    let next_vk = VerifyingKey::from_matter(next_0.verfer(VerKeyCode::ECDSA256r1)?.into_static());
    let next_d = Digest::from_matter(digest(DigestCode::Blake3_512, &next_vk.to_qb64b())?);
    let w0_prefix = BasicPrefix::from_matter(wit_0.verfer(VerKeyCode::ECDSA256r1N)?.into_static());

    let single_icp = InceptionBuilder::new()
        .keys(vec![vk0.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_d.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0_prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let sig_orig = ctrl_0.sign_indexed(single_icp.as_bytes(), 0, IndexMode::Both)?;
    let sig_twin = p256_twin_siger(&sig_orig, IndexedSigCode::ECDSA256r1, 0)?;
    assert_ne!(sig_orig.raw(), sig_twin.raw());
    verify(vk0.as_matter(), single_icp.as_bytes(), &sig_orig)?;
    assert!(matches!(
        verify(vk0.as_matter(), single_icp.as_bytes(), &sig_twin),
        Err(VerificationError::Signature(SignatureError::HighS))
    ));

    let wig_orig = wit_0.sign_indexed(single_icp.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let wig_twin = p256_twin_siger(&wig_orig, IndexedSigCode::ECDSA256r1Crt, 0)?;
    assert_ne!(wig_orig.raw(), wig_twin.raw());
    assert!(matches!(
        verify(w0_prefix.as_matter(), single_icp.as_bytes(), &wig_twin),
        Err(VerificationError::Signature(SignatureError::HighS))
    ));

    // The low-S originals are accepted: the twins below differ from them only in `s`.
    let low_s_kel = verifier.verify_kel_stream(&single_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig_orig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig_orig),
        )?),
    )?)?;
    assert_eq!(low_s_kel.events()[0].verified_witness_count(), 1);

    // A high-S controller signature alone authenticates nothing.
    let high_s_controller_frame = single_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig_twin))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig_orig),
        )?),
    )?;
    let high_s_controller = verifier.verify_kel_stream(&high_s_controller_frame);
    assert!(
        matches!(
            high_s_controller,
            Err(VerifyError::Rejected(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "{high_s_controller:?}"
    );

    // A high-S witness signature is no receipt.
    let high_s_witness_frame = single_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig_orig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig_twin),
        )?),
    )?;
    let high_s_witness = verifier.verify_kel_stream(&high_s_witness_frame);
    assert!(
        matches!(
            high_s_witness,
            Err(VerifyError::Rejected(
                Rejection::InsufficientWitnessReceipts {
                    valid: 0,
                    required: 1
                }
            ))
        ),
        "{high_s_witness:?}"
    );

    // Controller multisig kt=2: low-S + high-S twin of ctrl_0 MUST NOT satisfy kt=2.
    let multisig_icp = InceptionBuilder::new()
        .keys(vec![vk0, vk1])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![next_d])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let ms_orig = ctrl_0.sign_indexed(multisig_icp.as_bytes(), 0, IndexMode::Both)?;
    let ms_twin = p256_twin_siger(&ms_orig, IndexedSigCode::ECDSA256r1, 0)?;
    let ms_frame = multisig_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(&[ms_orig, ms_twin])?,
        None,
    )?;
    assert!(matches!(
        verifier.verify_kel_stream(&ms_frame),
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 1
        }))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn p256_malleable_twin_never_double_counts_witnesses_watchers_or_envelope() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let ctrl_0 = KeyPair::<Secp256r1>::generate()?;
    let ctrl_1 = KeyPair::<Secp256r1>::generate()?;
    let next_0 = KeyPair::<Secp256r1>::generate()?;
    let wit_0 = KeyPair::<Secp256r1>::generate()?;
    let wit_1 = KeyPair::<Secp256r1>::generate()?;
    let watcher = KeyPair::<Secp256r1>::generate()?;

    let vk0 = VerifyingKey::from_matter(ctrl_0.verfer(VerKeyCode::ECDSA256r1)?.into_static());
    let next_vk = VerifyingKey::from_matter(next_0.verfer(VerKeyCode::ECDSA256r1)?.into_static());
    let next_d = Digest::from_matter(digest(DigestCode::Blake3_512, &next_vk.to_qb64b())?);
    let w0_prefix = BasicPrefix::from_matter(wit_0.verfer(VerKeyCode::ECDSA256r1N)?.into_static());
    let w1_prefix = BasicPrefix::from_matter(wit_1.verfer(VerKeyCode::ECDSA256r1N)?.into_static());
    let watcher_prefix =
        BasicPrefix::from_matter(watcher.verfer(VerKeyCode::ECDSA256r1N)?.into_static());

    let quorum_icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_d])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0_prefix.clone(), w1_prefix])
        .witness_threshold(2)
        .build()?;
    let q_aid = quorum_icp.identifier().ok_or("q aid")?;
    let q_sig = ctrl_0.sign_indexed(quorum_icp.as_bytes(), 0, IndexMode::Both)?;
    let q_wig0 = wit_0.sign_indexed(quorum_icp.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let q_wig0_twin = p256_twin_siger(&q_wig0, IndexedSigCode::ECDSA256r1Crt, 0)?;

    // Inline -B twin rejected.
    let q_inline_twin = quorum_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&q_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(&[
            q_wig0.clone(),
            q_wig0_twin,
        ])?),
    )?;
    assert!(matches!(
        verifier.verify_kel_stream(&q_inline_twin),
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 1,
                required: 2
            }
        ))
    ));

    let q_wig1 = wit_1.sign_indexed(quorum_icp.as_bytes(), 1, IndexMode::CurrentOnly)?;
    let q_kel = verifier.verify_kel_stream(&quorum_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&q_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(&[
            q_wig0.clone(),
            q_wig1,
        ])?),
    )?)?;
    let q_event = &q_kel.events()[0];

    let rct_body =
        Receipt::new(q_aid.clone(), Number::new(0), quorum_icp.said().clone()).serialize()?;

    let cigar_w0 = wit_0.sign(quorum_icp.as_bytes())?;
    let cigar_watcher = watcher.sign(quorum_icp.as_bytes())?;
    assert_p256_high_s_twin_receipts_rejected(
        verifier, q_event, &rct_body, &q_wig0, &w0_prefix, &cigar_w0,
    )?;

    // The same witness receipting by -B and by -C still counts once toward quorum.
    let wig_rct = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&q_wig0),
        )?),
        None,
    )?;
    let verified_wigs = verifier.verify_detached_receipt(q_event, &wig_rct)?;
    assert_eq!(verified_wigs.witness_indices().len(), 1);

    let couple_rct = rct_body.frame_v1(
        None,
        None,
        Some(&NonTransReceiptCouples::from_couples(&[
            (w0_prefix.as_matter().clone(), cigar_w0),
            (watcher_prefix.as_matter().clone(), cigar_watcher),
        ])?),
    )?;
    let verified_couples = verifier.verify_detached_receipt(q_event, &couple_rct)?;
    assert_eq!(verified_couples.witness_indices().len(), 1);
    assert_eq!(verified_couples.non_witness_endorsers().len(), 1);

    let mut set = WitnessReceiptSet::empty_for_event(q_event);
    assert_eq!(set.record(&verified_wigs)?, 1);
    assert_eq!(set.record(&verified_couples)?, 0);
    assert!(matches!(
        set.verify_quorum(2),
        Err(VerifyError::Receipt(ReceiptError::InsufficientReceipts {
            valid: 1,
            required: 2
        }))
    ));

    assert_p256_envelope_signature_dedup(verifier, &q_kel, &q_aid, &ctrl_0, &ctrl_1)
}

fn assert_p256_high_s_twin_receipts_rejected(
    verifier: Verifier,
    q_event: &VerifiedEvent,
    rct_body: &SerializedReceipt,
    q_wig0: &Siger<'static>,
    w0_prefix: &BasicPrefix<'static>,
    cigar_w0: &Cigar<'static>,
) -> TestOutcome {
    // A detached -B receipt carrying the high-S twin is rejected whole.
    let wig_twin_rct = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(&[
            q_wig0.clone(),
            p256_twin_siger(q_wig0, IndexedSigCode::ECDSA256r1Crt, 0)?,
        ])?),
        None,
    )?;
    let twin_wig_receipt = verifier.verify_detached_receipt(q_event, &wig_twin_rct);
    assert!(
        matches!(
            twin_wig_receipt,
            Err(VerifyError::Receipt(ReceiptError::Signature(
                IndexedVerifyError::Verification(VerificationError::Signature(
                    SignatureError::HighS
                ))
            )))
        ),
        "{twin_wig_receipt:?}"
    );

    // A detached -C receipt carrying a high-S twin couple is rejected whole.
    let couple_twin_rct = rct_body.frame_v1(
        None,
        None,
        Some(&NonTransReceiptCouples::from_couples(&[
            (w0_prefix.as_matter().clone(), cigar_w0.clone()),
            (w0_prefix.as_matter().clone(), p256_twin_cigar(cigar_w0)?),
        ])?),
    )?;
    let twin_couple_receipt = verifier.verify_detached_receipt(q_event, &couple_twin_rct);
    assert!(
        matches!(
            twin_couple_receipt,
            Err(VerifyError::CoupleSignature(VerificationError::Signature(
                SignatureError::HighS
            )))
        ),
        "{twin_couple_receipt:?}"
    );
    Ok(())
}

fn assert_p256_envelope_signature_dedup(
    verifier: Verifier,
    q_kel: &selo_verify::VerifiedKel,
    q_aid: &keri_events::Identifier<'static>,
    ctrl_0: &KeyPair<Secp256r1>,
    ctrl_1: &KeyPair<Secp256r1>,
) -> TestOutcome {
    // Envelope verified_signature_count with low-S + high-S twin + junk sig == 1.
    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"p256-envelope-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{\"ok\":true}"));
    let exn = Exn::ipex_apply(
        q_aid,
        "2026-12-20T00:00:00.000000+00:00",
        "malleability check",
        &schema,
        &attrs,
        q_aid,
    )?
    .serialize()?;
    let exn_sig = ctrl_0.sign_indexed(exn.as_bytes(), 0, IndexMode::Both)?;
    let exn_frame = exn.frame_v1(&ControllerIdxSigs::from_indexed_signatures(&[
        exn_sig.clone(),
        p256_twin_siger(&exn_sig, IndexedSigCode::ECDSA256r1, 0)?,
        ctrl_1.sign_indexed(exn.as_bytes(), 0, IndexMode::Both)?,
    ])?)?;
    let verified_env = verifier.verify_signed_message_against(q_kel, &exn_frame)?;
    assert_eq!(verified_env.verified_signature_count(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn adversarial_negative_mutations_sn_gap_p_mismatch_and_toad_off_by_one() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let k0 = KeyPair::<Ed25519>::generate()?;
    let k1 = KeyPair::<Ed25519>::generate()?;
    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let vk1 = VerifyingKey::from_matter(k1.verfer(VerKeyCode::Ed25519)?.into_static());
    let d1 = Digest::from_matter(digest(DigestCode::Blake3_512, &vk1.to_qb64b())?);

    let icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_ed(&icp, &k0)?;

    // sn gap: sn=2 directly after sn=0.
    let gap_ixn = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp.said().clone())
        .sn(2)
        .build()?;
    let mut gap_stream = icp_frame.clone();
    gap_stream.extend_from_slice(&sign_ed(&gap_ixn, &k0)?);
    assert!(matches!(
        verifier.verify_kel_stream(&gap_stream),
        Err(VerifyError::Rejected(Rejection::OutOfOrder {
            expected: 1,
            actual: 2
        }))
    ));

    // p mismatch: sn=1 points to bogus prior SAID.
    let wrong_said = Said::from_matter(digest(DigestCode::Blake3_256, b"not-the-prior-event")?);
    let bad_p_ixn = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(wrong_said)
        .sn(1)
        .build()?;
    let mut bad_p_stream = icp_frame.clone();
    bad_p_stream.extend_from_slice(&sign_ed(&bad_p_ixn, &k0)?);
    assert!(matches!(
        verifier.verify_kel_stream(&bad_p_stream),
        Err(VerifyError::Rejected(Rejection::PriorDigestMismatch))
    ));

    // toad off-by-1: bt=2 with 2 witnesses, only 1 valid receipt.
    let w0 = KeyPair::<Ed25519>::generate()?;
    let w1 = KeyPair::<Ed25519>::generate()?;
    let w0_p = BasicPrefix::from_matter(w0.verfer(VerKeyCode::Ed25519N)?.into_static());
    let w1_p = BasicPrefix::from_matter(w1.verfer(VerKeyCode::Ed25519N)?.into_static());
    let rot_toad = RotationBuilder::new()
        .prefix(aid)
        .prior_event_said(icp.said().clone())
        .keys(vec![vk1])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .witness_additions(vec![w0_p, w1_p])
        .witness_threshold(2)
        .build()?;
    let rot_sig = k1.sign_indexed(rot_toad.as_bytes(), 0, IndexMode::Both)?;
    let rot_wig0 = w0.sign_indexed(rot_toad.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let mut toad_stream = icp_frame;
    toad_stream.extend_from_slice(&rot_toad.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&rot_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&rot_wig0),
        )?),
    )?);
    assert!(matches!(
        verifier.verify_kel_stream(&toad_stream),
        Err(VerifyError::Rejected(
            Rejection::InsufficientWitnessReceipts {
                valid: 1,
                required: 2
            }
        ))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn trailing_garbage_bytes_rejected_across_all_entry_points() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let k0 = KeyPair::<Ed25519>::generate()?;
    let w0 = KeyPair::<Ed25519>::generate()?;
    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_ed(&icp, &k0)?;

    let mut trailing_stream = icp_frame.clone();
    trailing_stream.extend_from_slice(b"trailing-garbage");
    assert!(matches!(
        verifier.verify_kel_stream(&trailing_stream),
        Err(VerifyError::Message(_))
    ));

    let kel = verifier.verify_kel_stream(&icp_frame)?;
    let rct_body = Receipt::new(aid.clone(), Number::new(0), icp.said().clone()).serialize()?;
    let w0_prefix = BasicPrefix::from_matter(w0.verfer(VerKeyCode::Ed25519N)?.into_static());
    let mut trailing_rct = rct_body.frame_v1(
        None,
        None,
        Some(&NonTransReceiptCouples::from_couples(&[(
            w0_prefix.as_matter().clone(),
            w0.sign(icp.as_bytes())?,
        )])?),
    )?;
    trailing_rct.extend_from_slice(b"JUNK");
    assert!(matches!(
        verifier.verify_detached_receipt(&kel.events()[0], &trailing_rct),
        Err(VerifyError::TrailingBytes)
    ));

    let mut trailing_contest = icp_frame.clone();
    trailing_contest.extend_from_slice(b"JUNK");
    assert!(matches!(
        verifier.verify_same_sn_contest(&kel, &trailing_contest, &[]),
        Err(VerifyError::TrailingBytes)
    ));

    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"trail-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{}"));
    let exn = Exn::ipex_apply(
        &aid,
        "2026-12-20T00:00:00.000000+00:00",
        "trailing",
        &schema,
        &attrs,
        &aid,
    )?
    .serialize()?;
    let exn_sig = k0.sign_indexed(exn.as_bytes(), 0, IndexMode::Both)?;
    let mut trailing_exn = exn.frame_v1(&ControllerIdxSigs::from_indexed_signatures(
        std::slice::from_ref(&exn_sig),
    )?)?;
    trailing_exn.extend_from_slice(b"JUNK");
    assert!(matches!(
        verifier.verify_signed_message(&icp_frame, &trailing_exn),
        Err(VerifyError::TrailingBytes)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn dos_bounds_and_non_adjacent_forged_duplicate_rejected() -> TestOutcome {
    let k0 = KeyPair::<Ed25519>::generate()?;
    let k1 = KeyPair::<Ed25519>::generate()?;
    let attacker = KeyPair::<Ed25519>::generate()?;
    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let vk1 = VerifyingKey::from_matter(k1.verfer(VerKeyCode::Ed25519)?.into_static());
    let d1 = Digest::from_matter(digest(DigestCode::Blake3_512, &vk1.to_qb64b())?);

    let icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_ed(&icp, &k0)?;

    let ixn_1 = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp.said().clone())
        .sn(1)
        .build()?;
    let ixn_1_frame = sign_ed(&ixn_1, &k0)?;

    let ixn_2 = InteractionBuilder::new()
        .prefix(aid)
        .prior_event_said(ixn_1.said().clone())
        .sn(2)
        .build()?;
    let ixn_2_frame = sign_ed(&ixn_2, &k0)?;

    // Non-adjacent duplicate of ixn_1 carrying a forged signature MUST fail closed.
    let forged_dup_ixn_1 = sign_ed(&ixn_1, &attacker)?;
    let mut non_adj_forged = Vec::new();
    non_adj_forged.extend_from_slice(&icp_frame);
    non_adj_forged.extend_from_slice(&ixn_1_frame);
    non_adj_forged.extend_from_slice(&ixn_2_frame);
    non_adj_forged.extend_from_slice(&forged_dup_ixn_1);
    assert!(matches!(
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&non_adj_forged),
        Err(VerifyError::Rejected(Rejection::MissingSignatures {
            verified: 0
        }))
    ));

    // Coalesced frame limit (max_stream_frames = 2) rejects 3 adjacent copies of icp.
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&icp_frame);
    coalesced.extend_from_slice(&icp_frame);
    coalesced.extend_from_slice(&icp_frame);
    let tight_frames = Verifier::new(VerificationPolicy::standard().max_stream_frames(2));
    assert!(matches!(
        tight_frames.verify_kel_stream(&coalesced),
        Err(VerifyError::FrameLimitExceeded { limit: 2 })
    ));

    // Distinct event limit (max_stream_events = 2) rejects 3-event chain.
    let mut three_events = Vec::new();
    three_events.extend_from_slice(&icp_frame);
    three_events.extend_from_slice(&ixn_1_frame);
    three_events.extend_from_slice(&ixn_2_frame);
    let tight_events = Verifier::new(VerificationPolicy::standard().max_stream_events(2));
    assert!(matches!(
        tight_events.verify_kel_stream(&three_events),
        Err(VerifyError::EventLimitExceeded { limit: 2 })
    ));

    // Cumulative signature verification budget (max_signature_verifications = 2) rejects 3 sigs.
    let tight_budget = Verifier::new(VerificationPolicy::standard().max_signature_verifications(2));
    assert!(matches!(
        tight_budget.verify_kel_stream(&three_events),
        Err(VerifyError::SignatureVerificationLimitExceeded { limit: 2 })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn unexpected_message_kind_sig_limit_and_nontransferable_precedence_rejected() -> TestOutcome {
    let k0 = KeyPair::<Ed25519>::generate()?;
    let k1 = KeyPair::<Ed25519>::generate()?;
    let attacker = KeyPair::<Ed25519>::generate()?;
    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_ed(&icp, &k0)?;

    // Coalesced signature limit (max_signatures = 1) rejects 2 adjacent shares of icp.
    let mut custom_limits = VerificationPolicy::standard().frame_limits();
    custom_limits.work.max_signatures = 1;
    let tight_sigs = Verifier::new(VerificationPolicy::standard().with_frame_limits(custom_limits));
    let mut two_copies = icp_frame.clone();
    two_copies.extend_from_slice(&icp_frame);
    assert!(matches!(
        tight_sigs.verify_kel_stream(&two_copies),
        Err(VerifyError::SignatureLimitExceeded { limit: 1 })
    ));

    // UnexpectedMessageKind: Exn embedded inside a KEL stream MUST fail closed.
    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"embed-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{}"));
    let exn = Exn::ipex_apply(
        &aid,
        "2026-12-20T00:00:00.000000+00:00",
        "embed",
        &schema,
        &attrs,
        &aid,
    )?
    .serialize()?;
    let exn_sig = k0.sign_indexed(exn.as_bytes(), 0, IndexMode::Both)?;
    let exn_frame = exn.frame_v1(&ControllerIdxSigs::from_indexed_signatures(
        std::slice::from_ref(&exn_sig),
    )?)?;
    let mut mixed_stream = icp_frame.clone();
    mixed_stream.extend_from_slice(&exn_frame);
    assert!(matches!(
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&mixed_stream),
        Err(VerifyError::UnexpectedMessageKind {
            kind: keri_events::MessageType::Exn
        })
    ));

    // NonTransferableState takes precedence over invalid witness deltas on a non-transferable AID.
    let fake_wit = BasicPrefix::from_matter(attacker.verfer(VerKeyCode::Ed25519N)?.into_static());
    let bad_nt_rot = RotationBuilder::new()
        .prefix(aid)
        .prior_event_said(icp.said().clone())
        .keys(vec![VerifyingKey::from_matter(
            k1.verfer(VerKeyCode::Ed25519)?.into_static(),
        )])
        .prior_witnesses(vec![fake_wit.clone()])
        .witness_removals(vec![fake_wit])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let mut nt_stream = icp_frame;
    nt_stream.extend_from_slice(&sign_ed(&bad_nt_rot, &k1)?);
    assert!(matches!(
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&nt_stream),
        Err(VerifyError::Rejected(Rejection::NonTransferableState))
    ));
    Ok(())
}

#[test]
fn nontransferable_sn_gap_and_non_adjacent_duplicate_forged_wig_rejected() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (k0, k1) = (
        KeyPair::<Ed25519>::generate()?,
        KeyPair::<Ed25519>::generate()?,
    );
    let (w0, attacker) = (
        KeyPair::<Ed25519>::generate()?,
        KeyPair::<Ed25519>::generate()?,
    );
    let vk0 = VerifyingKey::from_matter(k0.verfer(VerKeyCode::Ed25519)?.into_static());
    let vk1 = VerifyingKey::from_matter(k1.verfer(VerKeyCode::Ed25519)?.into_static());
    let d1 = Digest::from_matter(digest(DigestCode::Blake3_512, &vk1.to_qb64b())?);
    let w0_prefix = BasicPrefix::from_matter(w0.verfer(VerKeyCode::Ed25519N)?.into_static());

    // Non-transferable KEL + sn=2 gap MUST fail terminally with NonTransferableState, not OutOfOrder.
    let nt_icp = InceptionBuilder::new()
        .keys(vec![vk0.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let nt_aid = nt_icp.identifier().ok_or("nt aid")?;
    let gap_ixn = InteractionBuilder::new()
        .prefix(nt_aid)
        .prior_event_said(nt_icp.said().clone())
        .sn(2)
        .build()?;
    let mut nt_gap_stream = sign_ed(&nt_icp, &k0)?;
    nt_gap_stream.extend_from_slice(&sign_ed(&gap_ixn, &k0)?);
    assert!(matches!(
        verifier.verify_kel_stream(&nt_gap_stream),
        Err(VerifyError::Rejected(Rejection::NonTransferableState))
    ));

    // Non-adjacent duplicate carrying a valid controller sig + forged -B wig MUST fail closed.
    let wit_icp = InceptionBuilder::new()
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0_prefix])
        .witness_threshold(1)
        .build()?;
    let aid = wit_icp.identifier().ok_or("aid")?;
    let icp_sig = k0.sign_indexed(wit_icp.as_bytes(), 0, IndexMode::Both)?;
    let icp_witness_receipt = w0.sign_indexed(wit_icp.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let icp_frame = wit_icp.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&icp_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&icp_witness_receipt),
        )?),
    )?;

    let ixn_1 = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(wit_icp.said().clone())
        .sn(1)
        .build()?;
    let ixn_1_sig = k0.sign_indexed(ixn_1.as_bytes(), 0, IndexMode::Both)?;
    let ixn_1_witness_receipt = w0.sign_indexed(ixn_1.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let ixn_1_frame = ixn_1.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&ixn_1_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&ixn_1_witness_receipt),
        )?),
    )?;
    let ixn_2 = InteractionBuilder::new()
        .prefix(aid)
        .prior_event_said(ixn_1.said().clone())
        .sn(2)
        .build()?;
    let ixn_2_sig = k0.sign_indexed(ixn_2.as_bytes(), 0, IndexMode::Both)?;
    let ixn_2_witness_receipt = w0.sign_indexed(ixn_2.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let ixn_2_frame = ixn_2.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&ixn_2_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&ixn_2_witness_receipt),
        )?),
    )?;

    let forged_wig = attacker.sign_indexed(ixn_1.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let forged_dup_wig_frame = ixn_1.frame_v1(
        &ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&ixn_1_sig))?,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&forged_wig),
        )?),
    )?;
    let mut forged_dup_stream = Vec::new();
    forged_dup_stream.extend_from_slice(&icp_frame);
    forged_dup_stream.extend_from_slice(&ixn_1_frame);
    forged_dup_stream.extend_from_slice(&ixn_2_frame);
    forged_dup_stream.extend_from_slice(&forged_dup_wig_frame);
    assert!(matches!(
        verifier.verify_kel_stream(&forged_dup_stream),
        Err(VerifyError::Receipt(_))
    ));
    Ok(())
}
