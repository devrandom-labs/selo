//! Detached `rct` receipt verification (`-B` wigs, `-C` witness & watcher couples,
//! `-F` transferable endorsements, `WitnessReceiptSet`), and signed exchange envelope
//! verification (`Verifier::verify_signed_message` per HLD §8.1).

extern crate alloc;

use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{
    ControllerIdxSigs, NonTransReceiptCouples, TransIdxSigGroups, WitnessIdxSigs,
};
use keri::{ExchangeError, ReceiptError, Rejection};
use keri_codec::{
    DelegatedInceptionBuilder, Exn, InceptionBuilder, InteractionBuilder, RotationBuilder,
    Serialize, SerializedEvent,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BasicPrefix, Digest, Identifier, Receipt, Said, Seal, SigningThreshold, VerifyingKey,
};
use selo_verify::{
    VerificationPolicy, VerifiedEnvelope, VerifiedEvent, VerifiedKel, Verifier, VerifyError,
    WitnessReceiptSet,
};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

struct GeneratedKey {
    pair: KeyPair<Ed25519>,
    vk: VerifyingKey<'static>,
    next_digest: Digest<'static>,
}

fn gen_key() -> Result<GeneratedKey, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(digest(DigestCode::Blake3_512, &vk.to_qb64b())?);
    Ok(GeneratedKey {
        pair,
        vk,
        next_digest,
    })
}

struct GeneratedWitness {
    pair: KeyPair<Ed25519>,
    prefix: BasicPrefix<'static>,
}

fn gen_witness() -> Result<GeneratedWitness, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok(GeneratedWitness { pair, prefix })
}

fn sign_event(
    event: &SerializedEvent,
    controllers: &[(u32, &KeyPair<Ed25519>)],
    witnesses: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut sig_list = Vec::with_capacity(controllers.len());
    for &(idx, key) in controllers {
        sig_list.push(key.sign_indexed(event.as_bytes(), idx, IndexMode::Both)?);
    }
    let sigs = ControllerIdxSigs::from_indexed_signatures(&sig_list)?;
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

fn build_signed_exn(
    issuer: &Identifier<'static>,
    recipient: &Identifier<'static>,
    signers: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"selo-test-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{\"action\":\"approve\"}"));
    let exn = Exn::ipex_apply(
        issuer,
        "2026-12-20T00:00:00.000000+00:00",
        "hello from selo",
        &schema,
        &attrs,
        recipient,
    )?;
    let serialized = exn.serialize()?;
    let mut sigs = Vec::with_capacity(signers.len());
    for &(idx, key) in signers {
        sigs.push(key.sign_indexed(serialized.as_bytes(), idx, IndexMode::Both)?);
    }
    let group = ControllerIdxSigs::from_indexed_signatures(&sigs)?;
    Ok(serialized.frame_v1(&group)?)
}

struct TwoWitnessFixture {
    k0: GeneratedKey,
    k1: GeneratedKey,
    w0_key: KeyPair<Ed25519>,
    w0_prefix: BasicPrefix<'static>,
    w1_key: KeyPair<Ed25519>,
    w1_prefix: BasicPrefix<'static>,
    icp: SerializedEvent,
    aid: Identifier<'static>,
}

fn build_two_witness_kel() -> Result<TwoWitnessFixture, Box<dyn std::error::Error>> {
    let k0 = gen_key()?;
    let k1 = gen_key()?;
    let w0 = gen_witness()?;
    let w1 = gen_witness()?;
    let (w0_key, w0_prefix) = (w0.pair, w0.prefix);
    let (w1_key, w1_prefix) = (w1.pair, w1.prefix);
    let icp = InceptionBuilder::new()
        .keys(vec![k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0_prefix.clone(), w1_prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    Ok(TwoWitnessFixture {
        k0,
        k1,
        w0_key,
        w0_prefix,
        w1_key,
        w1_prefix,
        icp,
        aid,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn detached_rct_interleaved_stream_stale_and_orphan_checks() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let fx = build_two_witness_kel()?;
    let icp_controller = sign_event(&fx.icp, &[(0, &fx.k0.pair)], &[])?;

    let rct_body =
        Receipt::new(fx.aid.clone(), Number::new(0), fx.icp.said().clone()).serialize()?;
    let wig0 = fx
        .w0_key
        .sign_indexed(fx.icp.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let wig1 = fx
        .w1_key
        .sign_indexed(fx.icp.as_bytes(), 1, IndexMode::CurrentOnly)?;
    let rct_wig0 = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig0),
        )?),
        None,
    )?;
    let rct_wig1 = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig1),
        )?),
        None,
    )?;

    let mut mixed_stream = Vec::new();
    mixed_stream.extend_from_slice(&rct_wig0);
    mixed_stream.extend_from_slice(&icp_controller);
    mixed_stream.extend_from_slice(&rct_wig1);
    let kel = verifier.verify_kel_stream(&mixed_stream)?;
    assert_eq!(kel.events()[0].verified_witness_count(), 2);

    let stale_body = Receipt::new(fx.aid, Number::new(1), fx.icp.said().clone()).serialize()?;
    let stale_rct = stale_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig0),
        )?),
        None,
    )?;
    assert!(matches!(
        verifier.verify_detached_receipt(&kel.events()[0], &stale_rct),
        Err(VerifyError::Receipt(ReceiptError::Stale {
            named_sn: 1,
            accepted_sn: 0
        }))
    ));

    let mut orphan_stream = mixed_stream;
    orphan_stream.extend_from_slice(&stale_rct);
    assert!(matches!(
        verifier.verify_kel_stream(&orphan_stream),
        Err(VerifyError::OrphanReceipt)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn detached_rct_couples_and_witness_receipt_set_quorum() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let fx = build_two_witness_kel()?;
    let watcher = gen_witness()?;
    let (watcher_key, watcher_prefix) = (watcher.pair, watcher.prefix);
    let icp_frame = sign_event(
        &fx.icp,
        &[(0, &fx.k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?;
    let kel = verifier.verify_kel_stream(&icp_frame)?;
    let event = &kel.events()[0];

    let rct_body = Receipt::new(fx.aid, Number::new(0), fx.icp.said().clone()).serialize()?;
    let couples = NonTransReceiptCouples::from_couples(&[
        (
            fx.w0_prefix.as_matter().clone(),
            fx.w0_key.sign(fx.icp.as_bytes())?,
        ),
        (
            watcher_prefix.as_matter().clone(),
            watcher_key.sign(fx.icp.as_bytes())?,
        ),
    ])?;
    let rct_couples = rct_body.frame_v1(None, None, Some(&couples))?;
    let verified_couples = verifier.verify_detached_receipt(event, &rct_couples)?;
    assert_eq!(
        verified_couples.witness_aids(),
        std::slice::from_ref(&fx.w0_prefix)
    );
    assert_eq!(
        verified_couples.non_witness_endorsers(),
        std::slice::from_ref(&watcher_prefix)
    );

    let mut set = WitnessReceiptSet::empty_for_event(event);
    assert_eq!(set.record(&verified_couples)?, 1);
    assert!(set.witness_index(&fx.w0_prefix).is_some());
    assert!(set.witness_index(&fx.w1_prefix).is_none());
    assert!(matches!(
        set.verify_quorum(2),
        Err(VerifyError::Receipt(ReceiptError::InsufficientReceipts {
            valid: 1,
            required: 2
        }))
    ));

    let wig0 = fx
        .w0_key
        .sign_indexed(fx.icp.as_bytes(), 0, IndexMode::CurrentOnly)?;
    let wig1 = fx
        .w1_key
        .sign_indexed(fx.icp.as_bytes(), 1, IndexMode::CurrentOnly)?;
    let rct_w0 = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig0),
        )?),
        None,
    )?;
    let rct_w1 = rct_body.frame_v1(
        None,
        Some(&WitnessIdxSigs::from_indexed_signatures(
            std::slice::from_ref(&wig1),
        )?),
        None,
    )?;
    assert_eq!(
        set.record(&verifier.verify_detached_receipt(event, &rct_w0)?)?,
        0
    );
    assert_eq!(
        set.record(&verifier.verify_detached_receipt(event, &rct_w1)?)?,
        1
    );
    set.verify_quorum(2)?;
    assert!(matches!(
        set.verify_quorum(3),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));
    Ok(())
}

struct TransferableReceiptCases<'a> {
    subj_icp_frame: &'a [u8],
    subj_event: &'a VerifiedEvent,
    end_kel: &'a VerifiedKel,
    end_aid: &'a Identifier<'static>,
    partial_rct: &'a [u8],
    full_rct: &'a [u8],
    ixn_rct: &'a [u8],
}

fn assert_transferable_receipt_cases(
    lax: Verifier,
    strict: Verifier,
    cases: &TransferableReceiptCases<'_>,
) -> TestOutcome {
    assert!(matches!(
        lax.verify_detached_receipt_with_endorsers(
            cases.subj_event,
            cases.partial_rct,
            &[cases.end_kel]
        ),
        Err(VerifyError::EndorsementThreshold(
            Rejection::MissingSignatures { verified: 1 }
        ))
    ));
    let verified = lax.verify_detached_receipt_with_endorsers(
        cases.subj_event,
        cases.full_rct,
        &[cases.end_kel],
    )?;
    assert_eq!(verified.transferable_endorsers().len(), 1);
    assert_eq!(verified.transferable_endorsers()[0].aid(), cases.end_aid);
    assert!(matches!(
        lax.verify_detached_receipt(cases.subj_event, cases.full_rct),
        Err(VerifyError::Receipt(ReceiptError::EvidenceRequired))
    ));
    // Inside a KEL stream, an unverified -F transferable receipt MUST fail closed with EvidenceRequired.
    let mut stream_with_trans_rct = cases.subj_icp_frame.to_vec();
    stream_with_trans_rct.extend_from_slice(cases.full_rct);
    assert!(matches!(
        lax.verify_kel_stream(&stream_with_trans_rct),
        Err(VerifyError::Receipt(ReceiptError::EvidenceRequired))
    ));
    assert!(matches!(
        strict.verify_detached_receipt_with_endorsers(
            cases.subj_event,
            cases.full_rct,
            &[cases.end_kel]
        ),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));
    assert!(matches!(
        lax.verify_detached_receipt_with_endorsers(
            cases.subj_event,
            cases.ixn_rct,
            &[cases.end_kel]
        ),
        Err(VerifyError::Receipt(ReceiptError::EstablishmentMismatch))
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn detached_transferable_receipt_enforces_threshold_establishment_and_policy() -> TestOutcome {
    let lax = Verifier::new(VerificationPolicy::standard());
    let strict = Verifier::new(VerificationPolicy::standard().min_witnesses(1));
    let (subj_k0, subj_k1) = (gen_key()?, gen_key()?);
    let subj_icp = InceptionBuilder::new()
        .keys(vec![subj_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![subj_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let subj_aid = subj_icp.identifier().ok_or("subj aid")?;
    let subj_icp_frame = sign_event(&subj_icp, &[(0, &subj_k0.pair)], &[])?;
    let subj_kel = lax.verify_kel_stream(&subj_icp_frame)?;

    let (end_k0, end_k1, end_k2) = (gen_key()?, gen_key()?, gen_key()?);
    let end_icp = InceptionBuilder::new()
        .keys(vec![end_k0.vk.clone(), end_k1.vk.clone()])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![end_k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let end_aid = end_icp.identifier().ok_or("end aid")?;
    let end_ixn = InteractionBuilder::new()
        .prefix(end_aid.clone())
        .prior_event_said(end_icp.said().clone())
        .sn(1)
        .build()?;
    let mut end_stream = sign_event(&end_icp, &[(0, &end_k0.pair), (1, &end_k1.pair)], &[])?;
    end_stream.extend_from_slice(&sign_event(
        &end_ixn,
        &[(0, &end_k0.pair), (1, &end_k1.pair)],
        &[],
    )?);
    let end_kel = lax.verify_kel_stream(&end_stream)?;

    let rct_body = Receipt::new(subj_aid, Number::new(0), subj_icp.said().clone()).serialize()?;
    let end_sig0 = end_k0
        .pair
        .sign_indexed(subj_icp.as_bytes(), 0, IndexMode::Both)?;
    let end_sig1 = end_k1
        .pair
        .sign_indexed(subj_icp.as_bytes(), 1, IndexMode::Both)?;
    let prefix_qb64 = match &end_aid {
        Identifier::Basic(p) => p.as_matter().to_qb64b(),
        Identifier::SelfAddressing(s) => s.as_matter().to_qb64b(),
    };
    let end_prefixer = MatterBuilder::new().from_qualified_base64(&prefix_qb64)?;
    let sn0 = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(alloc::borrow::Cow::Owned(0u128.to_be_bytes().to_vec()))?
        .build()?;
    let sn1 = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(alloc::borrow::Cow::Owned(1u128.to_be_bytes().to_vec()))?
        .build()?;

    let partial_rct = rct_body.frame_v1(
        Some(&TransIdxSigGroups::from_groups(&[(
            end_prefixer.clone(),
            sn0.clone(),
            end_icp.said().as_matter().clone(),
            ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&end_sig0))?,
        )])?),
        None,
        None,
    )?;
    let full_rct = rct_body.frame_v1(
        Some(&TransIdxSigGroups::from_groups(&[(
            end_prefixer.clone(),
            sn0,
            end_icp.said().as_matter().clone(),
            ControllerIdxSigs::from_indexed_signatures(&[end_sig0.clone(), end_sig1.clone()])?,
        )])?),
        None,
        None,
    )?;
    let ixn_rct = rct_body.frame_v1(
        Some(&TransIdxSigGroups::from_groups(&[(
            end_prefixer,
            sn1,
            end_ixn.said().as_matter().clone(),
            ControllerIdxSigs::from_indexed_signatures(&[end_sig0, end_sig1])?,
        )])?),
        None,
        None,
    )?;

    assert_transferable_receipt_cases(
        lax,
        strict,
        &TransferableReceiptCases {
            subj_icp_frame: &subj_icp_frame,
            subj_event: &subj_kel.events()[0],
            end_kel: &end_kel,
            end_aid: &end_aid,
            partial_rct: &partial_rct,
            full_rct: &full_rct,
            ixn_rct: &ixn_rct,
        },
    )
}

#[test]
#[cfg_attr(miri, ignore)]
fn hld_8_1_verify_signed_message_root_rotation_and_pathed_refusal() -> TestOutcome {
    let fx = build_two_witness_kel()?;
    let k2 = gen_key()?;
    let root_icp_frame = sign_event(
        &fx.icp,
        &[(0, &fx.k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?;
    let signed_envelope_bytes = build_signed_exn(&fx.aid, &fx.aid, &[(0, &fx.k0.pair)])?;

    // Exact HLD §8.1 DX flow.
    let policy = VerificationPolicy::standard().min_witnesses(2);
    let verified: VerifiedEnvelope =
        Verifier::new(policy).verify_signed_message(&root_icp_frame, &signed_envelope_bytes)?;
    assert_eq!(verified.signer_aid(), &fx.aid);
    assert_eq!(verified.route(), "/ipex/apply");
    assert_eq!(verified.verified_signature_count(), 1);

    // Post-rotation old-key rejection vs new-key acceptance.
    let root_rot = RotationBuilder::new()
        .prefix(fx.aid.clone())
        .prior_event_said(fx.icp.said().clone())
        .keys(vec![fx.k1.vk.clone()])
        .prior_witnesses(vec![fx.w0_prefix, fx.w1_prefix])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k2.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_threshold(2)
        .build()?;
    let mut rotated_kel = root_icp_frame.clone();
    rotated_kel.extend_from_slice(&sign_event(
        &root_rot,
        &[(0, &fx.k1.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?);

    assert!(matches!(
        Verifier::new(policy).verify_signed_message(&rotated_kel, &signed_envelope_bytes),
        Err(VerifyError::Exchange(ExchangeError::Signatures(
            Rejection::MissingSignatures { verified: 0 }
        )))
    ));
    let new_envelope = build_signed_exn(&fx.aid, &fx.aid, &[(0, &fx.k1.pair)])?;
    let verified_rot = Verifier::new(policy).verify_signed_message(&rotated_kel, &new_envelope)?;
    assert_eq!(verified_rot.key_state().sn().value(), 1);

    // Lax KEL passed to strict verify_signed_message_against fails InsufficientWitnessPolicy.
    let lax_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&root_icp_frame)?;
    assert!(matches!(
        Verifier::new(VerificationPolicy::standard().min_witnesses(3))
            .verify_signed_message_against(&lax_kel, &signed_envelope_bytes),
        Err(VerifyError::InsufficientWitnessPolicy)
    ));

    // Unverified `-L` pathed attachments fail closed.
    let pathed_envelope = build_pathed_exn(&fx.aid, &fx.k0.pair)?;
    assert!(matches!(
        Verifier::new(policy).verify_signed_message(&root_icp_frame, &pathed_envelope),
        Err(VerifyError::UnexpectedPathedAttachment)
    ));
    Ok(())
}

fn build_pathed_exn(
    issuer: &Identifier<'static>,
    signer: &KeyPair<Ed25519>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"pathed-test-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{\"action\":\"approve\"}"));
    let pathed_exn = Exn::ipex_apply(
        issuer,
        "2026-12-20T00:00:00.000000+00:00",
        "pathed",
        &schema,
        &attrs,
        issuer,
    )?
    .serialize()?;
    let outer_sig = signer.sign_indexed(pathed_exn.as_bytes(), 0, IndexMode::Both)?;
    let mut frame = pathed_exn.as_bytes().to_vec();
    frame.extend_from_slice(&CounterCodeV1::ControllerIdxSigs.encode_count_auto(1)?);
    frame.extend_from_slice(outer_sig.to_qb64().as_bytes());
    let label = MatterBuilder::new().from_qualified_base64(b"4AAB-e-a")?;
    let dummy_sig = signer.sign_indexed(b"dummy", 0, IndexMode::Both)?;
    let mut pathed_raw = label.to_qb64b();
    pathed_raw.extend_from_slice(&CounterCodeV1::ControllerIdxSigs.encode_count_auto(1)?);
    pathed_raw.extend_from_slice(dummy_sig.to_qb64().as_bytes());
    let quadlets = u32::try_from(pathed_raw.len() / 4)?;
    frame.extend_from_slice(&CounterCodeV1::PathedMaterialCouples.encode_count_auto(quadlets)?);
    frame.extend_from_slice(&pathed_raw);
    Ok(frame)
}

#[test]
#[cfg_attr(miri, ignore)]
fn hld_8_1_verify_signed_message_delegated_chain_and_unreferenced_aid_rejection() -> TestOutcome {
    let policy = VerificationPolicy::standard().min_witnesses(2);
    let fx = build_two_witness_kel()?;
    let root_icp_frame = sign_event(
        &fx.icp,
        &[(0, &fx.k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?;

    let (sub_k0, sub_k1) = (gen_key()?, gen_key()?);
    let sub_dip = DelegatedInceptionBuilder::new(fx.aid.clone())
        .keys(vec![sub_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![sub_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![fx.w0_prefix.clone(), fx.w1_prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(
        &sub_dip,
        &[(0, &sub_k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?;

    let root_anchor = InteractionBuilder::new()
        .prefix(fx.aid.clone())
        .prior_event_said(fx.icp.said().clone())
        .sn(1)
        .anchors(vec![Seal::Event {
            i: sub_aid.clone(),
            s: Number::new(0),
            d: sub_dip.said().clone(),
        }])
        .build()?;
    let mut chain_stream = root_icp_frame.clone();
    chain_stream.extend_from_slice(&sign_event(
        &root_anchor,
        &[(0, &fx.k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?);
    chain_stream.extend_from_slice(&sub_dip_frame);

    let sub_envelope = build_signed_exn(&sub_aid, &fx.aid, &[(0, &sub_k0.pair)])?;
    let verified_sub = Verifier::new(policy).verify_signed_message(&chain_stream, &sub_envelope)?;
    assert_eq!(verified_sub.signer_aid(), &sub_aid);
    assert_eq!(verified_sub.key_state().delegator(), Some(&fx.aid));

    // Wrong issuer against single KEL -> SenderMismatch.
    assert!(matches!(
        Verifier::new(policy).verify_signed_message(&root_icp_frame, &sub_envelope),
        Err(VerifyError::Exchange(ExchangeError::SenderMismatch))
    ));

    // Extra unreferenced AID in multi-AID stream -> UnreferencedDelegatorKel.
    let rogue_k0 = gen_key()?;
    let rogue_icp = InceptionBuilder::new()
        .keys(vec![rogue_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .witnesses(vec![fx.w0_prefix.clone(), fx.w1_prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let mut bloated = chain_stream;
    bloated.extend_from_slice(&sign_event(
        &rogue_icp,
        &[(0, &rogue_k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?);
    assert!(matches!(
        Verifier::new(policy).verify_signed_message(&bloated, &sub_envelope),
        Err(VerifyError::UnreferencedDelegatorKel)
    ));
    assert_depth_1_rejects_two_level_chain(
        &fx,
        &root_icp_frame,
        &root_anchor,
        &sub_aid,
        &sub_dip,
        &sub_dip_frame,
        &sub_k0,
    )
}

fn assert_depth_1_rejects_two_level_chain(
    fx: &TwoWitnessFixture,
    root_icp_frame: &[u8],
    root_anchor: &SerializedEvent,
    sub_aid: &Identifier<'static>,
    sub_dip: &SerializedEvent,
    sub_dip_frame: &[u8],
    sub_k0: &GeneratedKey,
) -> TestOutcome {
    let (leaf_k0, leaf_k1) = (gen_key()?, gen_key()?);
    let leaf_dip = DelegatedInceptionBuilder::new(sub_aid.clone())
        .keys(vec![leaf_k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![leaf_k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let leaf_aid = leaf_dip.identifier().ok_or("leaf aid")?;
    let sub_anchor = InteractionBuilder::new()
        .prefix(sub_aid.clone())
        .prior_event_said(sub_dip.said().clone())
        .sn(1)
        .anchors(vec![Seal::Event {
            i: leaf_aid.clone(),
            s: Number::new(0),
            d: leaf_dip.said().clone(),
        }])
        .build()?;
    let mut depth_stream = root_icp_frame.to_vec();
    depth_stream.extend_from_slice(&sign_event(
        root_anchor,
        &[(0, &fx.k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?);
    depth_stream.extend_from_slice(sub_dip_frame);
    depth_stream.extend_from_slice(&sign_event(
        &sub_anchor,
        &[(0, &sub_k0.pair)],
        &[(0, &fx.w0_key), (1, &fx.w1_key)],
    )?);
    depth_stream.extend_from_slice(&sign_event(&leaf_dip, &[(0, &leaf_k0.pair)], &[])?);
    let leaf_env = build_signed_exn(&leaf_aid, &fx.aid, &[(0, &leaf_k0.pair)])?;
    let depth_1 = Verifier::new(VerificationPolicy::standard().max_delegation_depth(1));
    assert!(matches!(
        depth_1.verify_signed_message(&depth_stream, &leaf_env),
        Err(VerifyError::DelegationDepthExceeded { limit: 1 })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn forged_couple_in_stream_or_detached_rct_and_cumulative_envelope_budget_fail_closed()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (k0, k1) = (gen_key()?, gen_key()?);
    let watcher = gen_witness()?;
    let attacker = gen_witness()?;

    let icp = InceptionBuilder::new()
        .keys(vec![k0.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k1.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let aid = icp.identifier().ok_or("aid")?;
    let icp_frame = sign_event(&icp, &[(0, &k0.pair)], &[])?;

    // Forged -C couple: names watcher_prefix, signed by attacker key.
    let rct_body = Receipt::new(aid.clone(), Number::new(0), icp.said().clone()).serialize()?;
    let forged_couple = NonTransReceiptCouples::from_couples(&[(
        watcher.prefix.as_matter().clone(),
        attacker.pair.sign(icp.as_bytes())?,
    )])?;
    let forged_rct_frame = rct_body.frame_v1(None, None, Some(&forged_couple))?;

    // 1. Inside a KEL stream, invalid -C couple MUST fail closed with CoupleSignature.
    let mut stream_with_forged_couple = icp_frame.clone();
    stream_with_forged_couple.extend_from_slice(&forged_rct_frame);
    assert!(matches!(
        verifier.verify_kel_stream(&stream_with_forged_couple),
        Err(VerifyError::CoupleSignature(_))
    ));

    // 2. Directly via verify_detached_receipt, invalid -C couple MUST fail closed with CoupleSignature.
    let kel = verifier.verify_kel_stream(&icp_frame)?;
    assert!(matches!(
        verifier.verify_detached_receipt(&kel.events()[0], &forged_rct_frame),
        Err(VerifyError::CoupleSignature(_))
    ));

    // 3. Single cumulative SignatureBudget across KEL + envelope in verify_signed_message.
    // KEL consumes 1 sig verification; envelope consumes 1 more -> budget of 1 MUST fail.
    let envelope = build_signed_exn(&aid, &aid, &[(0, &k0.pair)])?;
    let tight_budget = Verifier::new(VerificationPolicy::standard().max_signature_verifications(1));
    assert!(matches!(
        tight_budget.verify_signed_message(&icp_frame, &envelope),
        Err(VerifyError::SignatureVerificationLimitExceeded { limit: 1 })
    ));
    let exact_budget = Verifier::new(VerificationPolicy::standard().max_signature_verifications(2));
    assert_eq!(
        exact_budget
            .verify_signed_message(&icp_frame, &envelope)?
            .verified_signature_count(),
        1
    );
    Ok(())
}

#[test]
fn miri_exercised_delegation_receipt_and_envelope_smoke() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let root_pair = KeyPair::<Ed25519>::generate()?;
    let root_vk = VerifyingKey::from_matter(root_pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let sub_pair = KeyPair::<Ed25519>::generate()?;
    let sub_vk = VerifyingKey::from_matter(sub_pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let wit_pair = KeyPair::<Ed25519>::generate()?;
    let wit_prefix = BasicPrefix::from_matter(wit_pair.verfer(VerKeyCode::Ed25519N)?.into_static());

    let root_next = Digest::from_matter(digest(DigestCode::Blake3_512, &root_vk.to_qb64b())?);
    let root_icp = InceptionBuilder::new()
        .keys(vec![root_vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![root_next])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let root_aid = root_icp.identifier().ok_or("root aid")?;
    let root_icp_frame = sign_event(&root_icp, &[(0, &root_pair)], &[])?;

    let sub_dip = DelegatedInceptionBuilder::new(root_aid.clone())
        .keys(vec![sub_vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .witnesses(vec![wit_prefix.clone()])
        .witness_threshold(1)
        .build()?;
    let sub_aid = sub_dip.identifier().ok_or("sub aid")?;
    let sub_dip_frame = sign_event(&sub_dip, &[(0, &sub_pair)], &[(0, &wit_pair)])?;

    let root_anchor = InteractionBuilder::new()
        .prefix(root_aid.clone())
        .prior_event_said(root_icp.said().clone())
        .sn(1)
        .anchors(vec![Seal::Event {
            i: sub_aid.clone(),
            s: Number::new(0),
            d: sub_dip.said().clone(),
        }])
        .build()?;
    let root_anchor_frame = sign_event(&root_anchor, &[(0, &root_pair)], &[])?;

    let mut root_stream = root_icp_frame;
    root_stream.extend_from_slice(&root_anchor_frame);
    let root_kel = verifier.verify_kel_stream(&root_stream)?;
    let sub_kel = verifier.verify_delegated_kel_stream(&sub_dip_frame, &root_kel)?;
    assert_eq!(sub_kel.event_count(), 1);

    let rct_body =
        Receipt::new(sub_aid.clone(), Number::new(0), sub_dip.said().clone()).serialize()?;
    let couple = NonTransReceiptCouples::from_couples(&[(
        wit_prefix.as_matter().clone(),
        wit_pair.sign(sub_dip.as_bytes())?,
    )])?;
    let rct_frame = rct_body.frame_v1(None, None, Some(&couple))?;
    let verified_rct = verifier.verify_detached_receipt(&sub_kel.events()[0], &rct_frame)?;
    let mut set = WitnessReceiptSet::empty_for_event(&sub_kel.events()[0]);
    assert_eq!(set.record(&verified_rct)?, 1);
    set.verify_quorum(1)?;

    let mut chain = root_stream;
    chain.extend_from_slice(&sub_dip_frame);
    let env = build_signed_exn(&sub_aid, &root_aid, &[(0, &sub_pair)])?;
    let verified_env = verifier.verify_signed_message(&chain, &env)?;
    assert_eq!(verified_env.signer_aid(), &sub_aid);
    assert_eq!(verified_env.verified_signature_count(), 1);
    Ok(())
}

/// One detached `rct` for the fixture's inception carrying one `-C` couple per signer.
fn couple_receipt(
    fx: &TwoWitnessFixture,
    signers: &[(&BasicPrefix<'static>, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let couples = signers
        .iter()
        .map(|(prefix, key)| Ok((prefix.as_matter().clone(), key.sign(fx.icp.as_bytes())?)))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let body = Receipt::new(fx.aid.clone(), Number::new(0), fx.icp.said().clone()).serialize()?;
    Ok(body.frame_v1(
        None,
        None,
        Some(&NonTransReceiptCouples::from_couples(&couples)?),
    )?)
}

#[test]
#[cfg_attr(miri, ignore)]
fn witness_couples_in_a_stream_count_toward_the_witness_threshold() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let fx = build_two_witness_kel()?;
    let one_wig = sign_event(&fx.icp, &[(0, &fx.k0.pair)], &[(0, &fx.w0_key)])?;
    let no_wig = sign_event(&fx.icp, &[(0, &fx.k0.pair)], &[])?;

    let under_receipted = verifier.verify_kel_stream(&one_wig);
    assert!(
        matches!(
            under_receipted,
            Err(VerifyError::Rejected(
                Rejection::InsufficientWitnessReceipts {
                    valid: 1,
                    required: 2
                }
            ))
        ),
        "{under_receipted:?}"
    );

    let wig_and_couple = [
        one_wig.clone(),
        couple_receipt(&fx, &[(&fx.w1_prefix, &fx.w1_key)])?,
    ]
    .concat();
    let kel = verifier.verify_kel_stream(&wig_and_couple)?;
    let indices: Vec<u32> = kel.events()[0]
        .verified_witness_indices()
        .iter()
        .map(|index| index.value())
        .collect();
    assert_eq!(indices, [0, 1]);
    assert_eq!(kel.min_verified_toad(), 2);

    let couples_only = [
        no_wig,
        couple_receipt(
            &fx,
            &[(&fx.w0_prefix, &fx.w0_key), (&fx.w1_prefix, &fx.w1_key)],
        )?,
    ]
    .concat();
    assert_eq!(
        verifier.verify_kel_stream(&couples_only)?.events()[0].verified_witness_count(),
        2
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn stream_couple_counts_once_per_witness_and_never_for_a_non_witness() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let fx = build_two_witness_kel()?;
    let watcher = gen_witness()?;
    let one_wig = sign_event(&fx.icp, &[(0, &fx.k0.pair)], &[(0, &fx.w0_key)])?;

    for receiptor in [
        (&fx.w0_prefix, &fx.w0_key),
        (&watcher.prefix, &watcher.pair),
    ] {
        let wire = [one_wig.clone(), couple_receipt(&fx, &[receiptor])?].concat();
        let outcome = verifier.verify_kel_stream(&wire);
        assert!(
            matches!(
                outcome,
                Err(VerifyError::Rejected(
                    Rejection::InsufficientWitnessReceipts {
                        valid: 1,
                        required: 2
                    }
                ))
            ),
            "{outcome:?}"
        );
    }
    Ok(())
}
