//! Property-based invariants (`proptest`) and exact boundary regression suite for `selo-verify`.
//!
//! Proves algebraic and cryptographic invariants over whole input domains:
//! - Arbitrary untrusted byte streams never panic and reject invalid KELs/envelopes
//! - Single-bit tamper-evidence and truncation / trailing-garbage rejection across golden fixtures
//! - Stateful KEL evolution invariants (`sn` monotonicity, `min_verified_toad`, policy floors)
//! - `WitnessReceiptSet` order-independence (commutativity), idempotence, and threshold biconditional
//! - `EventCoordinate` total-order laws (`Ord`, `PartialOrd`, `Eq` consistency)
//! - Exact frame-size, coalesced-signature, detached-receipt, delegation-depth, and accessor boundaries

extern crate alloc;

use core::cmp::Ordering;

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::core::version::CesrVersion;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::FrameWorkLimits;
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use keri_codec::{
    CesrFrameLimits, DelegatedInceptionBuilder, DelegatedRotationBuilder, Exn, InceptionBuilder,
    InteractionBuilder, JsonLimits, Message, RotationBuilder, Serialize, SerializedEvent,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BasicPrefix, Digest, Identifier, Receipt, Said, Seal, SigningThreshold, VerifyingKey,
};
use proptest::prelude::*;
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, EventCoordinate, RecoveryVerdict, VerificationPolicy, Verifier,
    VerifyError, WitnessReceiptSet,
};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const ISSUER_ICP: &[u8] = include_bytes!("corpus/issuer-icp.cesr");
const ISSUER_ROT: &[u8] = include_bytes!("corpus/issuer-rot.cesr");
const MULTISIG_ICP_FULL: &[u8] = include_bytes!("corpus/multisig-icp-full.cesr");
const MULTISIG_ICP_SHARE_0: &[u8] = include_bytes!("corpus/multisig-icp-share-0.cesr");
const MULTISIG_ICP_SHARE_1: &[u8] = include_bytes!("corpus/multisig-icp-share-1.cesr");
const WITNESS_QUORUM_CONTROLLER: &[u8] = include_bytes!("corpus/witness-quorum-controller.cesr");
const WITNESS_QUORUM_FULL: &[u8] = include_bytes!("corpus/witness-quorum-full.cesr");
const WITNESS_QUORUM_RECEIPT_0: &[u8] = include_bytes!("corpus/witness-quorum-receipt-0.cesr");
const WITNESS_QUORUM_RECEIPT_2: &[u8] = include_bytes!("corpus/witness-quorum-receipt-2.cesr");

struct KeySlot {
    pair: KeyPair<Ed25519>,
    vk: VerifyingKey<'static>,
    next_digest: Digest<'static>,
}

struct WitnessSlot {
    pair: KeyPair<Ed25519>,
    prefix: BasicPrefix<'static>,
}

#[derive(Clone, Copy, Debug)]
enum LifecycleStep {
    Interact,
    Rotate { target_toad: u32 },
}

fn gen_key() -> Result<KeySlot, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let vk = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let next_digest = Digest::from_matter(digest(DigestCode::Blake3_512, &vk.to_qb64b())?);
    Ok(KeySlot {
        pair,
        vk,
        next_digest,
    })
}

fn gen_witness() -> Result<WitnessSlot, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let prefix = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519N)?.into_static());
    Ok(WitnessSlot { pair, prefix })
}

fn sign_event_frame(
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

fn build_detached_rct_wigs(
    aid: &Identifier<'static>,
    sn: u128,
    said: &Said<'static>,
    body: &[u8],
    witnesses: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let rct = Receipt::new(aid.clone(), Number::new(sn), said.clone());
    let serialized = rct.serialize()?;
    let mut wigs = Vec::with_capacity(witnesses.len());
    for &(idx, wit) in witnesses {
        wigs.push(wit.sign_indexed(body, idx, IndexMode::CurrentOnly)?);
    }
    let group = WitnessIdxSigs::from_indexed_signatures(&wigs)?;
    Ok(serialized.frame_v1(None, Some(&group), None)?)
}

fn id_qb64(id: &Identifier<'_>) -> String {
    match id {
        Identifier::Basic(basic) => basic.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn build_signed_exn_with_rp_and_prior(
    issuer: &Identifier<'static>,
    reply_to: &Identifier<'static>,
    prior: &Said<'static>,
    datetime: &str,
    signers: &[(u32, &KeyPair<Ed25519>)],
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let placeholder = "############################################";
    let issuer_s = id_qb64(issuer);
    let reply_s = id_qb64(reply_to);
    let prior_s = prior.to_qb64();
    let body_template = |size_hex: &str, said_str: &str| {
        format!(
            "{{\"v\":\"KERI10JSON{size_hex}_\",\"t\":\"exn\",\"d\":\"{said_str}\",\"i\":\"{issuer_s}\",\"rp\":\"{reply_s}\",\"p\":\"{prior_s}\",\"dt\":\"{datetime}\",\"r\":\"/selo/ping\",\"q\":{{}},\"a\":{{\"m\":\"ok\"}},\"e\":{{}}}}"
        )
    };
    let probe = body_template("000000", placeholder);
    let size_hex = format!("{:06x}", probe.len());
    let pre_said = body_template(&size_hex, placeholder);
    let computed = Said::from_matter(digest(DigestCode::Blake3_256, pre_said.as_bytes())?);
    let canonical_body = body_template(&size_hex, &computed.to_qb64()).into_bytes();

    let mut framed = canonical_body.clone();
    if signers.len() == 2 {
        framed.extend_from_slice(b"-AAC");
    } else {
        framed.extend_from_slice(b"-AAB");
    }
    for &(idx, key) in signers {
        let sig = key.sign_indexed(&canonical_body, idx, IndexMode::Both)?;
        framed.extend_from_slice(sig.to_qb64().as_bytes());
    }
    Ok((framed, canonical_body))
}

fn build_ipex_apply(
    issuer: &Identifier<'static>,
    recipient: &Identifier<'static>,
    signers: &[(u32, &KeyPair<Ed25519>)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let schema = Said::from_matter(digest(DigestCode::Blake3_256, b"selo-pbt-schema")?);
    let attrs = SadBlock::verbatim(alloc::borrow::Cow::Borrowed("{\"ok\":true}"));
    let exn = Exn::ipex_apply(
        issuer,
        "2026-12-20T00:00:00.000000+00:00",
        "property-check",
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

fn small_limits(max_body: u32, max_attach: u32, max_sigs: u16) -> CesrFrameLimits {
    CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: max_body,
            max_attachment_bytes: max_attach,
            max_attachment_groups: 64,
            max_signatures: max_sigs,
            max_nesting_depth: 8,
        },
        JsonLimits::new(1024, 32),
    )
}

fn build_synthetic_coordinate(
    is_basic: bool,
    aid_bytes: [u8; 32],
    sn: u128,
    said_bytes: [u8; 32],
) -> Result<EventCoordinate, Box<dyn std::error::Error>> {
    let aid = if is_basic {
        let matter = MatterBuilder::new()
            .with_code(VerKeyCode::Ed25519N)
            .with_raw(alloc::borrow::Cow::Owned(aid_bytes.to_vec()))?
            .build()?;
        Identifier::Basic(BasicPrefix::from_matter(matter))
    } else {
        let matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(alloc::borrow::Cow::Owned(aid_bytes.to_vec()))?
            .build()?;
        Identifier::SelfAddressing(Said::from_matter(matter))
    };
    let said_matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(alloc::borrow::Cow::Owned(said_bytes.to_vec()))?
        .build()?;
    let said = Said::from_matter(said_matter);
    let rct = Receipt::new(aid, Number::new(sn), said);
    Ok(EventCoordinate::from_receipt(&rct))
}

#[derive(Debug, Eq, PartialEq)]
struct DecodedSignature {
    index: u32,
    raw: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
struct DecodedFrameSignatures {
    body: Vec<u8>,
    sigs: Vec<DecodedSignature>,
    wigs: Vec<DecodedSignature>,
}

fn decoded_event_signatures(
    stream: &[u8],
) -> Result<Vec<DecodedFrameSignatures>, Box<dyn std::error::Error>> {
    let mut remaining = stream;
    let mut frames = Vec::new();
    while !remaining.is_empty() {
        let (message, rest) =
            Message::parse_with_genus(remaining, DEFAULT_CESR_FRAME_LIMITS, CesrVersion::V1)?;
        remaining = rest;
        if let Message::Event(ev) = message {
            frames.push(DecodedFrameSignatures {
                body: ev.body().to_vec(),
                sigs: ev
                    .sigs()
                    .iter()
                    .map(|sig| DecodedSignature {
                        index: sig.index(),
                        raw: sig.raw().to_vec(),
                    })
                    .collect(),
                wigs: ev
                    .wigs()
                    .iter()
                    .map(|wig| DecodedSignature {
                        index: wig.index(),
                        raw: wig.raw().to_vec(),
                    })
                    .collect(),
            });
        }
    }
    Ok(frames)
}

fn lifecycle_step_strategy() -> impl Strategy<Value = LifecycleStep> {
    prop_oneof![
        Just(LifecycleStep::Interact),
        (1u32..=2u32).prop_map(|target_toad| LifecycleStep::Rotate { target_toad }),
    ]
}

fn run_lifecycle_property(initial_toad: u32, steps: &[LifecycleStep]) -> Result<(), TestCaseError> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let w0 = gen_witness().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let w1 = gen_witness().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let wit_prefixes = vec![w0.prefix.clone(), w1.prefix.clone()];
    let wit_signers = [(0, &w0.pair), (1, &w1.pair)];

    let mut cur_key = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let mut next_key = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let icp = InceptionBuilder::new()
        .keys(vec![cur_key.vk.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_key.next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(wit_prefixes.clone())
        .witness_threshold(initial_toad)
        .build()
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let aid = Identifier::SelfAddressing(icp.said().clone());
    let mut prior_said = icp.said().clone();
    let mut stream = sign_event_frame(&icp, &[(0, &cur_key.pair)], &wit_signers)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let mut expected_min_toad = initial_toad;

    for (idx, step) in steps.iter().enumerate() {
        let sn = u128::try_from(idx + 1).map_err(|e| TestCaseError::fail(e.to_string()))?;
        match *step {
            LifecycleStep::Interact => {
                let ixn = InteractionBuilder::new()
                    .prefix(aid.clone())
                    .prior_event_said(prior_said.clone())
                    .sn(sn)
                    .build()
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prior_said = ixn.said().clone();
                let frame = sign_event_frame(&ixn, &[(0, &cur_key.pair)], &wit_signers)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                stream.extend_from_slice(&frame);
            }
            LifecycleStep::Rotate { target_toad } => {
                let future_key = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
                let rot = RotationBuilder::new()
                    .prefix(aid.clone())
                    .prior_event_said(prior_said.clone())
                    .keys(vec![next_key.vk.clone()])
                    .prior_witnesses(wit_prefixes.clone())
                    .sn(sn)
                    .threshold(SigningThreshold::Simple(1))
                    .next_keys(vec![future_key.next_digest.clone()])
                    .next_threshold(SigningThreshold::Simple(1))
                    .witness_threshold(target_toad)
                    .build()
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                cur_key = next_key;
                next_key = future_key;
                prior_said = rot.said().clone();
                expected_min_toad = expected_min_toad.min(target_toad);
                let frame = sign_event_frame(&rot, &[(0, &cur_key.pair)], &wit_signers)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                stream.extend_from_slice(&frame);
            }
        }
    }

    let kel = verifier
        .verify_kel_stream(&stream)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let expected_events = 1 + steps.len();
    prop_assert_eq!(kel.event_count(), expected_events);
    prop_assert_eq!(kel.state().sn().value(), steps.len() as u128);
    prop_assert_eq!(kel.min_verified_toad(), expected_min_toad);
    for (pos, ev) in kel.events().iter().enumerate() {
        prop_assert_eq!(ev.coordinate().sn().value(), pos as u128);
    }

    let exact_policy = Verifier::new(
        VerificationPolicy::standard()
            .min_witnesses(expected_min_toad)
            .max_stream_events(expected_events),
    );
    prop_assert!(exact_policy.verify_kel_stream(&stream).is_ok());

    let stricter_wit =
        Verifier::new(VerificationPolicy::standard().min_witnesses(expected_min_toad + 1));
    let wit_rejected = matches!(
        stricter_wit.verify_kel_stream(&stream),
        Err(VerifyError::InsufficientWitnessPolicy)
    );
    prop_assert!(wit_rejected);

    if expected_events > 1 {
        let stricter_events =
            Verifier::new(VerificationPolicy::standard().max_stream_events(expected_events - 1));
        let limit_rejected = matches!(
            stricter_events.verify_kel_stream(&stream),
            Err(VerifyError::EventLimitExceeded { limit }) if limit == expected_events - 1
        );
        prop_assert!(limit_rejected);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    #[cfg_attr(miri, ignore)]
    fn arbitrary_bytes_never_panic_and_reject_untrusted_kel_and_envelopes(
        kel_bytes in prop::collection::vec(any::<u8>(), 0..256),
        env_bytes in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let kel_outcome = verifier.verify_kel_stream(&kel_bytes);
        prop_assert!(kel_outcome.is_err());
        if kel_bytes.is_empty() {
            prop_assert!(matches!(kel_outcome, Err(VerifyError::FrameSize)));
        }

        let env_outcome = verifier.verify_signed_message(&kel_bytes, &env_bytes);
        prop_assert!(env_outcome.is_err());
        if env_bytes.is_empty() {
            prop_assert!(matches!(env_outcome, Err(VerifyError::FrameSize)));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mutated_or_truncated_golden_kel_preserves_tamper_evidence(
        fixture_idx in 0usize..4usize,
        raw_offset in any::<usize>(),
        flip_mask in 1u8..=u8::MAX,
    ) {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let fixtures: [&[u8]; 4] = [
            ISSUER_ICP,
            ISSUER_ROT,
            WITNESS_QUORUM_FULL,
            MULTISIG_ICP_FULL,
        ];
        let mut base = Vec::new();
        if fixture_idx == 1 {
            base.extend_from_slice(ISSUER_ICP);
            base.extend_from_slice(ISSUER_ROT);
        } else {
            base.extend_from_slice(fixtures[fixture_idx]);
        }
        let base_kel = verifier
            .verify_kel_stream(&base)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Strict canonical body tamper-evidence: flipping ANY byte in a signed JSON
        // body (covering both events in the 2-event stream) MUST ALWAYS fail verification.
        let target_event_idx = raw_offset % base_kel.events().len();
        let body_start = if target_event_idx == 1 {
            ISSUER_ICP.len()
        } else {
            0
        };
        let body_len = base_kel.events()[target_event_idx].body_bytes().len();
        let body_pos = body_start + (raw_offset % body_len);
        let mut flipped_body = base.clone();
        flipped_body[body_pos] ^= flip_mask;
        prop_assert!(verifier.verify_kel_stream(&flipped_body).is_err());

        // 2. Whole-stream cryptographic tamper-evidence: mutating any byte anywhere in
        // the stream MUST fail closed unless every decoded body, signer/witness index,
        // and 64-byte raw cryptographic signature remains byte-for-byte identical
        // (i.e. only non-payload CESR alignment bits or equivalent Ed25519 mode tags).
        let pos = raw_offset % base.len();
        let mut flipped = base.clone();
        flipped[pos] ^= flip_mask;
        if let Ok(mutated_kel) = verifier.verify_kel_stream(&flipped) {
            let base_decoded = decoded_event_signatures(&base)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let flipped_decoded = decoded_event_signatures(&flipped)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(flipped_decoded, base_decoded);
            prop_assert_eq!(mutated_kel.event_count(), base_kel.event_count());
            prop_assert_eq!(mutated_kel.min_verified_toad(), base_kel.min_verified_toad());
        }

        // 3. Truncation: every proper prefix fails except exact frame boundaries of
        // multi-event streams.
        let truncated = &base[..pos];
        if fixture_idx == 1 && pos == ISSUER_ICP.len() {
            let prefix_kel = verifier
                .verify_kel_stream(truncated)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(prefix_kel.event_count(), 1);
            prop_assert!(prefix_kel.event_count() < base_kel.event_count());
        } else {
            prop_assert!(verifier.verify_kel_stream(truncated).is_err());
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn random_valid_kel_lifecycles_preserve_monotonicity_and_toad_floor(
        initial_toad in 1u32..=2u32,
        steps in prop::collection::vec(lifecycle_step_strategy(), 0..=4),
    ) {
        run_lifecycle_property(initial_toad, &steps)?;
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn witness_receipt_set_is_commutative_and_idempotent(
        indices in prop::collection::vec(0usize..3usize, 0..10),
        policy_min in 0u32..=4u32,
    ) {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let k0 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let k1 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let w0 = gen_witness().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let w1 = gen_witness().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let w2 = gen_witness().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let icp = InceptionBuilder::new()
            .keys(vec![k0.vk])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![k1.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .witnesses(vec![w0.prefix.clone(), w1.prefix.clone(), w2.prefix.clone()])
            .witness_threshold(2)
            .build()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let full_frame = sign_event_frame(&icp, &[(0, &k0.pair)], &[(0, &w0.pair), (1, &w1.pair)])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let kel = verifier
            .verify_kel_stream(&full_frame)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let event = &kel.events()[0];

        let wit_pairs = [&w0.pair, &w1.pair, &w2.pair];
        let mut verified_receipts = Vec::with_capacity(3);
        for (idx, wit) in wit_pairs.iter().enumerate() {
            let rct_bytes = build_detached_rct_wigs(
                event.coordinate().aid(),
                0,
                event.coordinate().said(),
                event.body_bytes(),
                &[(u32::try_from(idx).map_err(|e| TestCaseError::fail(e.to_string()))?, *wit)],
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let verified_rct = verifier
                .verify_detached_receipt(event, &rct_bytes)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            verified_receipts.push(verified_rct);
        }

        let mut forward = WitnessReceiptSet::empty_for_event(event);
        for &idx in &indices {
            forward
                .record(&verified_receipts[idx])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        let mut reversed = WitnessReceiptSet::empty_for_event(event);
        for &idx in indices.iter().rev() {
            reversed
                .record(&verified_receipts[idx])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }

        let distinct: alloc::collections::BTreeSet<usize> = indices.iter().copied().collect();
        prop_assert_eq!(forward.verified_count(), distinct.len());
        prop_assert_eq!(reversed.verified_count(), distinct.len());
        prop_assert_eq!(forward.witness_aids(), reversed.witness_aids());
        let expected_ok = distinct.len() >= 2 && 2 >= policy_min;
        prop_assert_eq!(forward.verify_quorum(policy_min).is_ok(), expected_ok);
        prop_assert_eq!(reversed.verify_quorum(policy_min).is_ok(), expected_ok);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn event_coordinate_satisfies_strict_total_order_laws(
        a_basic in any::<bool>(),
        a_aid in any::<[u8; 32]>(),
        a_sn in any::<u128>(),
        a_said in any::<[u8; 32]>(),
        b_basic in any::<bool>(),
        b_aid in any::<[u8; 32]>(),
        b_sn in any::<u128>(),
        b_said in any::<[u8; 32]>(),
        c_basic in any::<bool>(),
        c_aid in any::<[u8; 32]>(),
        c_sn in any::<u128>(),
        c_said in any::<[u8; 32]>(),
    ) {
        let a = build_synthetic_coordinate(a_basic, a_aid, a_sn, a_said)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let b = build_synthetic_coordinate(b_basic, b_aid, b_sn, b_said)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let c = build_synthetic_coordinate(c_basic, c_aid, c_sn, c_said)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(a.cmp(&a), Ordering::Equal);
        prop_assert_eq!(a.partial_cmp(&a), Some(Ordering::Equal));
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        prop_assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
        prop_assert_eq!(a == b, a.cmp(&b) == Ordering::Equal);
        if a <= b && b <= c {
            prop_assert!(a <= c);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn verification_policy_clamps_bounds_consistently(
        min_wit in any::<u32>(),
        max_events in 0usize..1024usize,
        max_frames in 0usize..1024usize,
        max_depth in 0usize..128usize,
        max_sigs in 0usize..4096usize,
    ) {
        let policy = VerificationPolicy::standard()
            .min_witnesses(min_wit)
            .max_stream_events(max_events)
            .max_stream_frames(max_frames)
            .max_delegation_depth(max_depth)
            .max_signature_verifications(max_sigs);
        prop_assert_eq!(policy.min_witness_count(), min_wit);
        prop_assert_eq!(policy.max_stream_event_count(), max_events.max(1));
        prop_assert_eq!(policy.max_stream_frame_count(), max_frames.max(1));
        prop_assert_eq!(policy.max_delegation_depth_limit(), max_depth.max(1));
        prop_assert_eq!(policy.max_signature_verification_count(), max_sigs.max(1));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn delegated_anchor_lookup_matches_first_seen_event_across_mixed_seals(
        prefix_ixns in 0usize..3usize,
        suffix_ixns in 0usize..2usize,
    ) {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let root_k0 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root_k1 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let child_k0 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let child_k1 = gen_key().map_err(|e| TestCaseError::fail(e.to_string()))?;

        let root_icp = InceptionBuilder::new()
            .keys(vec![root_k0.vk])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![root_k1.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root_aid = Identifier::SelfAddressing(root_icp.said().clone());
        let child_dip = DelegatedInceptionBuilder::new(root_aid.clone())
            .keys(vec![child_k0.vk])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![child_k1.next_digest])
            .next_threshold(SigningThreshold::Simple(1))
            .build()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let child_aid = Identifier::SelfAddressing(child_dip.said().clone());

        let mut root_stream = sign_event_frame(&root_icp, &[(0, &root_k0.pair)], &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut prior = root_icp.said().clone();
        let mut sn = 1u128;
        let unrelated_digest = Said::from_matter(
            digest(DigestCode::Blake3_256, b"unrelated-digest-seal")
                .map_err(|e| TestCaseError::fail(e.to_string()))?,
        );

        for _ in 0..prefix_ixns {
            let decoy = InteractionBuilder::new()
                .prefix(root_aid.clone())
                .prior_event_said(prior.clone())
                .sn(sn)
                .anchors(vec![Seal::Digest {
                    d: unrelated_digest.clone(),
                }])
                .build()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prior = decoy.said().clone();
            sn += 1;
            let frame = sign_event_frame(&decoy, &[(0, &root_k0.pair)], &[])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            root_stream.extend_from_slice(&frame);
        }

        let expected_anchor_sn = sn;
        let anchor_ixn = InteractionBuilder::new()
            .prefix(root_aid.clone())
            .prior_event_said(prior.clone())
            .sn(sn)
            .anchors(vec![
                Seal::Digest {
                    d: unrelated_digest.clone(),
                },
                Seal::Event {
                    i: child_aid.clone(),
                    s: Number::new(0),
                    d: child_dip.said().clone(),
                },
            ])
            .build()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prior = anchor_ixn.said().clone();
        sn += 1;
        let anchor_frame = sign_event_frame(&anchor_ixn, &[(0, &root_k0.pair)], &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        root_stream.extend_from_slice(&anchor_frame);

        for _ in 0..suffix_ixns {
            let repeat_anchor = InteractionBuilder::new()
                .prefix(root_aid.clone())
                .prior_event_said(prior.clone())
                .sn(sn)
                .anchors(vec![Seal::Event {
                    i: child_aid.clone(),
                    s: Number::new(0),
                    d: child_dip.said().clone(),
                }])
                .build()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prior = repeat_anchor.said().clone();
            sn += 1;
            let frame = sign_event_frame(&repeat_anchor, &[(0, &root_k0.pair)], &[])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            root_stream.extend_from_slice(&frame);
        }

        let root_kel = verifier
            .verify_kel_stream(&root_stream)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let child_frame = sign_event_frame(&child_dip, &[(0, &child_k0.pair)], &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let child_kel = verifier
            .verify_delegated_kel_stream(&child_frame, &root_kel)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let anchor_coord = child_kel.events()[0].delegation_anchor();
        prop_assert!(anchor_coord.is_some());
        if let Some(coord) = anchor_coord {
            prop_assert_eq!(coord.sn().value(), expected_anchor_sn);
            prop_assert_eq!(coord.said(), anchor_ixn.said());
        }
    }
}

#[test]
fn two_event_stream_truncation_accepts_exact_frame_boundary_and_rejects_adjacent_cuts()
-> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let two_events = concat_slices(&[ISSUER_ICP, ISSUER_ROT]);
    let boundary = ISSUER_ICP.len();

    assert!(
        verifier
            .verify_kel_stream(&two_events[..boundary - 1])
            .is_err()
    );
    let prefix = verifier.verify_kel_stream(&two_events[..boundary])?;
    assert_eq!(prefix.event_count(), 1);
    assert!(
        verifier
            .verify_kel_stream(&two_events[..=boundary])
            .is_err()
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn verified_envelope_accessors_report_multisig_toad_reply_to_and_prior() -> TestOutcome {
    let k0 = gen_key()?;
    let k1 = gen_key()?;
    let next = gen_key()?;
    let w0 = gen_witness()?;
    let w1 = gen_witness()?;

    let icp = InceptionBuilder::new()
        .keys(vec![k0.vk, k1.vk])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![next.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0.prefix, w1.prefix])
        .witness_threshold(2)
        .build()?;
    let aid = Identifier::SelfAddressing(icp.said().clone());
    let kel_bytes = sign_event_frame(
        &icp,
        &[(0, &k0.pair), (1, &k1.pair)],
        &[(0, &w0.pair), (1, &w1.pair)],
    )?;
    let prior = Said::from_matter(digest(DigestCode::Blake3_256, b"prior-exchange")?);
    let datetime = "2026-12-20T01:23:45.000000+00:00";
    let (exn_frame, expected_body) = build_signed_exn_with_rp_and_prior(
        &aid,
        &aid,
        &prior,
        datetime,
        &[(0, &k0.pair), (1, &k1.pair)],
    )?;

    let verifier = Verifier::new(VerificationPolicy::standard().min_witnesses(2));
    let envelope = verifier.verify_signed_message(&kel_bytes, &exn_frame)?;
    assert_eq!(envelope.datetime(), datetime);
    assert_eq!(envelope.reply_to(), Some(&aid));
    assert_eq!(envelope.prior(), Some(&prior));
    assert_eq!(envelope.body_bytes(), expected_body.as_slice());
    assert_eq!(envelope.min_verified_toad(), 2);
    assert_eq!(envelope.verified_signature_count(), 2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn exact_stream_and_envelope_size_boundaries() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel = verifier.verify_kel_stream(ISSUER_ICP)?;

    let tiny_stream =
        Verifier::new(VerificationPolicy::standard().with_frame_limits(small_limits(2, 2, 16)));
    assert!(matches!(
        tiny_stream.verify_kel_stream(&[b'x'; 128]),
        Err(VerifyError::Message(_))
    ));
    assert!(matches!(
        tiny_stream.verify_kel_stream(&[b'x'; 130]),
        Err(VerifyError::FrameSize)
    ));

    let tiny_frame =
        Verifier::new(VerificationPolicy::standard().with_frame_limits(small_limits(32, 32, 16)));
    let exact_64 = [b'x'; 64];
    let over_66 = [b'x'; 66];

    assert!(matches!(
        tiny_frame.verify_signed_message_against(&kel, &[]),
        Err(VerifyError::FrameSize)
    ));
    assert!(matches!(
        tiny_frame.verify_signed_message_against(&kel, &exact_64),
        Err(VerifyError::EnvelopeWire(_))
    ));
    assert!(matches!(
        tiny_frame.verify_signed_message_against(&kel, &over_66),
        Err(VerifyError::FrameSize)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn exact_receipt_and_contest_size_boundaries() -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel = verifier.verify_kel_stream(ISSUER_ICP)?;
    let event = &kel.events()[0];

    let tiny_frame =
        Verifier::new(VerificationPolicy::standard().with_frame_limits(small_limits(32, 32, 16)));
    let exact_64 = [b'x'; 64];
    let over_66 = [b'x'; 66];

    assert!(matches!(
        tiny_frame.verify_detached_receipt(event, &[]),
        Err(VerifyError::FrameSize)
    ));
    assert!(matches!(
        tiny_frame.verify_detached_receipt(event, &exact_64),
        Err(VerifyError::ReceiptWire(_))
    ));
    assert!(matches!(
        tiny_frame.verify_detached_receipt(event, &over_66),
        Err(VerifyError::FrameSize)
    ));

    assert!(matches!(
        tiny_frame.verify_same_sn_contest(&kel, &[], &[]),
        Err(VerifyError::FrameSize)
    ));
    assert!(matches!(
        tiny_frame.verify_same_sn_contest(&kel, &exact_64, &[]),
        Err(VerifyError::EventWire(_))
    ));
    assert!(matches!(
        tiny_frame.verify_same_sn_contest(&kel, &over_66, &[]),
        Err(VerifyError::FrameSize)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn coalesced_sigs_wigs_and_detached_receipt_signature_limits_at_exact_boundaries() -> TestOutcome {
    let mut split_ms = Vec::new();
    split_ms.extend_from_slice(MULTISIG_ICP_SHARE_0);
    split_ms.extend_from_slice(MULTISIG_ICP_SHARE_1);
    let exact_two_sigs = Verifier::new(
        VerificationPolicy::standard().with_frame_limits(small_limits(1_048_576, 1_048_576, 2)),
    );
    assert!(exact_two_sigs.verify_kel_stream(&split_ms).is_ok());

    let mut detached_two = Vec::new();
    detached_two.extend_from_slice(WITNESS_QUORUM_CONTROLLER);
    detached_two.extend_from_slice(WITNESS_QUORUM_RECEIPT_0);
    detached_two.extend_from_slice(WITNESS_QUORUM_RECEIPT_2);
    assert!(exact_two_sigs.verify_kel_stream(&detached_two).is_ok());

    let k0 = gen_key()?;
    let k1 = gen_key()?;
    let w0 = gen_witness()?;
    let w1 = gen_witness()?;
    let icp = InceptionBuilder::new()
        .keys(vec![k0.vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![k1.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w0.prefix.clone(), w1.prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let aid = Identifier::SelfAddressing(icp.said().clone());
    let said = icp.said().clone();

    let share_w0 = sign_event_frame(&icp, &[(0, &k0.pair)], &[(0, &w0.pair)])?;
    let share_w1 = sign_event_frame(&icp, &[(0, &k0.pair)], &[(1, &w1.pair)])?;
    let mut split_wigs_exact = Vec::new();
    split_wigs_exact.extend_from_slice(&share_w0);
    split_wigs_exact.extend_from_slice(&share_w1);
    assert!(exact_two_sigs.verify_kel_stream(&split_wigs_exact).is_ok());

    let share_both_a = sign_event_frame(&icp, &[(0, &k0.pair)], &[(0, &w0.pair), (1, &w1.pair)])?;
    let share_both_b = sign_event_frame(&icp, &[(0, &k0.pair)], &[(0, &w0.pair), (1, &w1.pair)])?;
    let mut split_wigs_over = Vec::new();
    split_wigs_over.extend_from_slice(&share_both_a);
    split_wigs_over.extend_from_slice(&share_both_b);
    let max_three_sigs = Verifier::new(
        VerificationPolicy::standard().with_frame_limits(small_limits(1_048_576, 1_048_576, 3)),
    );
    assert!(matches!(
        max_three_sigs.verify_kel_stream(&split_wigs_over),
        Err(VerifyError::SignatureLimitExceeded { limit: 3 })
    ));

    let ctrl_only = sign_event_frame(&icp, &[(0, &k0.pair)], &[])?;
    let rct_pair = build_detached_rct_wigs(
        &aid,
        0,
        &said,
        icp.as_bytes(),
        &[(0, &w0.pair), (1, &w1.pair)],
    )?;
    let mut detached_exact = Vec::new();
    detached_exact.extend_from_slice(&ctrl_only);
    detached_exact.extend_from_slice(&rct_pair);
    assert!(exact_two_sigs.verify_kel_stream(&detached_exact).is_ok());

    let mut detached_over = detached_exact;
    detached_over.extend_from_slice(&rct_pair);
    assert!(matches!(
        exact_two_sigs.verify_kel_stream(&detached_over),
        Err(VerifyError::SignatureLimitExceeded { limit: 2 })
    ));
    Ok(())
}

struct MultiAidFixture {
    child_aid: Identifier<'static>,
    depth1_stream: Vec<u8>,
    three_aid_stream: Vec<u8>,
    coalesced_root: Vec<u8>,
    full_root: Vec<u8>,
    full_child: Vec<u8>,
    child_drt_frame: Vec<u8>,
    root_envelope: Vec<u8>,
    child_envelope: Vec<u8>,
    grand_envelope: Vec<u8>,
}

fn concat_slices(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn build_multi_aid_fixture() -> Result<MultiAidFixture, Box<dyn std::error::Error>> {
    let root_k0 = gen_key()?;
    let root_k1 = gen_key()?;
    let root_wit0 = gen_witness()?;
    let root_wit1 = gen_witness()?;
    let child_k0 = gen_key()?;
    let child_k1 = gen_key()?;
    let child_k2 = gen_key()?;
    let child_wit0 = gen_witness()?;
    let child_wit1 = gen_witness()?;
    let grand_k0 = gen_key()?;
    let grand_k1 = gen_key()?;

    let root_icp = InceptionBuilder::new()
        .keys(vec![root_k0.vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![root_k1.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![root_wit0.prefix.clone(), root_wit1.prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let root_aid = Identifier::SelfAddressing(root_icp.said().clone());

    let child_dip = DelegatedInceptionBuilder::new(root_aid.clone())
        .keys(vec![child_k0.vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![child_k1.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![child_wit0.prefix.clone(), child_wit1.prefix.clone()])
        .witness_threshold(2)
        .build()?;
    let child_aid = Identifier::SelfAddressing(child_dip.said().clone());
    let root_anchor_dip = InteractionBuilder::new()
        .prefix(root_aid.clone())
        .prior_event_said(root_icp.said().clone())
        .sn(1)
        .anchors(vec![Seal::Event {
            i: child_aid.clone(),
            s: Number::new(0),
            d: child_dip.said().clone(),
        }])
        .build()?;

    let child_drt = DelegatedRotationBuilder::new()
        .prefix(child_aid.clone())
        .prior_event_said(child_dip.said().clone())
        .keys(vec![child_k1.vk])
        .prior_witnesses(vec![child_wit0.prefix.clone(), child_wit1.prefix.clone()])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![child_k2.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_threshold(2)
        .build()?;
    let root_anchor_drt = InteractionBuilder::new()
        .prefix(root_aid.clone())
        .prior_event_said(root_anchor_dip.said().clone())
        .sn(2)
        .anchors(vec![Seal::Event {
            i: child_aid.clone(),
            s: Number::new(1),
            d: child_drt.said().clone(),
        }])
        .build()?;

    let grand_dip = DelegatedInceptionBuilder::new(child_aid.clone())
        .keys(vec![grand_k0.vk])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![grand_k1.next_digest])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let grand_aid = Identifier::SelfAddressing(grand_dip.said().clone());

    let rw = [(0, &root_wit0.pair), (1, &root_wit1.pair)];
    let cw = [(0, &child_wit0.pair), (1, &child_wit1.pair)];
    let root_icp_f = sign_event_frame(&root_icp, &[(0, &root_k0.pair)], &rw)?;
    let root_anchor_dip_f = sign_event_frame(&root_anchor_dip, &[(0, &root_k0.pair)], &rw)?;
    let root_anchor_drt_f = sign_event_frame(&root_anchor_drt, &[(0, &root_k0.pair)], &rw)?;
    let child_dip_f = sign_event_frame(&child_dip, &[(0, &child_k0.pair)], &cw)?;
    let child_drt_frame = sign_event_frame(&child_drt, &[(0, &child_k1.pair)], &cw)?;
    let grand_dip_f = sign_event_frame(&grand_dip, &[(0, &grand_k0.pair)], &[])?;

    let split_a = sign_event_frame(&root_icp, &[(0, &root_k0.pair)], &[(0, &root_wit0.pair)])?;
    let split_b = sign_event_frame(&root_icp, &[(0, &root_k0.pair)], &[(1, &root_wit1.pair)])?;

    Ok(MultiAidFixture {
        root_envelope: build_ipex_apply(&root_aid, &child_aid, &[(0, &root_k0.pair)])?,
        child_envelope: build_ipex_apply(&child_aid, &root_aid, &[(0, &child_k0.pair)])?,
        grand_envelope: build_ipex_apply(&grand_aid, &root_aid, &[(0, &grand_k0.pair)])?,
        child_aid,
        depth1_stream: concat_slices(&[&root_icp_f, &root_anchor_dip_f, &child_dip_f]),
        three_aid_stream: concat_slices(&[
            &root_icp_f,
            &root_anchor_dip_f,
            &child_dip_f,
            &grand_dip_f,
        ]),
        coalesced_root: concat_slices(&[&split_a, &split_b]),
        full_root: concat_slices(&[&root_icp_f, &root_anchor_dip_f, &root_anchor_drt_f]),
        full_child: concat_slices(&[&child_dip_f, &child_drt_frame]),
        child_drt_frame,
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn multi_aid_envelope_depth_event_limits_witness_margin_and_contest_depth() -> TestOutcome {
    let fx = build_multi_aid_fixture()?;
    let exact_depth1 = Verifier::new(
        VerificationPolicy::standard()
            .max_delegation_depth(1)
            .min_witnesses(1)
            .max_stream_events(3),
    );
    let env = exact_depth1.verify_signed_message(&fx.depth1_stream, &fx.child_envelope)?;
    assert_eq!(env.signer_aid(), &fx.child_aid);

    let max_one_event = Verifier::new(VerificationPolicy::standard().max_stream_events(1));
    let max_two_events = Verifier::new(VerificationPolicy::standard().max_stream_events(2));
    assert!(matches!(
        max_two_events.verify_signed_message(&fx.depth1_stream, &fx.child_envelope),
        Err(VerifyError::EventLimitExceeded { limit: 2 })
    ));
    assert!(
        max_one_event
            .verify_signed_message(&fx.coalesced_root, &fx.root_envelope)
            .is_ok()
    );

    assert!(matches!(
        exact_depth1.verify_signed_message(&fx.three_aid_stream, &fx.grand_envelope),
        Err(VerifyError::DelegationDepthExceeded { limit: 1 })
    ));

    let root_kel = exact_depth1.verify_kel_stream(&fx.full_root)?;
    let child_kel = exact_depth1.verify_delegated_kel_stream(&fx.full_child, &root_kel)?;
    let verdict =
        exact_depth1.verify_same_sn_contest(&child_kel, &fx.child_drt_frame, &[&root_kel])?;
    assert_eq!(verdict, RecoveryVerdict::Duplicate);

    let receipt_set = WitnessReceiptSet::for_event(&root_kel.events()[0]);
    assert_eq!(receipt_set.verified_count(), 2);
    receipt_set.verify_quorum(2)?;
    assert_eq!(
        exact_depth1.policy().frame_limits(),
        DEFAULT_CESR_FRAME_LIMITS
    );
    Ok(())
}
