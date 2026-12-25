//! Bolero unified property + libFuzzer harnesses for untrusted CESR/KEL, signed envelope,
//! detached receipt, delegation, and same-sn contest parsing in `selo-verify` and `selo-core`.
//!
//! Plain `cargo test` runs deterministic corpus replay plus bounded random inputs on the
//! pinned stable toolchain; `cargo bolero test <target> --engine libfuzzer` runs
//! coverage-guided fuzzing with ASan on the pinned nightly toolchain (`nix develop .#fuzz`).

use bytes::Bytes;
use selo_core::{
    Argon2Params, CesrFrame, CommandSaid, DeviceNodeAid, EnvelopeContext, EnvelopeSaid,
    InfraNodeAid, KelCommitProof, PendingRotation, PromotionReceipt, PushTeaserContext,
    RecoveryCard, RecoveryKit, RecoveryPassphrase, RecoverySecretKey, RotationCommandId,
    RotationLedger, RotationPhase, SealedPushTeaser, SealedRelayEnvelope, SecretSeed, SenderAid,
    SenderAuthority, SequenceNo, WakeClass, XWingEncryptionKeyring, XWingKeyPair, XWingKeyPurpose,
    XWingPublicKey, open_push_teaser, open_relay,
};
use selo_test_support::BoundedAllocTracker;
use selo_verify::{VerificationPolicy, Verifier};

#[global_allocator]
static ALLOC: BoundedAllocTracker = BoundedAllocTracker::system();

/// Asserts that processing untrusted `input_len` bytes never triggers super-linear
/// heap amplification (pre-allocation OOM bombs, Zero-Gaming Lock G5).
/// PQ ML-DSA/SLH-DSA/X-Wing stack+heap workspaces fit well inside `64 * len + 512 KiB`.
fn assert_fuzz_alloc_budget(win: selo_test_support::AllocWindow, input_len: usize) {
    if let Err(err) = ALLOC.check_linear_budget(win, input_len, 64, 512 * 1024) {
        panic!("fuzz OOM budget exceeded: {err:?}");
    }
}

const PINNED_ISSUER_ICP: &[u8] = include_bytes!("../../crates/verify/tests/corpus/issuer-icp.cesr");
const PINNED_WITNESS_QUORUM: &[u8] =
    include_bytes!("../../crates/verify/tests/corpus/witness-quorum-full.cesr");

#[test]
fn verify_kel_stream_never_panics() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        if let Ok(kel) = verifier.verify_kel_stream(input) {
            assert!(kel.event_count() >= 1);
            assert_eq!(kel.events().len(), kel.event_count());
            assert_eq!(kel.state().sn().value() + 1, kel.event_count() as u128);
        }
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn verify_signed_message_never_panics() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let Ok(pinned_kel) = verifier.verify_kel_stream(PINNED_ISSUER_ICP) else {
        panic!("pinned issuer-icp fixture must verify");
    };
    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        // Consume a 2-byte little-endian split offset so `kel_part` can start with `{`
        // and span arbitrary multi-hundred-byte lengths without byte-0 aliasing.
        if let Some((header, payload)) = input.split_first_chunk::<2>() {
            let split = usize::from(u16::from_le_bytes(*header)) % payload.len().saturating_add(1);
            let (kel_part, env_part) = payload.split_at(split);
            if let Ok(env) = verifier.verify_signed_message(kel_part, env_part) {
                assert!(env.verified_signature_count() >= 1);
            }
        }

        // Exercise both full `verify_signed_message` (stream parsing + envelope auth) and
        // `verify_signed_message_against` directly against a valid pinned KEL.
        if let Ok(env) = verifier.verify_signed_message(PINNED_ISSUER_ICP, input) {
            assert_eq!(env.signer_aid(), pinned_kel.state().prefix());
            assert!(env.verified_signature_count() >= 1);
        }
        if let Ok(env) = verifier.verify_signed_message_against(&pinned_kel, input) {
            assert_eq!(env.signer_aid(), pinned_kel.state().prefix());
            assert!(env.verified_signature_count() >= 1);
        }
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn verify_receipt_delegation_and_contest_never_panic() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let Ok(pinned_kel) = verifier.verify_kel_stream(PINNED_WITNESS_QUORUM) else {
        panic!("pinned witness-quorum fixture must verify");
    };
    let pinned_event = &pinned_kel.events()[0];
    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        if let Ok(receipt) = verifier.verify_detached_receipt(pinned_event, input) {
            assert_eq!(receipt.coordinate(), pinned_event.coordinate());
        }
        let _ = verifier.verify_delegated_kel_stream(input, &pinned_kel);
        let _ = verifier.verify_same_sn_contest(&pinned_kel, input, &[]);
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn cesr_frame_validation_never_panics() {
    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        if let Ok(frame) = CesrFrame::new(Bytes::copy_from_slice(input)) {
            assert_eq!(frame.as_bytes(), input);
        }
        let _ = serde_json::from_slice::<CesrFrame>(input);
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn pending_rotation_and_ledger_never_panic() {
    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        if let Ok(pending) = serde_json::from_slice::<PendingRotation>(input) {
            assert!(pending.next_sn() >= SequenceNo::new(1));
            assert!(!pending.promotion_ticket().as_bytes().is_empty());
        }

        let mut ledger = RotationLedger::at_inception();
        for chunk in input.chunks_exact(4) {
            let mut cmd_bytes = [0u8; 16];
            cmd_bytes[0] = chunk[1].max(1);
            let Ok(cmd) = RotationCommandId::new(cmd_bytes) else {
                continue;
            };
            let before = ledger;
            let proof = if chunk[2] & 1 == 0 {
                KelCommitProof::NotCommitted
            } else {
                KelCommitProof::Committed
            };
            let sn = SequenceNo::new(
                before
                    .committed_sn()
                    .value()
                    .saturating_add(u128::from(chunk[3] & 3)),
            );
            match chunk[0] & 3 {
                0 => {
                    let _ = ledger.prepare(cmd, sn);
                    assert_eq!(ledger.active_generation(), before.active_generation());
                }
                1 => {
                    if let Ok(PromotionReceipt::Promoted) = ledger.finalize(cmd, sn, proof) {
                        assert_eq!(proof, KelCommitProof::Committed);
                        assert_eq!(ledger.active_generation(), before.active_generation() + 1);
                        assert!(matches!(ledger.phase(), RotationPhase::Idle { .. }));
                    }
                }
                2 => {
                    let _ = ledger.abandon(cmd, proof);
                    assert_eq!(ledger.active_generation(), before.active_generation());
                }
                _ => {
                    let _ = ledger.record_verified_interaction(sn);
                    assert_eq!(ledger.active_generation(), before.active_generation());
                }
            }
        }
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn xwing_relay_and_push_teaser_never_panic() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let Ok(sender_kel) = verifier.verify_kel_stream(PINNED_ISSUER_ICP) else {
        panic!("pinned issuer-icp fixture must verify");
    };
    let prefix = sender_kel.state().prefix().clone().into_static();
    let sender_aid = SenderAid::new(prefix.clone());
    let Ok(recipient_node) = DeviceNodeAid::new(prefix) else {
        panic!("pinned issuer-icp fixture must be a self-addressing identifier");
    };
    let Ok(command_id) = CommandSaid::derive(&sender_aid, &recipient_node, b"fuzz-cmd") else {
        panic!("command id derivation must succeed");
    };
    let ctx = EnvelopeContext::new(
        sender_aid,
        recipient_node,
        command_id,
        WakeClass::UserActionRequired,
    );
    let teaser_envelope_said = EnvelopeSaid::new(ctx.command_said().as_said().clone());
    let teaser_ctx = PushTeaserContext::new(ctx.clone(), teaser_envelope_said);

    let mut relay_seed_bytes = [0x21u8; 32];
    let Ok(relay_seed) = SecretSeed::from_bytes(&mut relay_seed_bytes) else {
        panic!("non-zero seed");
    };
    let Ok(relay_keypair) = XWingKeyPair::from_seed(XWingKeyPurpose::RelayEnvelope, relay_seed)
    else {
        panic!("fixed non-zero relay seed must derive valid X-Wing keypair");
    };
    let relay_ring = XWingEncryptionKeyring::new(relay_keypair);

    let mut push_seed_bytes = [0x42u8; 32];
    let Ok(push_seed) = SecretSeed::from_bytes(&mut push_seed_bytes) else {
        panic!("non-zero seed");
    };
    let Ok(push_keypair) = XWingKeyPair::from_seed(XWingKeyPurpose::PushTeaser, push_seed) else {
        panic!("fixed non-zero push seed must derive valid X-Wing keypair");
    };
    let push_ring = XWingEncryptionKeyring::new(push_keypair);

    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        let _ = XWingPublicKey::from_bytes(XWingKeyPurpose::RelayEnvelope, input);
        let _ = XWingPublicKey::from_bytes(XWingKeyPurpose::PushTeaser, input);
        let _ = serde_json::from_slice::<XWingPublicKey>(input);
        let _ = serde_json::from_slice::<EnvelopeContext>(input);
        let _ = serde_json::from_slice::<CommandSaid>(input);
        let _ = serde_json::from_slice::<SealedRelayEnvelope>(input);
        let _ = serde_json::from_slice::<SealedPushTeaser>(input);

        if let Ok(text) = core::str::from_utf8(input) {
            let _ = CommandSaid::parse(text);
            let _ = InfraNodeAid::parse(text);
        }

        if let Ok(sealed) = SealedRelayEnvelope::from_bytes(Bytes::copy_from_slice(input)) {
            let _ = open_relay(
                &ctx,
                &relay_ring,
                SenderAuthority::VerifiedKel(&sender_kel),
                &sealed,
            );
        }
        if let Ok(sealed) = SealedPushTeaser::from_bytes(Bytes::copy_from_slice(input)) {
            assert!(sealed.as_bytes().len() <= selo_core::MAX_PUSH_TEASER_WIRE_BYTES);
            let _ = open_push_teaser(
                &teaser_ctx,
                &push_ring,
                SenderAuthority::VerifiedKel(&sender_kel),
                &sealed,
            );
        }

        // Also craft valid-header / active-key-ID frames so libFuzzer reaches XWingRejectNonContrib::decap
        // and AesGcm256::open without having to guess the 16-byte constant-time recipient_key_id.
        if input.len() >= selo_core::MIN_SEALED_WIRE_BYTES - 18 {
            let mut relay_wire = Vec::with_capacity(18 + input.len());
            relay_wire.push(0x01);
            relay_wire.push(0x01);
            relay_wire.extend_from_slice(relay_ring.active_key_id().as_bytes());
            relay_wire.extend_from_slice(input);
            if let Ok(sealed) = SealedRelayEnvelope::from_bytes(Bytes::from(relay_wire)) {
                let _ = open_relay(
                    &ctx,
                    &relay_ring,
                    SenderAuthority::VerifiedKel(&sender_kel),
                    &sealed,
                );
            }

            let push_slice = &input[..input.len().min(selo_core::MAX_PUSH_TEASER_WIRE_BYTES - 18)];
            let mut push_wire = Vec::with_capacity(18 + push_slice.len());
            push_wire.push(0x01);
            push_wire.push(0x02);
            push_wire.extend_from_slice(push_ring.active_key_id().as_bytes());
            push_wire.extend_from_slice(push_slice);
            if let Ok(sealed) = SealedPushTeaser::from_bytes(Bytes::from(push_wire)) {
                let _ = open_push_teaser(
                    &teaser_ctx,
                    &push_ring,
                    SenderAuthority::VerifiedKel(&sender_kel),
                    &sealed,
                );
            }
        }
        assert_fuzz_alloc_budget(win, input.len());
    });
}

#[test]
fn recovery_kit_and_card_never_panic() {
    const BECH32_CHARS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    bolero::check!().for_each(|input: &[u8]| {
        let win = ALLOC.reset_window();
        if let Ok(kit) = RecoveryKit::from_wire_bytes(input) {
            assert_eq!(kit.to_wire_bytes(), input);
        }
        let _ = serde_json::from_slice::<RecoveryKit>(input);
        let _ = serde_json::from_slice::<Argon2Params>(input);

        let mut pass_buf = input.to_vec();
        let _ = RecoveryPassphrase::from_utf8_bytes(&mut pass_buf);
        assert!(pass_buf.iter().all(|&b| b == 0));

        if let Some((key_chunk, _)) = input.split_first_chunk::<32>() {
            let mut key_buf = *key_chunk;
            let _ = RecoverySecretKey::from_bytes(&mut key_buf);
            assert_eq!(key_buf, [0u8; 32]);
        }

        if let Ok(text) = core::str::from_utf8(input) {
            if let Ok(card) = RecoveryCard::from_bech32m(text) {
                assert_eq!(card.to_bech32m().len(), 69);
            }
            if let Ok(sk) = RecoverySecretKey::from_bech32m(text) {
                assert_eq!(sk.to_bech32m().len(), 67);
            }
        }

        // Structured SRK1 header prefixes: both minimal (5-byte) and valid fixed 94-byte
        // header so libFuzzer reaches AID, BLAKE3-512 commitment, and ciphertext parsing.
        let mut srk_wire = Vec::with_capacity(5 + input.len());
        srk_wire.extend_from_slice(b"SRK1\x01");
        srk_wire.extend_from_slice(input);
        if let Ok(kit) = RecoveryKit::from_wire_bytes(&srk_wire) {
            assert_eq!(kit.to_wire_bytes(), srk_wire);
        }

        let constrained = Argon2Params::constrained();
        let mut srk_deep = Vec::with_capacity(94 + input.len());
        srk_deep.extend_from_slice(b"SRK1\x01\x01");
        srk_deep.extend_from_slice(&constrained.memory_kib().to_be_bytes());
        srk_deep.extend_from_slice(&constrained.iterations().to_be_bytes());
        srk_deep.extend_from_slice(&constrained.parallelism().to_be_bytes());
        srk_deep.extend_from_slice(&[0x11u8; 32]);
        srk_deep.extend_from_slice(&[0x22u8; 12]);
        srk_deep.extend_from_slice(&[0x33u8; 32]);
        srk_deep.extend_from_slice(input);
        if let Ok(kit) = RecoveryKit::from_wire_bytes(&srk_deep) {
            assert_eq!(kit.to_wire_bytes(), srk_deep);
        }

        // Structured Bech32m card & secret-key bodies to hammer checksum + typo locator.
        if input.len() >= 61 {
            let mut card_str = String::with_capacity(69);
            card_str.push_str("selorec1");
            for &b in &input[..61] {
                card_str.push(BECH32_CHARS[usize::from(b & 31)] as char);
            }
            let _ = RecoveryCard::from_bech32m(&card_str);

            let mut sk_str = String::with_capacity(67);
            sk_str.push_str("selokey1");
            for &b in &input[..59] {
                sk_str.push(BECH32_CHARS[usize::from(b & 31)] as char);
            }
            let _ = RecoverySecretKey::from_bech32m(&sk_str);
        }
        assert_fuzz_alloc_budget(win, input.len());
    });
}
