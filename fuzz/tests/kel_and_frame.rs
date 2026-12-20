//! Bolero unified property + libFuzzer harnesses for untrusted CESR/KEL, signed envelope,
//! detached receipt, delegation, and same-sn contest parsing in `selo-verify` and `selo-core`.
//!
//! Plain `cargo test` runs deterministic corpus replay plus bounded random inputs on the
//! pinned stable toolchain; `cargo bolero test <target> --engine libfuzzer` runs
//! coverage-guided fuzzing with ASan on the pinned nightly toolchain (`nix develop .#fuzz`).

use selo_core::CesrFrame;
use selo_verify::{VerificationPolicy, Verifier};

const PINNED_ISSUER_ICP: &[u8] =
    include_bytes!("../../crates/verify/tests/corpus/issuer-icp.cesr");
const PINNED_WITNESS_QUORUM: &[u8] =
    include_bytes!("../../crates/verify/tests/corpus/witness-quorum-full.cesr");

#[test]
fn verify_kel_stream_never_panics() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(kel) = verifier.verify_kel_stream(input) {
            assert!(kel.event_count() >= 1);
            assert_eq!(kel.events().len(), kel.event_count());
            assert_eq!(kel.state().sn().value() + 1, kel.event_count() as u128);
        }
    });
}

#[test]
fn verify_signed_message_never_panics() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let Ok(pinned_kel) = verifier.verify_kel_stream(PINNED_ISSUER_ICP) else {
        panic!("pinned issuer-icp fixture must verify");
    };
    bolero::check!().for_each(|input: &[u8]| {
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
        if let Ok(receipt) = verifier.verify_detached_receipt(pinned_event, input) {
            assert_eq!(receipt.coordinate(), pinned_event.coordinate());
        }
        let _ = verifier.verify_delegated_kel_stream(input, &pinned_kel);
        let _ = verifier.verify_same_sn_contest(&pinned_kel, input, &[]);
    });
}

#[test]
fn cesr_frame_validation_never_panics() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(frame) = CesrFrame::from_single_event_default(input.to_vec()) {
            assert_eq!(frame.as_bytes(), input);
        }
    });
}
