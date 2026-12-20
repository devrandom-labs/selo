//! Bolero fuzz targets for untrusted CESR/KEL parsing in `selo-verify` and `selo-core`.
//!
//! Plain `cargo test` runs deterministic corpus replay plus bounded random inputs
//! on the pinned stable toolchain; `cargo bolero test <target> --engine libfuzzer`
//! runs coverage-guided fuzzing with ASan on the pinned nightly toolchain.

use selo_core::CesrFrame;
use selo_verify::{VerificationPolicy, Verifier};

#[test]
fn verify_kel_stream_never_panics() {
    let verifier = Verifier::new(VerificationPolicy::standard());
    bolero::check!().for_each(|input: &[u8]| {
        let _ = verifier.verify_kel_stream(input);
    });
}

#[test]
fn cesr_frame_validation_never_panics() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = CesrFrame::from_single_event_default(input.to_vec());
    });
}
