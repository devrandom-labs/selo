//! One submitted or committed frame, parsed as a signed key event.

use keri::Signed;
use keri_codec::ParsedCesrFrame;
use selo_core::CesrFrame;
use selo_verify::{VerificationPolicy, Verifier, VerifyError};

/// Parse `frame` as exactly one signed key event, sharing its buffer.
pub(super) fn parse_key_event(frame: &CesrFrame) -> Result<ParsedCesrFrame, VerifyError> {
    Verifier::new(VerificationPolicy::standard()).parse_event_frame(frame.shared().clone())
}

/// The event of `frame` with the bytes its signatures cover and the signatures themselves.
///
/// The frame parser produced the event from exactly the body bytes it reports, which is the
/// association the validating fold requires its host to assert.
pub(super) fn signed_view(frame: &ParsedCesrFrame) -> Signed<'_> {
    Signed::from_host_asserted_parts(
        frame.event(),
        frame.body(),
        frame.controller_sigs().to_vec(),
        frame.witness_sigs().to_vec(),
    )
}
