//! Framing of one controller-signed key event into a bounded wire frame, and
//! parsing of exactly one such frame back.

use bytes::Bytes;
use cesr::core::primitives::Siger;
use cesr::core::version::CesrVersion;
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{EventMessage, SerializedEvent};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;

use crate::CesrFrame;
use crate::custody::Signer;
use crate::error::{ControllerError, FrameValidationError};

/// Parse `frame` as exactly one key event message whose attachments are framed
/// in CESR genus 1.00, the genus [`frame_with_single_sig`] writes.
pub(crate) fn parse_single_event_message(
    frame: &[u8],
) -> Result<EventMessage<'_>, FrameValidationError> {
    let (message, rest) =
        EventMessage::parse_with_genus(frame, DEFAULT_CESR_FRAME_LIMITS, CesrVersion::V1)
            .map_err(|source| FrameValidationError::Wire { source })?;
    if !rest.is_empty() {
        return Err(FrameValidationError::TrailingBytes);
    }
    Ok(message)
}

pub(crate) fn sign_and_frame_event<S: Signer>(
    serialized: &SerializedEvent,
    signer: &S,
    index: u32,
    ondex: Option<u32>,
) -> Result<CesrFrame, ControllerError<S::Error>> {
    let sig = signer
        .sign_indexed(serialized.as_bytes(), index, ondex)
        .map_err(|source| ControllerError::Custody { source })?;
    frame_with_single_sig(serialized, &sig)
}

pub(crate) fn frame_with_single_sig<E: core::error::Error>(
    serialized: &SerializedEvent,
    sig: &Siger<'_>,
) -> Result<CesrFrame, ControllerError<E>> {
    let sigs = ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(sig))
        .map_err(|source| ControllerError::SignatureGroup { source })?;
    let raw = serialized
        .frame_v1(&sigs, None)
        .map_err(|source| ControllerError::WireFraming { source })?;
    CesrFrame::new(Bytes::from(raw)).map_err(|source| ControllerError::Frame { source })
}
