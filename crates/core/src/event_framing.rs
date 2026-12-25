//! Framing of one controller-signed key event into a bounded wire frame, and
//! parsing of exactly one key event or peer exchange frame back.

use alloc::boxed::Box;

use bytes::Bytes;
use cesr::core::primitives::Siger;
use cesr::core::version::CesrVersion;
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{
    CesrFrameLimits, EventMessage, EventMessageError, ExnMessage, JsonLimits, SerializedEvent,
};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;

use crate::CesrFrame;
use crate::custody::Signer;
use crate::error::{ControllerError, FrameValidationError};

/// Parse `frame` as exactly one key event message, reading its attachments under the CESR
/// genus 1.00 code table and, if that fails, under genus 2.00.
///
/// A stored frame carries no genus marker: the genus belongs to the stream a frame was
/// taken from. The two code tables disagree on every attachment counter a signed key event
/// carries, so a frame written in one genus does not read in the other, and whichever
/// reading is taken the caller still checks the signatures it yields.
pub(crate) fn parse_single_event_message(
    frame: &[u8],
) -> Result<EventMessage<'_>, FrameValidationError> {
    let read_in = |genus| EventMessage::parse_with_genus(frame, DEFAULT_CESR_FRAME_LIMITS, genus);
    let (message, rest) = read_in(CesrVersion::V1).or_else(|genus_1| {
        read_in(CesrVersion::V2).map_err(|genus_2| FrameValidationError::Wire {
            genus_1: Box::new(genus_1),
            genus_2: Box::new(genus_2),
        })
    })?;
    if !rest.is_empty() {
        return Err(FrameValidationError::TrailingBytes);
    }
    Ok(message)
}

/// Parse `frame` as exactly one peer exchange (`exn`) message, bounding its body by `json`.
///
/// Both code tables are tried, for the reason [`parse_single_event_message`] gives.
pub(crate) fn parse_single_exchange_message(
    frame: &[u8],
    json: JsonLimits,
) -> Result<ExnMessage<'_>, FrameValidationError> {
    let limits = CesrFrameLimits::new(DEFAULT_CESR_FRAME_LIMITS.work, json);
    let read_in = |genus| ExnMessage::parse_with_genus(frame, limits, genus);
    let (message, rest) = read_in(CesrVersion::V1).or_else(|genus_1| {
        read_in(CesrVersion::V2).map_err(|genus_2| exchange_wire_error(genus_1, genus_2))
    })?;
    if !rest.is_empty() {
        return Err(FrameValidationError::TrailingBytes);
    }
    Ok(message)
}

fn exchange_wire_error(
    genus_1: EventMessageError,
    genus_2: EventMessageError,
) -> FrameValidationError {
    FrameValidationError::ExchangeWire {
        genus_1: Box::new(genus_1),
        genus_2: Box::new(genus_2),
    }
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
