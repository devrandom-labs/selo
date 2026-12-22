//! Distinct, well-formed identifiers and frames for the scenarios of a law.

use bytes::Bytes;
use selo_core::{CesrFrame, ControllerAid, EventSaid};

use crate::settlement::ConformanceError;

/// The 40 characters that complete a 44-character digest after its code, family and tag.
const DIGEST_TAIL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The bytes of every sample frame.
const FRAME_BYTES: usize = 8;

fn digest_qb64(family: char, tag: u8) -> String {
    format!("E{family}{:02}{DIGEST_TAIL}", tag % 100)
}

/// The controller numbered `tag`; tags below 100 name distinct controllers.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] if the identifier is not well formed.
pub fn controller(tag: u8) -> Result<ControllerAid, ConformanceError> {
    Ok(ControllerAid::parse(&digest_qb64('A', tag))?)
}

/// The event SAID numbered `tag`; tags below 100 name distinct events.
///
/// # Errors
/// Returns [`ConformanceError::Sample`] if the SAID is not well formed.
pub fn event_said(tag: u8) -> Result<EventSaid, ConformanceError> {
    Ok(EventSaid::parse(&digest_qb64('B', tag))?)
}

/// A frame filled with `fill`; frames of different fills differ.
///
/// # Errors
/// Returns [`ConformanceError::SampleFrame`] if the frame is refused.
pub fn frame(fill: u8) -> Result<CesrFrame, ConformanceError> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; FRAME_BYTES]))?)
}
