//! Raw HTTP+CESR framing (`application/cesr` + `CESR-ATTACHMENT` preservation)
//! for `selo-gateway`.

use bytes::BytesMut;
use selo_core::{CesrFrame, FrameValidationError, HIGH_ASSURANCE_MAX_FRAME_BYTES};

/// Canonical MIME media type for raw KERI/CESR event streams.
pub const CESR_CONTENT_TYPE: &str = "application/cesr";

/// Raw HTTP header carrying CESR attachments alongside a KERI event body (HLD §6 & §9).
pub const CESR_ATTACHMENT_HEADER: &str = "cesr-attachment";

/// Failure parsing or validating an HTTP+CESR request.
#[derive(Debug, thiserror::Error)]
pub enum CesrHttpError {
    /// HTTP body (plus optional `CESR-ATTACHMENT` header) did not form a valid [`CesrFrame`].
    #[error("invalid CESR HTTP frame: {0}")]
    InvalidFrame(#[from] FrameValidationError),
    /// HTTP `Content-Type` header was missing or not `application/cesr`.
    #[error("unsupported media type: expected application/cesr")]
    UnsupportedMediaType,
    /// More than one `CESR-ATTACHMENT` header was supplied.
    #[error("duplicate CESR-ATTACHMENT header is forbidden")]
    DuplicateAttachmentHeader,
}

/// Validate that the `Content-Type` header names `application/cesr` (ignoring optional
/// media-type parameters such as `; charset=utf-8`).
///
/// # Errors
/// Returns [`CesrHttpError::UnsupportedMediaType`] if the header is absent or has any
/// other media type.
pub fn validate_cesr_content_type(content_type: Option<&str>) -> Result<(), CesrHttpError> {
    let Some(raw) = content_type else {
        return Err(CesrHttpError::UnsupportedMediaType);
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case(CESR_CONTENT_TYPE) {
        Ok(())
    } else {
        Err(CesrHttpError::UnsupportedMediaType)
    }
}

/// Reassemble an HTTP request's raw `body` and optional `CESR-ATTACHMENT` header verbatim
/// into a validated [`CesrFrame`] (zero JSON wrapping or attachment stripping).
///
/// # Errors
/// Returns [`CesrHttpError::InvalidFrame`] if the assembled bytes violate Selo frame bounds.
pub fn combine_cesr_body_and_attachment(
    body: &[u8],
    attachment_header: Option<&[u8]>,
) -> Result<CesrFrame, CesrHttpError> {
    let extra = attachment_header.map_or(0, <[u8]>::len);
    let total = body
        .len()
        .checked_add(extra)
        .ok_or(FrameValidationError::Oversize { len: usize::MAX })?;
    if total > HIGH_ASSURANCE_MAX_FRAME_BYTES {
        return Err(CesrHttpError::InvalidFrame(
            FrameValidationError::Oversize { len: total },
        ));
    }
    let mut combined = BytesMut::with_capacity(total);
    combined.extend_from_slice(body);
    if let Some(attachment) = attachment_header {
        combined.extend_from_slice(attachment);
    }
    Ok(CesrFrame::new(combined.freeze())?)
}
