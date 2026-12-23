//! Raw HTTP+CESR framing (`application/cesr` + `CESR-ATTACHMENT` preservation) and
//! KRAM timeliness verification (`keri::KramPolicy` / `KramRequest`) for `selo-gateway`.

use bytes::BytesMut;
use keri::{KramAcceptance, KramError, KramPolicy, KramRequest};
use selo_core::{CesrFrame, FrameValidationError};

/// Canonical MIME media type for raw KERI/CESR event streams.
pub const CESR_CONTENT_TYPE: &str = "application/cesr";

/// Raw HTTP header carrying CESR attachments alongside a KERI event body (HLD §6 & §9).
pub const CESR_ATTACHMENT_HEADER: &str = "cesr-attachment";

/// Failure parsing or authenticating an HTTP+CESR request.
#[derive(Debug, thiserror::Error)]
pub enum CesrHttpError {
    /// HTTP body (plus optional `CESR-ATTACHMENT` header) did not form a valid [`CesrFrame`].
    #[error("invalid CESR HTTP frame: {0}")]
    InvalidFrame(#[from] FrameValidationError),
    /// KRAM timeliness/signature check failed.
    #[error("KRAM timeliness verification refused: {0}")]
    KramRefused(#[from] KramError),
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
    let mut combined = BytesMut::with_capacity(body.len().saturating_add(extra));
    combined.extend_from_slice(body);
    if let Some(attachment) = attachment_header {
        combined.extend_from_slice(attachment);
    }
    Ok(CesrFrame::new(combined.freeze())?)
}

/// Verify KRAM timeliness and controller signatures on an authenticated KERI request
/// directly through `keri::KramRequest::judge`.
///
/// # Errors
/// Returns [`CesrHttpError::KramRefused`] if the timestamp is stale, replayed, or unsigned.
pub fn verify_kram_timeliness(
    request: &KramRequest<'_>,
    policy: &KramPolicy,
    now: keri::UtcTimestamp,
    sender_state: Option<&keri::KeyState<'_>>,
    prior_seen: Option<keri::UtcTimestamp>,
) -> Result<KramAcceptance, CesrHttpError> {
    Ok(request.judge(policy, now, sender_state, prior_seen)?)
}
