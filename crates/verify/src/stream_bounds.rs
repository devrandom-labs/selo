//! Byte and frame-count bounds applied to untrusted CESR input before it is parsed.

use crate::VerificationPolicy;
use crate::error::VerifyError;

/// Maximal frame bodies one KEL stream may span before it is refused unparsed.
const STREAM_BODY_BOUNDS: u64 = 64;

/// Whether `input` is non-empty and no longer than `max_bytes`; an unrepresentable
/// length or bound refuses the input.
fn within_byte_bound(input: &[u8], max_bytes: Option<u64>) -> bool {
    let Ok(input_bytes) = u64::try_from(input.len()) else {
        return false;
    };
    input_bytes > 0 && max_bytes.is_some_and(|bound| input_bytes <= bound)
}

/// Refuse an empty stream or one longer than 64 maximal frame bodies.
pub(crate) fn check_stream_size(
    policy: VerificationPolicy,
    stream: &[u8],
) -> Result<(), VerifyError> {
    let max_stream_bytes =
        u64::from(policy.frame_limits().work.max_body_bytes).checked_mul(STREAM_BODY_BOUNDS);
    if within_byte_bound(stream, max_stream_bytes) {
        Ok(())
    } else {
        Err(VerifyError::FrameSize)
    }
}

/// Refuse an empty frame or one longer than a maximal body plus maximal attachments.
pub(crate) fn check_frame_size(
    policy: VerificationPolicy,
    frame: &[u8],
) -> Result<(), VerifyError> {
    let work = policy.frame_limits().work;
    let max_frame_bytes =
        u64::from(work.max_body_bytes).checked_add(u64::from(work.max_attachment_bytes));
    if within_byte_bound(frame, max_frame_bytes) {
        Ok(())
    } else {
        Err(VerifyError::FrameSize)
    }
}

/// Refuse an empty attachment-free body or one longer than a maximal frame body.
pub(crate) fn check_body_size(policy: VerificationPolicy, body: &[u8]) -> Result<(), VerifyError> {
    let max_body_bytes = Some(u64::from(policy.frame_limits().work.max_body_bytes));
    if within_byte_bound(body, max_body_bytes) {
        Ok(())
    } else {
        Err(VerifyError::FrameSize)
    }
}

/// Sum of signature attachment `counts`, refused when it overflows or exceeds `limit`.
pub(crate) fn bounded_signature_count(
    counts: &[usize],
    limit: usize,
) -> Result<usize, VerifyError> {
    counts
        .iter()
        .try_fold(0usize, |total, count| total.checked_add(*count))
        .filter(|total| *total <= limit)
        .ok_or(VerifyError::SignatureLimitExceeded { limit })
}

/// Raw CESR frame count limit exceeded while streaming a KEL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameLimitExceeded {
    pub(crate) limit: usize,
}

impl From<FrameLimitExceeded> for VerifyError {
    fn from(err: FrameLimitExceeded) -> Self {
        Self::FrameLimitExceeded { limit: err.limit }
    }
}

/// Count one more raw frame, refusing the frame that would exceed `limit`.
pub(crate) const fn increment_frame_count(
    raw_frames: usize,
    limit: usize,
) -> Result<usize, FrameLimitExceeded> {
    match raw_frames.checked_add(1) {
        Some(counted) if raw_frames < limit => Ok(counted),
        _ => Err(FrameLimitExceeded { limit }),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{FrameLimitExceeded, increment_frame_count};

    #[kani::proof]
    fn proof_increment_frame_count_strict_bound() {
        let raw_frames: usize = kani::any();
        let limit: usize = kani::any();

        match increment_frame_count(raw_frames, limit) {
            Ok(next) => {
                assert!(raw_frames < limit);
                assert_eq!(next, raw_frames + 1);
                assert!(next <= limit);
            }
            Err(FrameLimitExceeded { limit: reported }) => {
                assert!(raw_frames >= limit);
                assert_eq!(reported, limit);
            }
        }
    }
}
