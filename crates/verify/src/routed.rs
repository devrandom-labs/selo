//! Signed routed messages (`qry`, `rpy`): BADA discovery judgment and KRAM
//! request timeliness over one bounded, exactly-framed message.

use keri::{
    AuthenticatedLogsQuery, DiscoveryJudge, DiscoveryVerdict, KeyStateSnapshot, KramAcceptance,
    KramPolicy, KramRequest, KramTransaction, ReplyVersion, UtcTimestamp,
};
use keri_codec::RoutedMessage;

use crate::VerificationPolicy;
use crate::error::{RequestFramingError, VerifyError};
use crate::kel::SignatureBudget;
use crate::stream_bounds::check_frame_size;

/// Accepted state a host supplies to judge one signed discovery reply.
///
/// Every field is evidence the host already accepted; an absent field makes a
/// reply that needs it wait rather than fail.
#[derive(Clone, Copy, Debug)]
pub struct ReplyEvidence<'a> {
    /// The signer's key state as of the establishment event its attachment names.
    pub historical_signer: Option<&'a KeyStateSnapshot>,
    /// The current key state of the identifier a key-state notice reports on.
    pub accepted_subject: Option<&'a KeyStateSnapshot>,
    /// Version of the reply last accepted for the same route and owner.
    pub previous: Option<ReplyVersion>,
}

/// Clock, cache, and key-state evidence a host supplies to judge one signed
/// request's timeliness.
#[derive(Clone, Copy, Debug)]
pub struct TimelinessEvidence<'a> {
    /// Drift and lag windows the request is held to.
    pub policy: &'a KramPolicy,
    /// The host's current instant.
    pub now: UtcTimestamp,
    /// The sender's current accepted key state.
    pub sender_state: Option<&'a KeyStateSnapshot>,
    /// Datetime of the request last accepted under this request's cache key.
    pub cached: Option<UtcTimestamp>,
    /// Whether the request stands alone or belongs to an exchange transaction.
    pub transaction: KramTransaction,
}

/// Parse `signed` as exactly one routed message and charge its attached
/// signatures against the policy's verification budget.
fn parse_single_routed(
    policy: VerificationPolicy,
    signed: &[u8],
) -> Result<RoutedMessage<'_>, VerifyError> {
    check_frame_size(policy, signed)?;
    let (message, rest) =
        RoutedMessage::parse_with_genus(signed, policy.frame_limits(), policy.genus())
            .map_err(VerifyError::RoutedWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    let limit = policy.max_signature_verification_count();
    let attached = message
        .transferable_signers()
        .iter()
        .try_fold(message.nontransferable_signers().len(), |total, group| {
            total.checked_add(group.signatures().len())
        })
        .ok_or(VerifyError::SignatureVerificationLimitExceeded { limit })?;
    SignatureBudget::new(limit).consume(attached)?;
    Ok(message)
}

pub(crate) fn judge_reply(
    policy: VerificationPolicy,
    signed_reply: &[u8],
    evidence: ReplyEvidence<'_>,
) -> Result<DiscoveryVerdict, VerifyError> {
    let message = parse_single_routed(policy, signed_reply)?;
    let historical_signer = evidence.historical_signer.map(KeyStateSnapshot::view);
    let accepted_subject = evidence.accepted_subject.map(KeyStateSnapshot::view);
    DiscoveryJudge::reply(
        &message,
        historical_signer.as_ref(),
        accepted_subject.as_ref(),
        evidence.previous,
    )
    .map_err(VerifyError::Discovery)
}

pub(crate) fn authenticate_query(
    policy: VerificationPolicy,
    signed_query: &[u8],
    historical_signer: Option<&KeyStateSnapshot>,
) -> Result<AuthenticatedLogsQuery, VerifyError> {
    let message = parse_single_routed(policy, signed_query)?;
    let historical_signer = historical_signer.map(KeyStateSnapshot::view);
    DiscoveryJudge::query(&message, historical_signer.as_ref()).map_err(VerifyError::Discovery)
}

pub(crate) fn judge_timeliness(
    policy: VerificationPolicy,
    signed_request: &[u8],
    evidence: TimelinessEvidence<'_>,
) -> Result<KramAcceptance, VerifyError> {
    let message = parse_single_routed(policy, signed_request)?;
    let sender = message
        .routed()
        .revision()
        .sender()
        .ok_or(RequestFramingError::NoSender)?;
    let signatures = match (
        message.nontransferable_signers(),
        message.transferable_signers(),
    ) {
        ([], [group]) if group.receiptor() == sender => group.signatures(),
        ([], [_other]) => return Err(RequestFramingError::SignerIsNotSender.into()),
        (_, []) => return Err(RequestFramingError::NoTransferableSigner.into()),
        _ => return Err(RequestFramingError::AmbiguousSigner.into()),
    };
    let sender_state = evidence.sender_state.map(KeyStateSnapshot::view);
    KramRequest {
        sender,
        body: message.body(),
        datetime: message.routed().datetime(),
        signatures,
        transaction: evidence.transaction,
    }
    .judge(
        evidence.policy,
        evidence.now,
        sender_state.as_ref(),
        evidence.cached,
    )
    .map_err(VerifyError::Timeliness)
}
