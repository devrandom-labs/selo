//! Typed verification errors preserving full upstream cryptographic and wire causes.

use cesr::crypto::VerificationError;
use keri::{EvidenceError, ExchangeError, ReceiptError, Rejection};
use keri_codec::{EventMessageError, MessageError, ReceiptMessageError};
use keri_events::{MessageType, Said};

/// Failure returned when verifying untrusted KERI CESR bytes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// Input frame or stream was empty or exceeded the configured byte bound.
    #[error("CESR frame or stream is empty or exceeds size limit")]
    FrameSize,
    /// Input stream exceeded the configured maximum distinct event count.
    #[error("KEL stream exceeds maximum event limit ({limit})")]
    EventLimitExceeded {
        /// Configured distinct event ceiling.
        limit: usize,
    },
    /// Input stream exceeded the configured maximum raw frame count.
    #[error("KEL stream exceeds maximum frame limit ({limit})")]
    FrameLimitExceeded {
        /// Configured raw frame ceiling.
        limit: usize,
    },
    /// Merged signatures or receipts for one event exceeded the configured per-event bound.
    #[error("event exceeds maximum signature attachment limit ({limit})")]
    SignatureLimitExceeded {
        /// Configured per-event signature ceiling.
        limit: usize,
    },
    /// Cumulative cryptographic signature verifications exceeded the configured policy budget.
    #[error("stream exceeds maximum signature verification budget ({limit})")]
    SignatureVerificationLimitExceeded {
        /// Configured signature verification budget.
        limit: usize,
    },
    /// Multi-AID delegation chain exceeded the configured maximum depth.
    #[error("delegation chain exceeds maximum depth ({limit})")]
    DelegationDepthExceeded {
        /// Configured maximum delegation depth.
        limit: usize,
    },
    /// Single-frame input contained trailing bytes after the parsed message.
    #[error("CESR frame contained trailing bytes after a single message")]
    TrailingBytes,
    /// Canonical JSON or CESR attachment decoding failed for a single event frame.
    #[error("{0}")]
    EventWire(#[source] EventMessageError),
    /// Canonical JSON or CESR attachment decoding failed for a signed exchange envelope.
    #[error("{0}")]
    EnvelopeWire(#[source] EventMessageError),
    /// Mixed-stream CESR message decoding failed.
    #[error("{0}")]
    Message(#[source] MessageError),
    /// Detached receipt message decoding failed.
    #[error("{0}")]
    ReceiptWire(#[source] ReceiptMessageError),
    /// Stream contained a KERI message kind unsupported in KEL verification.
    #[error("unexpected KERI message type in stream: {kind:?}")]
    UnexpectedMessageKind {
        /// Unsupported KERI message ilk encountered in the stream.
        kind: MessageType,
    },
    /// Signed exchange envelope carried unverified `-L` pathed attachments.
    #[error("signed exchange envelope contains unverified pathed attachments")]
    UnexpectedPathedAttachment,
    /// Parsed exchange envelope lacked a verified SAID.
    #[error("signed exchange envelope lacks a verified SAID")]
    MissingEnvelopeSaid,
    /// Two frames claiming the same canonical `(aid, sn, said)` carried differing bodies.
    #[error("conflicting canonical body bytes for identical event coordinate")]
    ConflictingEventBody,
    /// Cryptographic or state-machine verification rejected a KEL event.
    #[error("{0}")]
    Rejected(#[source] Rejection),
    /// Transferable receipt endorser signatures did not satisfy the endorser's signing threshold.
    #[error("transferable receipt endorsement failed endorser threshold: {0}")]
    EndorsementThreshold(#[source] Rejection),
    /// Detached receipt verification rejected the receipt.
    #[error("{0}")]
    Receipt(#[source] ReceiptError),
    /// Signed exchange envelope verification rejected the envelope.
    #[error("{0}")]
    Exchange(#[source] ExchangeError),
    /// Same-sn contest evidence was inconsistent with the recorded KEL.
    #[error("{0}")]
    ContestEvidence(#[source] EvidenceError),
    /// Non-transferable receipt couple signature failed cryptographic verification.
    #[error("non-transferable receipt couple signature verification failed: {0}")]
    CoupleSignature(#[source] VerificationError),
    /// Stream did not begin with a valid inception (`icp` or `dip`) event.
    #[error("KEL stream must start with an inception event")]
    MissingInception,
    /// Verified witness threshold fell below the caller's policy floor.
    #[error("verified witness threshold is below policy minimum")]
    InsufficientWitnessPolicy,
    /// Stream contained a detached receipt whose target event was absent from the KEL.
    #[error("detached receipt references an event absent from the KEL")]
    OrphanReceipt,
    /// Multi-AID KEL stream contained an identifier not referenced by the signer's delegation chain.
    #[error("KEL stream contains an identifier outside the signer's delegation chain")]
    UnreferencedDelegatorKel,
    /// A same-sn conflicting candidate failed cryptographic authentication against historical keys.
    #[error("unauthenticated same-sn conflict at sn {sn}: {cause}")]
    UnauthenticatedConflict {
        /// Sequence number of the contested event.
        sn: u128,
        /// Underlying authentication rejection from `keri`.
        #[source]
        cause: Rejection,
    },
    /// An authenticated event contested an occupied sequence number with a different SAID
    /// and no superseding recovery rule applied.
    #[error("duplicitous event at sn {sn}: recorded SAID {recorded_said:?}")]
    DuplicitousEvent {
        /// Sequence number where duplicity was detected.
        sn: u128,
        /// SAID of the already-accepted event at `sn`.
        recorded_said: Said<'static>,
    },
    /// A delegated recovery challenger lost a Rule B2 tie against the incumbent.
    #[error("delegated recovery challenger yielded to incumbent at sn {sn}")]
    InferiorRecovery {
        /// Sequence number of the contested delegated rotation.
        sn: u128,
    },
    /// A delegated recovery contest lacked deeper ancestor delegation evidence (Rule C).
    #[error("delegated recovery contest undecided at sn {sn}: deeper delegation chain required")]
    UndecidedRecovery {
        /// Sequence number of the contested delegated rotation.
        sn: u128,
    },
}
