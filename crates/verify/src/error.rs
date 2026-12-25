//! Typed verification errors preserving full upstream cryptographic and wire causes.

use alloc::boxed::Box;

use cesr::core::indexer::error::IndexerValidationError;
use cesr::core::matter::code::SignatureCode;
use cesr::crypto::VerificationError;
use keri::{
    BlindableRegistryRejection, DiscoveryError, EvidenceError, ExchangeError, KramError,
    ReceiptError, RegistryRejection, Rejection,
};
use keri_codec::error::CodecError;
use keri_codec::{EventMessageError, MessageError, ParsedFrameError, ReceiptMessageError};
use keri_events::{BlindableIlk, MessageType, Said};

pub use crate::blinded_opening::BlindedOpeningError;

/// A signed request whose framing cannot name one signing sender, so its
/// timeliness cannot be judged.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RequestFramingError {
    /// The body names no sender: only KERI 2.00 routed bodies carry one.
    #[error("request body names no sender")]
    NoSender,
    /// No transferable signer group with indexed signatures is attached.
    #[error("request carries no transferable signer group")]
    NoTransferableSigner,
    /// More than one signer attachment is present.
    #[error("request carries more than one signer attachment")]
    AmbiguousSigner,
    /// The attached signer group names an identifier other than the sender.
    #[error("request signer group names an identifier other than the sender")]
    SignerIsNotSender,
    /// The attached signer group names an establishment event other than the
    /// last one of the supplied sender state, whose keys the signatures are
    /// judged against.
    #[error(
        "request signer group names an establishment event other than the sender's current one"
    )]
    SignerStateMismatch,
}

/// A verified witness receipt couple that cannot be counted at its witness
/// position as an indexed witness signature.
#[derive(Debug, thiserror::Error)]
pub enum WitnessCoupleError {
    /// The couple's signature code has no indexed-signature counterpart.
    #[error("witness receipt couple signature code {code:?} has no indexed form")]
    UnindexedSignatureCode {
        /// Signature code of the couple.
        code: SignatureCode,
    },
    /// The signature does not form an indexed signature at the witness position.
    #[error(transparent)]
    Indexing(#[from] IndexerValidationError),
}

/// Failure returned when verifying untrusted KERI CESR bytes.
#[derive(Debug, thiserror::Error)]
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
    #[error(transparent)]
    EventWire(EventMessageError),
    /// One owned buffer did not parse as exactly one signed key-event frame.
    #[error(transparent)]
    Frame(Box<ParsedFrameError>),
    /// Canonical JSON or CESR attachment decoding failed for a signed exchange envelope.
    #[error(transparent)]
    EnvelopeWire(EventMessageError),
    /// Mixed-stream CESR message decoding failed.
    #[error(transparent)]
    Message(MessageError),
    /// Canonical JSON or CESR attachment decoding failed for a signed routed message.
    #[error(transparent)]
    RoutedWire(ReceiptMessageError),
    /// A signed discovery reply or `/logs` query failed BADA judgment.
    #[error(transparent)]
    Discovery(DiscoveryError),
    /// An endpoint-role reply's route payload failed decoding.
    #[error(transparent)]
    EndpointRoleWire(Box<CodecError>),
    /// A signed request's framing cannot name one signing sender.
    #[error(transparent)]
    RequestFraming(#[from] RequestFramingError),
    /// A signed request failed KRAM timeliness or signature judgment.
    #[error(transparent)]
    Timeliness(KramError),
    /// A blindable registry event body failed canonical decoding or SAID verification.
    #[error(transparent)]
    RegistryWire(Box<CodecError>),
    /// An ACDC failed canonical decoding or most-compact SAID verification.
    #[error(transparent)]
    CredentialWire(Box<CodecError>),
    /// A blindable registry event was rejected by the registry fold or lacks
    /// its seal in the verified issuer key event log.
    #[error(transparent)]
    BlindableRegistry(Box<BlindableRegistryRejection>),
    /// An opening attached to a blinded registry update states no transaction. One that states
    /// a transaction but does not fit the update is [`Self::BlindableRegistry`].
    #[error(transparent)]
    BlindedOpening(Box<BlindedOpeningError>),
    /// A transaction event log registry message failed framing, canonical
    /// decoding, or SAID verification.
    #[error(transparent)]
    CredentialRegistryWire(EventMessageError),
    /// A transaction event log registry event was rejected by the registry
    /// fold or is not authorized by the verified issuer key event log.
    #[error(transparent)]
    CredentialRegistry(Box<RegistryRejection>),
    /// Detached receipt message decoding failed.
    #[error(transparent)]
    ReceiptWire(ReceiptMessageError),
    /// Stream contained a KERI message kind unsupported in KEL verification.
    #[error("unexpected KERI message type in stream: {kind:?}")]
    UnexpectedMessageKind {
        /// Unsupported KERI message ilk encountered in the stream.
        kind: MessageType,
    },
    /// Stream contained an ACDC v2 blindable TEL message unsupported in KEL-only verification.
    #[error("unexpected blindable TEL message ilk in KEL stream: {ilk:?}")]
    UnexpectedBlindableTel {
        /// Blindable registry event ilk encountered in the KEL stream.
        ilk: BlindableIlk,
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
    #[error(transparent)]
    Rejected(Rejection),
    /// Transferable receipt endorser signatures did not satisfy the endorser's signing threshold.
    #[error("transferable receipt endorsement failed endorser threshold: {0}")]
    EndorsementThreshold(#[source] Rejection),
    /// Detached receipt verification rejected the receipt.
    #[error(transparent)]
    Receipt(ReceiptError),
    /// Signed exchange envelope verification rejected the envelope.
    #[error(transparent)]
    Exchange(ExchangeError),
    /// Same-sn contest evidence was inconsistent with the recorded KEL.
    #[error(transparent)]
    ContestEvidence(EvidenceError),
    /// Non-transferable receipt couple signature failed cryptographic verification.
    #[error("non-transferable receipt couple signature verification failed: {0}")]
    CoupleSignature(#[source] VerificationError),
    /// A verified witness receipt couple could not be counted at its witness position.
    #[error(transparent)]
    WitnessCouple(#[from] WitnessCoupleError),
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
    /// An authenticated event at `sn` was legally superseded by an accepted recovery rotation
    /// (for example, an interaction arriving after a superseding rotation at the same `sn`).
    #[error("event at sn {sn} was already superseded by accepted event {recorded_said:?}")]
    AlreadySupersededEvent {
        /// Sequence number of the superseded event.
        sn: u128,
        /// SAID of the accepted event that superseded it at `sn`.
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
