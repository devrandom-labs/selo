//! Authoritative typed errors for CESR wire framing, custody, rotation transitions,
//! and sans-IO controller operations.
//!
//! Uses explicit `#[source]` fields (zero `#[from]` sprawl) to preserve every
//! authoritative upstream failure cleanly.

use cesr::core::indexer::error::IndexerValidationError;
use cesr::core::matter::error::MatterBuildError;
use cesr::crypto::DigestError;
use cesr_stream::ParseError;
use keri::Rejection;
use keri_codec::{CodecError, EventMessageError, FrameError};
use selo_verify::MAX_WIRE_FRAME_BYTES;

/// Failure constructing or validating a [`crate::CesrFrame`] or [`crate::PendingRotation`].
#[derive(Debug, thiserror::Error)]
pub enum FrameValidationError {
    /// Frame was empty or exceeded the 1 MiB bound.
    #[error("CESR frame is empty or exceeds {MAX_WIRE_FRAME_BYTES} bytes")]
    SizeBound,
    /// Trailing bytes remained after parsing one KERI event message.
    #[error("CESR frame must contain exactly one event message with no trailing bytes")]
    TrailingBytes,
    /// Canonical JSON or CESR attachment decoding failed.
    #[error("canonical CESR event parsing failed: {source}")]
    Wire {
        /// Underlying wire parse failure.
        #[source]
        source: EventMessageError,
    },
    /// Parsed event was not a rotation (`rot` or `drt`).
    #[error("pending rotation frame must contain a rot or drt event")]
    WrongEventKind,
    /// Rotation event carried sequence number `0`, which is invalid for `rot`/`drt`.
    #[error("pending rotation event sequence number must be at least 1")]
    ZeroRotationSequence,
    /// Rotation event carried a non-transferable prefix or verifying key.
    #[error("pending rotation prefix and signing keys must be transferable")]
    NonTransferableRotation,
    /// Rotation command identifier was all-zero.
    #[error("rotation command identifier must not be all-zero")]
    ZeroCommandId,
    /// Promotion ticket length was outside `1..=MAX_PROMOTION_TICKET_BYTES`.
    #[error("promotion ticket length is out of bounds")]
    InvalidTicketLength,
    /// Pre-rotation commitment used a digest code weaker than `BLAKE3-512`.
    #[error("pre-rotation commitment must use BLAKE3-512 (0D)")]
    WeakPreRotationDigest,
    /// Transferable rotation lacked pre-rotation commitments in `n`.
    #[error("transferable rotation must commit at least one pre-rotation digest")]
    MissingPreRotationCommitments,
    /// Rotation frame controller signatures did not authenticate against the rotation's keys.
    #[error("pending rotation signature verification failed: {source}")]
    UnauthenticatedRotation {
        /// Authoritative KERI signature rejection.
        #[source]
        source: Rejection,
    },
}

/// Failure inside a key custody or signing backend.
#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    /// Raw 32-byte seed was all-zero.
    #[error("secret seed must not be all-zero")]
    InvalidSeed,
    /// Raw 32-byte seed is not a valid non-zero P-256 scalar.
    #[error("secret seed is not a valid secp256r1 scalar")]
    InvalidP256Scalar,
    /// Active signing key is unavailable while awaiting lost-device recovery promotion.
    #[error("active key is unavailable until recovery rotation is promoted")]
    ActiveKeyUnavailable,
    /// Promotion ticket length was empty or exceeded the 4096-byte bound.
    #[error("promotion ticket must be between 1 and 4096 bytes")]
    InvalidTicketLength,
    /// Transferable controller operation received a non-transferable verifying key.
    #[error("key must be transferable for controller establishment operations")]
    NonTransferableKey,
    /// Pre-rotation digest was not `BLAKE3-512`.
    #[error("pre-rotation commitment must use BLAKE3-512 (0D)")]
    WeakPreRotationDigest,
    /// Another uncommitted rotation is already staged in custody.
    #[error("an uncommitted rotation is already staged in custody")]
    PendingRotationConflict,
    /// Rotation command identifier was already finalized in a prior promotion.
    #[error("rotation command identifier was already finalized")]
    CommandAlreadyFinalized,
    /// Rotation command identifier was already abandoned in a prior abort.
    #[error("rotation command identifier was already abandoned")]
    CommandAlreadyAbandoned,
    /// No staged rotation exists to sign, promote, or abandon.
    #[error("no staged rotation is currently active in custody")]
    NoStagedRotation,
    /// Provided command identifier does not match the staged rotation.
    #[error("rotation command identifier does not match staged operation")]
    CommandMismatch,
    /// Provided identifier does not match the staged rotation AID.
    #[error("identifier does not match staged rotation")]
    AidMismatch,
    /// Provided promotion ticket does not match the staged or recorded operation.
    #[error("promotion ticket does not match staged rotation")]
    TicketMismatch,
    /// Promotion was attempted before the staged rotation payload was signed.
    #[error("staged rotation has not been signed yet")]
    RotationNotSigned,
    /// Sign retry supplied a conflicting rotation SAID or payload for the same staged slot.
    #[error("conflicting rotation payload or SAID for already-signed staged rotation")]
    ConflictingRotationPayload,
    /// Supplied rotation body failed canonical KERI event deserialization.
    #[error("staged rotation payload failed canonical KERI deserialization: {source}")]
    InvalidRotationPayload {
        /// Authoritative codec error.
        #[source]
        source: CodecError,
    },
    /// Rotation body keys, AID, predecessor SAID, or sequence disagreed with staged metadata.
    #[error("rotation payload metadata or exposed key does not match staged rotation")]
    PayloadKeyMismatch,
    /// Rotation body `n` commitments were empty, weak, or omitted the staged next-key digest.
    #[error("rotation payload next-key commitments do not include staged next-key digest")]
    PayloadCommitmentMismatch,
    /// Active key generation counter would overflow `u64`.
    #[error("custody key generation counter overflow")]
    GenerationOverflow,
    /// Checkpoint metadata failed validation or disagreed with the supplied derivation seed.
    #[error("software custody checkpoint is invalid or does not match derivation seed")]
    InvalidCheckpoint,
    /// CESR matter primitive construction failed.
    #[error("CESR key/signature encoding failed: {source}")]
    KeyEncoding {
        /// Underlying CESR matter build failure.
        #[source]
        source: MatterBuildError,
    },
    /// CESR indexed signature construction failed.
    #[error("CESR indexed signature encoding failed: {source}")]
    SignatureEncoding {
        /// Underlying CESR indexer validation failure.
        #[source]
        source: IndexerValidationError,
    },
    /// Cryptographic digest computation failed.
    #[error("digest computation failed: {source}")]
    DigestComputation {
        /// Underlying digest error.
        #[source]
        source: DigestError,
    },
}

/// Pure, heap-free, `Copy` transition failure for [`crate::RotationLedger`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RotationTransitionError {
    /// Rotation command identifier was all-zero.
    #[error("rotation command identifier must not be all-zero")]
    ZeroCommandId,
    /// An uncommitted rotation is already in flight and cannot be overwritten or skipped.
    #[error("an uncommitted rotation is already prepared")]
    PendingRotationConflict,
    /// Command identifier matches the most recently finalized rotation.
    #[error("rotation command identifier was already finalized")]
    CommandAlreadyFinalized,
    /// Command identifier matches the most recently abandoned rotation.
    #[error("rotation command identifier was already abandoned")]
    CommandAlreadyAbandoned,
    /// Command identifier does not match the prepared rotation.
    #[error("rotation command identifier does not match prepared rotation")]
    CommandMismatch,
    /// Operation requires a prepared rotation, but the ledger is idle.
    #[error("no prepared rotation is pending")]
    NoPendingRotation,
    /// Promotion was attempted before the exact rotation committed in the KEL.
    #[error("rotation is not yet committed in the verified KEL")]
    KelNotCommitted,
    /// Abandonment was attempted after the rotation already committed in the KEL.
    #[error("rotation is already committed in the verified KEL and must be finalized")]
    AlreadyCommittedInKel,
    /// Requested sequence number does not equal `committed_sn + 1`.
    #[error("expected sequence number {expected}, got {actual}")]
    SequenceMismatch {
        /// Required next sequence number.
        expected: u128,
        /// Supplied sequence number.
        actual: u128,
    },
    /// Sequence number would overflow `u128`.
    #[error("sequence number overflow")]
    SequenceOverflow,
    /// Active key generation counter would overflow `u64` headroom.
    #[error("key generation counter overflow")]
    GenerationOverflow,
    /// Reconstructed ledger state violated inductive invariants.
    #[error("invalid rotation ledger state invariants")]
    InvalidLedgerInvariant,
}

/// Failure during a sans-IO controller lifecycle operation.
#[derive(Debug, thiserror::Error)]
pub enum ControllerError<E: core::error::Error> {
    /// Custody or signing backend returned an error.
    #[error("custody backend failed: {source}")]
    Custody {
        /// Authoritative backend error.
        #[source]
        source: E,
    },
    /// CESR wire frame or pending rotation validation failed.
    #[error("frame validation failed: {source}")]
    Frame {
        /// Underlying frame validation failure.
        #[source]
        source: FrameValidationError,
    },
    /// 2-phase rotation state-machine transition was refused.
    #[error("rotation state transition failed: {source}")]
    Transition {
        /// Pure transition error.
        #[source]
        source: RotationTransitionError,
    },
    /// Canonical KERI event construction failed.
    #[error("KERI event codec failed: {source}")]
    Codec {
        /// Authoritative codec error.
        #[source]
        source: CodecError,
    },
    /// CESR V1 attachment framing failed.
    #[error("CESR event framing failed: {source}")]
    WireFraming {
        /// Authoritative frame error.
        #[source]
        source: FrameError,
    },
    /// Controller indexed signature group encoding failed.
    #[error("controller signature group encoding failed: {source}")]
    SignatureGroup {
        /// Underlying stream parse/encode error.
        #[source]
        source: ParseError,
    },
    /// Pre-rotation digest calculation failed.
    #[error("digest computation failed: {source}")]
    Digest {
        /// Underlying digest error.
        #[source]
        source: DigestError,
    },
    /// Signer returned a non-transferable verifying key for a transferable identity operation.
    #[error("verifying key must be transferable for controller inception and rotation")]
    NonTransferableKey,
    /// Delegator identifier is non-transferable and cannot anchor delegations.
    #[error("delegator identifier must be transferable")]
    NonTransferableDelegator,
    /// Verified KEL belongs to a non-transferable identifier that cannot rotate or interact.
    #[error("identifier in verified KEL is non-transferable")]
    NonTransferableIdentifier,
    /// Identifier carries `ConfigTrait::EstablishmentOnly` and forbids interaction events (`ixn`).
    #[error("identifier is establishment-only; anchor seals via prepare_rotation instead of ixn")]
    EstablishmentOnly,
    /// Transferable inception or rotation omitted pre-rotation commitments in `n`.
    #[error("transferable establishment event must include at least one pre-rotation digest")]
    MissingPreRotationCommitments,
    /// Pre-rotation commitment used a digest code weaker than `BLAKE3-512`.
    #[error("pre-rotation commitment must use BLAKE3-512 (0D)")]
    WeakPreRotationDigest,
    /// Verified KEL AID does not match the controller's AID.
    #[error("verified KEL identifier does not match controller AID")]
    AidMismatch,
    /// Verified KEL delegator does not match the controller's delegator.
    #[error("verified KEL delegator does not match controller delegator")]
    DelegatorMismatch,
    /// Verified KEL sequence number is behind or inconsistent with the controller's committed head.
    #[error("verified KEL head sn {actual_sn} disagrees with controller sn {expected_sn}")]
    StaleKelHead {
        /// Expected controller sequence number.
        expected_sn: u128,
        /// Sequence number observed in the verified KEL.
        actual_sn: u128,
    },
    /// Verified KEL latest SAID or establishment coordinate disagrees with controller state.
    #[error("verified KEL head SAID or establishment coordinate disagrees with controller state")]
    KelHeadMismatch,
    /// Signer's current verifying key is not an active signing key in the verified KEL.
    #[error("signer current verifying key is not active in the verified KEL")]
    SignerKeyNotActive,
    /// Single active signer key does not satisfy the verified KEL's current signing threshold.
    #[error("signer key does not satisfy the verified KEL current signing threshold")]
    SigningThresholdUnsatisfied,
    /// Custody's exposed pre-rotated key does not open any commitment in the verified KEL's `n`.
    #[error("staged verifying key does not match any prior next-key commitment in verified KEL")]
    PreRotationCommitmentMismatch,
    /// Opening the single staged pre-rotated key does not satisfy the verified KEL's `nt`.
    #[error("staged pre-rotated key does not satisfy the verified KEL next signing threshold")]
    PreRotationThresholdUnsatisfied,
    /// Retried `prepare_rotation` with the same command ID supplied conflicting rotation options.
    #[error("retried prepare_rotation with same command ID conflicts with pending rotation")]
    ConflictingRotationPlan,
    /// Verified KEL does not commit the exact pending `(aid, next_sn, rotation_said)` as active establishment.
    #[error("pending rotation is not committed as the active establishment in the verified KEL")]
    RotationNotCommitted,
    /// Pending rotation is already committed in the verified KEL and cannot be abandoned.
    #[error("pending rotation is already committed in the verified KEL and must be finalized")]
    RotationAlreadyCommitted,
    /// Rehydration inputs (`VerifiedKel`, `PendingRotation`, `LastPromotedRotation`) are inconsistent.
    #[error("controller rehydration inputs are inconsistent with verified KEL")]
    InvalidRehydrationState,
}
