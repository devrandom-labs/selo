//! Authoritative typed errors for CESR wire framing, custody, rotation transitions,
//! and sans-IO controller operations.
//!
//! Uses explicit `#[source]` fields (zero `#[from]` sprawl) to preserve every
//! authoritative upstream failure cleanly.

use alloc::boxed::Box;

use cesr::core::indexer::error::IndexerValidationError;
use cesr::core::matter::error::MatterBuildError;
use cesr::core::primitives::PatherError;
use cesr::crypto::{DigestError, KeyError, SaltError, SignatureError};
use cesr_stream::ParseError;
use hpke::HpkeError;
use keri::Rejection;
use keri_codec::{CodecError, EventMessageError, FrameError};
use keri_events::ThresholdBitmaskError;

use crate::frame::HIGH_ASSURANCE_MAX_FRAME_BYTES;
use crate::identifiers::SequenceNo;
use crate::xwing_keys::{XWingKeyId, XWingKeyPurpose};

/// Failure constructing or validating a [`crate::CesrFrame`] or [`crate::PendingRotation`].
#[derive(Debug, thiserror::Error)]
pub enum FrameValidationError {
    /// Frame held no bytes.
    #[error("CESR frame is empty")]
    Empty,
    /// Frame exceeded the high-assurance mesh bound.
    #[error("CESR frame of {len} bytes exceeds {HIGH_ASSURANCE_MAX_FRAME_BYTES} bytes")]
    Oversize {
        /// Length of the refused frame.
        len: usize,
    },
    /// Trailing bytes remained after parsing one KERI event message.
    #[error("CESR frame must contain exactly one event message with no trailing bytes")]
    TrailingBytes,
    /// The frame is one key event message under neither CESR code table.
    #[error(
        "frame is not one key event message in CESR genus 1.00 ({genus_1}) or 2.00 ({genus_2})"
    )]
    Wire {
        /// Why the frame does not read under the genus 1.00 code table.
        genus_1: Box<EventMessageError>,
        /// Why the frame does not read under the genus 2.00 code table.
        genus_2: Box<EventMessageError>,
    },
    /// The frame is one peer exchange (`exn`) message under neither CESR code table.
    #[error("frame is not one exn message in CESR genus 1.00 ({genus_1}) or 2.00 ({genus_2})")]
    ExchangeWire {
        /// Why the frame does not read under the genus 1.00 code table.
        genus_1: Box<EventMessageError>,
        /// Why the frame does not read under the genus 2.00 code table.
        genus_2: Box<EventMessageError>,
    },
    /// Attachments could not be framed behind a message body.
    #[error("CESR attachment framing failed: {source}")]
    Framing {
        /// Authoritative frame error.
        #[source]
        source: FrameError,
    },
    /// Controller indexed signatures could not be encoded as one CESR group.
    #[error("controller signature group encoding failed: {source}")]
    SignatureGroup {
        /// Underlying stream encode error.
        #[source]
        source: ParseError,
    },
    /// The SAD path of an embedded document has no CESR form.
    #[error("embedded SAD path encoding failed: {source}")]
    EmbedPath {
        /// Underlying path encoding failure.
        #[source]
        source: PatherError,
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
    /// Staged rotation was already signed and cannot be abandoned without a superseding KEL commit.
    #[error("already-signed staged rotation cannot be abandoned without superseding KEL commit")]
    SignedRotationCannotBeAbandoned,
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
    /// Stretching a root salt into a seed failed.
    #[error("stretching the root salt into a seed failed: {source}")]
    Stretch {
        /// Underlying Argon2id stretch failure.
        #[source]
        source: SaltError,
    },
    /// A signing key, or its verifying key, could not be derived from a seed.
    #[error("deriving a signing key from its seed failed: {source}")]
    KeyDerivation {
        /// Underlying key derivation failure.
        #[source]
        source: KeyError,
    },
    /// The signing operation itself failed.
    #[error("signing failed: {source}")]
    Signing {
        /// Underlying signing failure.
        #[source]
        source: SignatureError,
    },
}

/// Pure, heap-free, `Copy` transition failure for [`crate::RotationLedger`].
///
/// Uses `#[repr(u8)]` so `SequenceMismatch`'s 16-byte `u128` alignment never widens
/// the discriminant to 16 bytes (keeping `Result<_, RotationTransitionError>` niches
/// within `u8` for bounded model checkers such as Kani 0.68).
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[repr(u8)]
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
    #[error("expected sequence number {expected}, got {actual} (KERI hexadecimal)")]
    SequenceMismatch {
        /// Required next sequence number.
        expected: SequenceNo,
        /// Supplied sequence number.
        actual: SequenceNo,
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
    #[error(
        "verified KEL head sn {actual_sn} disagrees with controller sn {expected_sn} (KERI hexadecimal)"
    )]
    StaleKelHead {
        /// Expected controller sequence number.
        expected_sn: SequenceNo,
        /// Sequence number observed in the verified KEL.
        actual_sn: SequenceNo,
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
    /// Signer key position lies beyond the positions a signing-threshold judgment addresses.
    #[error("signer key position is not addressable by the signing threshold: {source}")]
    SignerPositionUnaddressable {
        /// Underlying threshold bitmask addressing failure.
        #[source]
        source: ThresholdBitmaskError,
    },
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
    /// Signed pending rotation cannot be abandoned while it may still commit in the KEL
    /// (prevents KERI self-equivocation; re-send the signed frame or wait for a superseding
    /// establishment event at `>= next_sn`).
    #[error(
        "signed pending rotation cannot be abandoned until a different establishment event commits at >= next_sn"
    )]
    SignedRotationCannotBeAbandoned,
    /// Another uncommitted interaction event is already pending at this sequence number
    /// with conflicting anchors or predecessor SAID.
    #[error("conflicting uncommitted interaction event is already pending at this sequence number")]
    ConflictingPendingInteraction,
    /// A registry event batch held no event, or more than one interaction may anchor.
    #[error("registry event batch holds {count} events, expected 1..={max}")]
    TelBatchSize {
        /// Number of events in the refused batch.
        count: usize,
        /// Largest number of events one interaction may anchor.
        max: usize,
    },
    /// Rehydration inputs (`VerifiedKel`, `PendingRotation`, `LastPromotedRotation`) are inconsistent.
    #[error("controller rehydration inputs are inconsistent with verified KEL")]
    InvalidRehydrationState,
}

/// Failure during RFC 9180 HPKE `XWing + AesGcm256` Relay E2EE or Push-Teaser operations.
#[derive(Debug, thiserror::Error)]
pub enum RelayCryptoError<E: core::error::Error> {
    /// Sender signing backend failed.
    #[error("sender signer backend failed: {source}")]
    Signer {
        /// Authoritative signer error.
        #[source]
        source: E,
    },
    /// Secret seed or custody construction failed.
    #[error("secret seed validation failed: {source}")]
    Custody {
        /// Authoritative custody error.
        #[source]
        source: CustodyError,
    },
    /// CESR matter primitive construction failed.
    #[error("CESR primitive encoding failed: {source}")]
    KeyEncoding {
        /// Underlying CESR matter build failure.
        #[source]
        source: MatterBuildError,
    },
    /// X-Wing public key byte slice length did not equal 1,216 bytes.
    #[error("X-Wing public key must be 1216 bytes, got {actual}")]
    InvalidPublicKeyLength {
        /// Observed byte length.
        actual: usize,
    },
    /// X-Wing public key failed RFC 9180 / ML-KEM-768 encapsulation key validation.
    #[error("X-Wing public key encoding is invalid: {source}")]
    InvalidPublicKey {
        /// Authoritative HPKE error.
        #[source]
        source: HpkeError,
    },
    /// X-Wing public key carried a non-contributory low-order X25519 point.
    #[error("X-Wing public key contains a non-contributory X25519 point")]
    NonContributoryPublicKey,
    /// Key slot version was `0` or `previous.version >= active.version`.
    #[error("X-Wing key slot version must be >= 1 and strictly monotonic across active/previous")]
    InvalidKeyVersion,
    /// Key or keyring purpose disagreed with the requested Relay or Push-Teaser operation.
    #[error("X-Wing key purpose mismatch: expected {expected:?}, got {actual:?}")]
    KeyPurposeMismatch {
        /// Required key purpose.
        expected: XWingKeyPurpose,
        /// Supplied key purpose.
        actual: XWingKeyPurpose,
    },
    /// Keyring rotation or rehydration reused an existing active or previous key.
    #[error("X-Wing keyring rotation cannot reuse the active or previous key")]
    DuplicateKeyInRotation,
    /// Keyring version counter reached `u64::MAX`.
    #[error("X-Wing keyring version counter overflow")]
    VersionOverflow,
    /// Routing context qb64 encoding or field length bounds were invalid.
    #[error("envelope context encoding or field length bounds are invalid")]
    InvalidContextEncoding,
    /// A sealed frame length does not fit the platform word.
    #[error("sealed frame length overflows the platform word")]
    WireLengthOverflow,
    /// Sealed wire frame was shorter than the minimum valid sealed envelope size.
    #[error("sealed wire frame length {actual} is shorter than minimum {min} bytes")]
    WireFrameTooShort {
        /// Observed byte length.
        actual: usize,
        /// Minimum valid byte length.
        min: usize,
    },
    /// Outer sealed wire version byte was unsupported.
    #[error("unsupported sealed wire version {version}")]
    UnsupportedWireVersion {
        /// Observed wire version byte.
        version: u8,
    },
    /// Outer sealed wire purpose byte disagreed with the expected envelope type.
    #[error("sealed wire purpose mismatch: expected {expected:?}, got tag {actual:#04x}")]
    WirePurposeMismatch {
        /// Expected key purpose.
        expected: XWingKeyPurpose,
        /// Observed wire purpose byte.
        actual: u8,
    },
    /// Push teaser exceeded the hard `2 KiB` (`2,048`-byte) wire limit.
    #[error("sealed push teaser is {wire_bytes} bytes, exceeding hard {max_bytes}-byte limit")]
    PushTeaserTooLarge {
        /// Computed or observed wire byte length.
        wire_bytes: usize,
        /// Maximum permitted wire bytes (`2,048`).
        max_bytes: usize,
    },
    /// Relay envelope exceeded the high-assurance mesh frame bound (`128 KiB`).
    #[error("sealed relay envelope is {wire_bytes} bytes, exceeding {max_bytes}-byte limit")]
    RelayEnvelopeTooLarge {
        /// Computed or observed wire byte length.
        wire_bytes: usize,
        /// Maximum permitted wire bytes (`131,072`).
        max_bytes: usize,
    },
    /// Sealed frame text was not canonical unpadded URL-safe Base64.
    #[error("sealed frame text is not canonical unpadded URL-safe Base64: {reason}")]
    WireTextEncoding {
        /// Why the decoder refused the text.
        reason: base64::DecodeError,
    },
    /// Signer's current verifying key is not an active signing key in the verified KEL.
    #[error("sender signer verifying key is not active in the supplied verified KEL")]
    SenderKeyNotActive,
    /// Signature list was empty or exceeded `MAX_INNER_SIGNATURES`.
    #[error("inner signature count {actual} must be within 1..={max}")]
    InvalidSignatureCount {
        /// Supplied signature count.
        actual: usize,
        /// Maximum permitted signature count.
        max: usize,
    },
    /// RFC 9180 HPKE seal operation failed.
    #[error("RFC 9180 HPKE seal failed: {source}")]
    HpkeSeal {
        /// Authoritative HPKE error.
        #[source]
        source: HpkeError,
    },
    /// Neither `active` nor `previous` key in the keyring matched `recipient_key_id`.
    #[error("unknown recipient X-Wing key ID {key_id:?}")]
    UnknownRecipientKey {
        /// Wire key ID requested by the sealed envelope.
        key_id: XWingKeyId,
    },
    /// RFC 9180 HPKE decapsulation or AES-256-GCM AEAD authentication failed.
    #[error("RFC 9180 HPKE open failed: {source}")]
    HpkeOpen {
        /// Authoritative HPKE error.
        #[source]
        source: HpkeError,
    },
    /// Decrypted inner payload failed strict canonical framing validation.
    #[error("decrypted inner payload is malformed or contains trailing bytes")]
    MalformedInnerPayload,
    /// Sender authority or latched signing AID disagreed with `context.sender_aid()`.
    #[error("sender authority identifier does not match envelope context sender_aid")]
    SenderAidMismatch,
    /// Inner KERI signature verification against sender authority failed.
    #[error("sender KERI signature verification failed: {source}")]
    SenderAuthenticationFailed {
        /// Authoritative KERI signature rejection.
        #[source]
        source: Rejection,
    },
}

/// Authoritative failure for Tier 1 offline recovery cards and Tier 2 2-Secret Recovery Kits.
///
/// Never includes secret passphrases, secret keys, seeds, Bech32m input strings, or BCH
/// error-correction character deltas in `Debug` or `Display` output.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// Passphrase length was outside `8..=1_024` UTF-8 bytes.
    #[error("recovery passphrase must be between 8 and 1024 UTF-8 bytes")]
    InvalidPassphraseLength,
    /// Passphrase was not valid UTF-8 or contained only whitespace.
    #[error("recovery passphrase must be valid non-whitespace UTF-8")]
    InvalidPassphraseUtf8,
    /// 256-bit recovery secret key failed constant-time entropy/strength checks.
    #[error("recovery secret key failed minimum entropy checks")]
    WeakSecretKey,
    /// Argon2id parameters violated RFC 9106 / OWASP safe memory, iteration, lane, or work-factor bounds.
    #[error("Argon2id parameters violate safe memory, iteration, lane, or work-factor bounds")]
    InvalidArgon2Params,
    /// Salt, nonce, or CMT-4 key commitment was all-zero.
    #[error("recovery kit salt, nonce, or key commitment must not be all-zero")]
    InvalidSaltOrNonce,
    /// Identifier is non-transferable and cannot own a pre-rotated recovery kit.
    #[error("recovery kit identifier must be transferable")]
    NonTransferableAid,
    /// Keypair is non-transferable and cannot back a transferable pre-rotated recovery card.
    #[error("recovery card keypair must be transferable")]
    NonTransferableKey,
    /// Pre-rotation commitment did not use `BLAKE3-512` (`0D`).
    #[error("recovery pre-rotation commitment must use BLAKE3-512 (0D)")]
    WeakPreRotationDigest,
    /// Recovery kit header AID did not match the expected Root AID.
    #[error("recovery kit identifier does not match expected identifier")]
    AidMismatch,
    /// Recovery kit wire bytes were empty or exceeded `MAX_RECOVERY_KIT_WIRE_BYTES`.
    #[error("recovery kit wire encoding is empty or exceeds maximum size")]
    KitWireBound,
    /// Recovery kit wire bytes failed structural, magic, qb64, or trailing-byte validation.
    #[error("malformed recovery kit wire encoding")]
    MalformedKitWire,
    /// Recovery kit or card wire format version is unsupported.
    #[error("unsupported recovery format version {version}")]
    UnsupportedVersion {
        /// Encountered format version byte.
        version: u8,
    },
    /// Recovery kit or card signing key algorithm tag is unsupported.
    #[error("unsupported recovery key algorithm tag {tag}")]
    UnsupportedKeyAlgorithm {
        /// Encountered key algorithm wire tag.
        tag: u8,
    },
    /// Uniform post-KDF decryption failure (wrong passphrase, wrong secret key, tampered kit,
    /// key-commitment mismatch, or decrypted key/commitment disagreement).
    #[error("recovery kit decryption or authentication failed")]
    DecryptionFailed,
    /// Recovery card or secret key text exceeded `MAX_CARD_INPUT_BYTES`.
    #[error("recovery card input exceeds maximum allowed length")]
    CardInputTooLong,
    /// Recovery card or secret key text lacked a separator or valid Bech32m structure.
    #[error("invalid recovery card format")]
    InvalidCardFormat,
    /// Recovery card or secret key text mixed uppercase and lowercase ASCII characters.
    #[error("recovery card must not mix uppercase and lowercase characters")]
    MixedCaseCard,
    /// Recovery card or secret key contained an invalid character at 0-based Unicode scalar index `position`.
    #[error("invalid recovery card character at index {position}")]
    InvalidCardCharacter {
        /// 0-based Unicode scalar index in the caller's input string.
        position: usize,
    },
    /// Recovery card or secret key HRP did not match the expected domain prefix.
    #[error("recovery card prefix did not match expected '{expected}'")]
    WrongCardHrp {
        /// Expected canonical HRP domain prefix (`"selorec"` or `"selokey"`).
        expected: &'static str,
    },
    /// Recovery card or secret key failed BIP-350 Bech32m checksum verification.
    ///
    /// `suspected_position`, when `Some`, is the exact 0-based Unicode scalar index in the
    /// caller's input string for a uniquely locatable single-character substitution typo.
    #[error("recovery card checksum verification failed")]
    InvalidCardChecksum {
        /// Exact 0-based Unicode scalar index of a single-character typo when uniquely located.
        suspected_position: Option<usize>,
    },
    /// Recovery card or secret key carried non-zero trailing 5-to-8 padding bits.
    #[error("recovery card has non-zero trailing padding bits")]
    InvalidCardPadding,
    /// Recovery card or secret key had an unexpected data payload length.
    #[error("recovery card payload length is invalid")]
    InvalidCardPayload,
    /// Argon2id computation failed.
    #[error("Argon2id key derivation failed: {reason}")]
    Argon2 {
        /// Authoritative upstream Argon2 error.
        reason: argon2::Error,
    },
    /// HKDF-SHA512 expansion length failed.
    #[error("HKDF-SHA512 key expansion failed")]
    HkdfLength,
    /// CSPRNG failed to produce valid key material within bounded rejection sampling attempts.
    #[error("random generator failed to produce valid recovery key material")]
    RandomGenerationFailed,
    /// Underlying key custody validation or derivation failed.
    #[error("recovery key custody failed: {source}")]
    Custody {
        /// Authoritative custody error.
        #[source]
        source: CustodyError,
    },
}
