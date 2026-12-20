//! Validated, opaque-CESR wire contracts for `WitnessRpc`, `RegistrarRpc`, and `RelayRpc`.
//!
//! All KERI/CESR payloads travel as opaque validated byte frames ([`CesrFrame`],
//! [`ReceiptFrame`], [`ReplyFrame`]) and all Relay ciphertexts travel as validated
//! [`SealedRelayEnvelope`] / [`SealedPushTeaser`] frames so outer JSON envelopes never
//! re-serialize canonical KERI JSON or break SAIDs and signatures (HLD §3.2).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;

use bombay::ports::identity::PrincipalAid;
use bombay::remote::json;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode};
use cesr::core::matter::error::{MatterBuildError, ValidationError};
use keri_codec::{
    CodecError, DiscoveryClaim, EventMessage, EventMessageError, KeyStateNotice, MessageLimits,
    ReceiptMessage, ReceiptMessageError, RoutedMessage,
};
use keri_events::member_set::MemberSet;
use keri_events::{
    BasicPrefix, ConfigTrait, Identifier, InceptionEvent, KeriEvent, MessageType, RotationEvent,
    Said, SigningThreshold, Toad,
};
use selo_core::{
    CesrFrame, CommandId, EnvelopeContext, SealedPushTeaser, SealedRelayEnvelope, WakeClass,
};
use selo_verify::{DEFAULT_MESSAGE_LIMITS, MAX_WIRE_FRAME_BYTES};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::identity::InfraNodeAid;
use crate::proof_wire::MAX_IDENTITY_STR_BYTES;

/// Mesh protocol name for [`crate::WitnessRpc`].
pub const WITNESS_RPC_PROTOCOL: &str = "selo.witness";
/// Mesh protocol name for [`crate::RegistrarRpc`].
pub const REGISTRAR_RPC_PROTOCOL: &str = "selo.registrar";
/// Mesh protocol name for [`crate::RelayRpc`].
pub const RELAY_RPC_PROTOCOL: &str = "selo.relay";
/// Canonical V1 BADA reply route binding a human-readable handle to an owner AID.
pub const HANDLE_CLAIM_ROUTE: &str = "/selo/handle/claim";

/// Maximum protected JSON RPC payload bytes (`44 KiB`), leaving `4 KiB` Zenoh header/key
/// headroom alongside [`SELO_RPC_PROOF_BYTES`] (`16 KiB`) under Bombay's `64 KiB` default
/// reassembly ceiling (`45_056 + 16_384 = 61_440 < 65_536`).
pub const SELO_RPC_INPUT_BYTES: usize = 45_056;
/// Maximum proof attachment bytes (`16 KiB`), matching Bombay `DEFAULT_MESH_WIRE_LIMITS`.
pub const SELO_RPC_PROOF_BYTES: usize = 16_384;
/// Maximum combined raw CESR or ciphertext payload bytes carried inside a single Selo RPC
/// (`9 KiB` -> `<= 36_864` worst-case 4x JSON bytes, leaving `8_192` B for outer metadata).
pub const MAX_RPC_RAW_PAYLOAD_BYTES: usize = 9_216;
/// Maximum raw byte length of a signed KERI event frame carried in a Witness RPC.
pub const MAX_WITNESS_EVENT_RPC_BYTES: usize = 6_144;
/// Maximum raw byte length of a single detached `rct` frame carried in a Witness RPC.
pub const MAX_RECEIPT_RPC_BYTES: usize = 2_048;
/// Maximum combined raw byte length (`event + receipts`) of one [`WitnessKelRecord`].
pub const MAX_WITNESS_KEL_RECORD_RPC_BYTES: usize = 8_192;
/// Maximum raw byte length of a signed `/ksn/{aid}` [`ReplyFrame`] on [`WitnessKeyState`].
pub const MAX_KSN_REPLY_RPC_BYTES: usize = 3_072;
/// Maximum raw byte length of a signed BADA handle-claim [`ReplyFrame`] on Registrar RPCs.
pub const MAX_HANDLE_CLAIM_REPLY_RPC_BYTES: usize = 8_192;
/// Maximum raw byte length of a [`SealedRelayEnvelope`] on Relay RPCs (`7 KiB`).
pub const MAX_RELAY_ENVELOPE_RPC_BYTES: usize = 7_168;

/// Maximum UTF-8 byte length of a [`NormalizedHandle`].
pub const MAX_HANDLE_BYTES: usize = 253;
/// Maximum ASCII byte length of the `local` part in a [`HandleKind::Hosted`] handle.
pub const MAX_HANDLE_LOCAL_BYTES: usize = 64;
/// Maximum ASCII byte length of one DNS label inside a handle domain.
pub const MAX_DOMAIN_LABEL_BYTES: usize = 63;

/// Default maximum events requested per [`WitnessKelPageRequest`].
pub const DEFAULT_KEL_PAGE_MAX_EVENTS: u16 = 8;
/// Hard ceiling on events returned in one [`WitnessKelPage`].
pub const MAX_KEL_PAGE_EVENTS: u16 = 16;
/// Minimum raw-byte budget accepted on [`WitnessKelPageRequest`] (fits any valid record).
pub const MIN_KEL_PAGE_MAX_RAW_BYTES: u32 = 8_192;
/// Default raw-byte budget for [`WitnessKelPageRequest`].
pub const DEFAULT_KEL_PAGE_MAX_RAW_BYTES: u32 = 8_192;
/// Hard raw-byte ceiling for [`WitnessKelPage`].
pub const MAX_KEL_PAGE_RAW_BYTES: u32 = 9_216;
/// Maximum detached receipt frames attached to one [`WitnessKelRecord`].
pub const MAX_RECEIPTS_PER_KEL_RECORD: usize = 16;

/// Default maximum envelopes requested per [`RelayFetchRequest`].
pub const DEFAULT_RELAY_FETCH_MAX_ITEMS: u16 = 7;
/// Hard ceiling on envelopes returned in one [`RelayFetchPage`] (`9_216 / 1_250 = 7`).
pub const MAX_RELAY_FETCH_ITEMS: u16 = 7;
/// Minimum raw-byte budget accepted on [`RelayFetchRequest`] (fits any valid envelope).
pub const MIN_RELAY_FETCH_MAX_RAW_BYTES: u32 = 7_168;
/// Default raw-byte budget for [`RelayFetchRequest`].
pub const DEFAULT_RELAY_FETCH_MAX_RAW_BYTES: u32 = 8_192;
/// Hard raw-byte ceiling for [`RelayFetchPage`].
pub const MAX_RELAY_FETCH_RAW_BYTES: u32 = 9_216;

/// Recommended Bombay `json::Limits` profile for Selo RPC nodes.
///
/// Resizes `input_bytes` to `45_056` (`44 KiB`) and `nesting` to `12` while preserving
/// `proof_bytes = 16_384` (`16 KiB`), leaving `4 KiB` of Zenoh framing headroom under
/// Bombay's `64 KiB` default reassembly ceiling.
pub const SELO_RPC_WIRE_LIMITS: json::Limits = json::Limits {
    input_bytes: match NonZeroUsize::new(SELO_RPC_INPUT_BYTES) {
        Some(value) => value,
        None => unreachable!(),
    },
    proof_bytes: match NonZeroUsize::new(SELO_RPC_PROOF_BYTES) {
        Some(value) => value,
        None => unreachable!(),
    },
    token_bytes: match NonZeroUsize::new(4_096) {
        Some(value) => value,
        None => unreachable!(),
    },
    nesting: match NonZeroUsize::new(12) {
        Some(value) => value,
        None => unreachable!(),
    },
    parser_states: match NonZeroUsize::new(32) {
        Some(value) => value,
        None => unreachable!(),
    },
};

/// Authoritative validation failure for Selo RPC wire framing and domain invariants.
#[derive(Debug, thiserror::Error)]
pub enum RpcWireError {
    /// Payload or frame was empty or exceeded its configured byte ceiling.
    #[error("payload byte length is empty or exceeds {limit} bytes")]
    SizeBound {
        /// Enforced inclusive byte ceiling.
        limit: usize,
    },
    /// Trailing bytes remained after parsing a single framed CESR message.
    #[error("CESR frame must contain exactly one message with no trailing bytes")]
    TrailingBytes,
    /// Canonical KERI event parsing failed.
    #[error("KERI event frame parsing failed: {source}")]
    EventParse {
        /// Underlying `keri-codec` event parse failure.
        #[source]
        source: EventMessageError,
    },
    /// Canonical detached `rct` receipt parsing failed.
    #[error("CESR receipt frame parsing failed: {source}")]
    ReceiptParse {
        /// Underlying `keri-codec` receipt parse failure.
        #[source]
        source: ReceiptMessageError,
    },
    /// Canonical routed `rpy` reply parsing failed.
    #[error("CESR reply frame parsing failed: {source}")]
    ReplyParse {
        /// Underlying `keri-codec` routed message parse failure.
        #[source]
        source: ReceiptMessageError,
    },
    /// Discovery claim decoding of a `/ksn/{aid}` reply failed.
    #[error("key-state discovery claim parsing failed: {source}")]
    DiscoveryClaimParse {
        /// Underlying `keri-codec` codec failure.
        #[source]
        source: CodecError,
    },
    /// Canonical BADA handle-claim attribute object decoding failed.
    #[error("handle claim attribute decoding failed: {source}")]
    HandleAttributesParse {
        /// Underlying `serde_json` parse failure.
        #[source]
        source: serde_json::Error,
    },
    /// Qualified Base64 digest decoding failed.
    #[error("SAID qualified Base64 decoding failed: {source}")]
    SaidDecode {
        /// Underlying `cesr` matter build failure.
        #[source]
        source: MatterBuildError,
    },
    /// Identifier extracted from a verified event failed Bombay canonical validation.
    #[error("event identifier failed canonical AID validation: {source}")]
    IdentifierValidation {
        /// Underlying identifier validation failure.
        #[source]
        source: ValidationError,
    },
    /// Routed message carried a non-`rpy` message type (e.g. `qry`).
    #[error("reply frame must carry message type `rpy`")]
    WrongRoutedKind,
    /// Required controller or reply signer attachment was absent.
    #[error("frame is missing required signer attachments")]
    MissingSignature,
    /// A transferable `-F` signature group contained zero signatures (`-AAA`).
    #[error("transferable signature group must contain at least one signature")]
    EmptySignatureGroup,
    /// SAID string failed canonical ASCII/digest validation.
    #[error("SAID must be a canonical qualified Base64 digest")]
    InvalidSaid,
    /// Handle string violated the strict ASCII hosted/domain handle grammar.
    #[error("handle is malformed or not canonically normalized")]
    InvalidHandle,
    /// Requested page item count or raw-byte budget was outside permitted bounds.
    #[error("pagination count or raw-byte budget is out of range")]
    InvalidPaginationBound,
    /// Sequence number was zero where `>= 1` is required or overflowed `u64`.
    #[error("sequence number is invalid or overflows u64")]
    InvalidSequenceNumber,
    /// Registrar claim revision was zero.
    #[error("handle record revision must be at least 1")]
    InvalidRevision,
    /// Relay fetch page contained duplicate `command_id` entries.
    #[error("relay fetch page contains duplicate command_id entries")]
    DuplicateCommandId,
    /// Declared metadata disagreed with the embedded canonical CESR frame or cursor invariants.
    #[error("metadata disagreed with embedded CESR frame or pagination invariant")]
    MetadataFrameMismatch,
    /// Page exceeded its item-count or raw-byte ceiling.
    #[error("page exceeded configured item-count or raw-byte budget")]
    PageBudgetExceeded,
    /// Caller-supplied `recipient_aid` or `wake_class` disagreed with `BoundRelayEnvelope`.
    #[error("relay envelope context disagreed with caller argument")]
    EnvelopeContextMismatch,
}

pub(crate) mod serde_principal_aid {
    use bombay::ports::identity::PrincipalAid;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(crate) fn serialize<S: Serializer>(
        aid: &PrincipalAid,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&aid.to_qb64())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PrincipalAid, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(de::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueBytesWire {
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandleClaimAttributes {
    i: String,
    handle: String,
}

/// Canonical validated KERI digest SAID wrapper (plain qb64 string on JSON wire).
#[derive(Clone, Debug, Eq)]
pub struct EventSaid {
    said: Said<'static>,
}

impl Ord for EventSaid {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.said.as_matter();
        let b = other.said.as_matter();
        a.code()
            .as_str()
            .cmp(b.code().as_str())
            .then_with(|| a.soft().cmp(b.soft()))
            .then_with(|| a.raw().cmp(b.raw()))
    }
}

impl PartialOrd for EventSaid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for EventSaid {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Hash for EventSaid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let matter = self.said.as_matter();
        matter.code().as_str().hash(state);
        matter.soft().hash(state);
        matter.raw().hash(state);
    }
}

impl fmt::Display for EventSaid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_qb64())
    }
}

impl Serialize for EventSaid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_qb64())
    }
}

impl<'de> Deserialize<'de> for EventSaid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_qb64(&raw).map_err(de::Error::custom)
    }
}

impl EventSaid {
    /// Wrap an already-validated KERI [`Said<'static>`].
    #[must_use]
    pub const fn from_said(said: Said<'static>) -> Self {
        Self { said }
    }

    /// Parse and strictly validate a canonical qualified Base64 digest SAID string.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidSaid`] or [`RpcWireError::SaidDecode`] when `qb64` is
    /// empty, oversized, non-canonical, or not a valid CESR digest primitive.
    pub fn from_qb64(qb64: &str) -> Result<Self, RpcWireError> {
        if qb64.is_empty() || qb64.len() > MAX_IDENTITY_STR_BYTES || !is_cesr_qb64_ascii(qb64) {
            return Err(RpcWireError::InvalidSaid);
        }
        let matter = MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes())
            .map_err(|source| RpcWireError::SaidDecode { source })?;
        let narrowed =
            matter
                .narrow::<DigestCode>()
                .map_err(|source| RpcWireError::SaidDecode {
                    source: MatterBuildError::Validation(source),
                })?;
        if narrowed.to_qb64() != qb64 {
            return Err(RpcWireError::InvalidSaid);
        }
        Ok(Self {
            said: Said::from_matter(narrowed.into_static()),
        })
    }

    /// Borrow the underlying KERI [`Said<'static>`].
    #[must_use]
    pub const fn as_said(&self) -> &Said<'static> {
        &self.said
    }

    /// Encode as canonical qualified Base64.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        self.said.as_matter().to_qb64()
    }
}

/// Canonical `(sn, said)` coordinate identifying a KERI establishment or event record.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KelCoordinate {
    /// Sequence number (`u64`).
    pub sn: u64,
    /// Canonical event SAID.
    pub said: EventSaid,
}

/// Opaque validated canonical CESR detached `rct` receipt frame with mandatory endorsement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReceiptFrame {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for ReceiptFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = OpaqueBytesWire::deserialize(deserializer)?;
        Self::from_single_receipt_default(wire.bytes).map_err(de::Error::custom)
    }
}

impl ReceiptFrame {
    /// Validate that `bytes` holds exactly one bounded, endorsed CESR `rct` receipt frame.
    ///
    /// Rejects empty, oversized, trailing-byte, unendorsed, and empty `-F` (`-AAA`) frames.
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on size, framing, endorsement, or trailing-byte failure.
    pub fn from_single_receipt(
        bytes: Vec<u8>,
        limits: MessageLimits,
    ) -> Result<Self, RpcWireError> {
        validate_frame_bounds(&bytes, MAX_WIRE_FRAME_BYTES)?;
        let (parsed, rest) = ReceiptMessage::parse(&bytes, limits)
            .map_err(|source| RpcWireError::ReceiptParse { source })?;
        if !rest.is_empty() {
            return Err(RpcWireError::TrailingBytes);
        }
        validate_non_empty_transferable_groups(parsed.trans_receipts())?;
        Ok(Self { bytes })
    }

    /// Validate with [`DEFAULT_MESSAGE_LIMITS`].
    ///
    /// # Errors
    /// Returns [`RpcWireError`] if validation fails.
    pub fn from_single_receipt_default(bytes: Vec<u8>) -> Result<Self, RpcWireError> {
        Self::from_single_receipt(bytes, DEFAULT_MESSAGE_LIMITS)
    }

    /// Borrow the exact canonical CESR receipt bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume into raw canonical CESR receipt bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Parse the validated receipt frame under [`DEFAULT_MESSAGE_LIMITS`].
    ///
    /// # Errors
    /// Returns [`RpcWireError::ReceiptParse`] or [`RpcWireError::TrailingBytes`].
    pub fn parse_default(&self) -> Result<ReceiptMessage<'_>, RpcWireError> {
        let (parsed, rest) = ReceiptMessage::parse(&self.bytes, DEFAULT_MESSAGE_LIMITS)
            .map_err(|source| RpcWireError::ReceiptParse { source })?;
        if !rest.is_empty() {
            return Err(RpcWireError::TrailingBytes);
        }
        Ok(parsed)
    }
}

/// Opaque validated canonical V1 signed KERI `rpy` reply frame.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReplyFrame {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for ReplyFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = OpaqueBytesWire::deserialize(deserializer)?;
        Self::from_single_reply_default(wire.bytes).map_err(de::Error::custom)
    }
}

impl ReplyFrame {
    /// Validate that `bytes` holds exactly one bounded, signed canonical V1 KERI `rpy` frame.
    ///
    /// Rejects `qry`, trailing bytes, unsigned replies, and empty `-F` (`-AAA`) groups.
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on size, framing, kind, signer, or trailing-byte failure.
    pub fn from_single_reply(bytes: Vec<u8>, limits: MessageLimits) -> Result<Self, RpcWireError> {
        validate_frame_bounds(&bytes, MAX_WIRE_FRAME_BYTES)?;
        let (parsed, rest) = RoutedMessage::parse(&bytes, limits)
            .map_err(|source| RpcWireError::ReplyParse { source })?;
        if !rest.is_empty() {
            return Err(RpcWireError::TrailingBytes);
        }
        if parsed.routed().kind() != MessageType::Rpy {
            return Err(RpcWireError::WrongRoutedKind);
        }
        if parsed.nontransferable_signers().is_empty() && parsed.transferable_signers().is_empty() {
            return Err(RpcWireError::MissingSignature);
        }
        validate_non_empty_transferable_groups(parsed.transferable_signers())?;
        Ok(Self { bytes })
    }

    /// Validate with [`DEFAULT_MESSAGE_LIMITS`].
    ///
    /// # Errors
    /// Returns [`RpcWireError`] if validation fails.
    pub fn from_single_reply_default(bytes: Vec<u8>) -> Result<Self, RpcWireError> {
        Self::from_single_reply(bytes, DEFAULT_MESSAGE_LIMITS)
    }

    /// Borrow the exact canonical CESR reply bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume into raw canonical CESR reply bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Parse the validated reply frame under [`DEFAULT_MESSAGE_LIMITS`].
    ///
    /// # Errors
    /// Returns [`RpcWireError::ReplyParse`] or [`RpcWireError::TrailingBytes`].
    pub fn parse_default(&self) -> Result<RoutedMessage<'_>, RpcWireError> {
        let (parsed, rest) = RoutedMessage::parse(&self.bytes, DEFAULT_MESSAGE_LIMITS)
            .map_err(|source| RpcWireError::ReplyParse { source })?;
        if !rest.is_empty() {
            return Err(RpcWireError::TrailingBytes);
        }
        Ok(parsed)
    }
}

/// Classification of a [`NormalizedHandle`] (hosted `local@domain` vs bare DNS `domain`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum HandleKind {
    /// Registrar-hosted handle (`local@domain`, e.g. `alice@selo.id`).
    Hosted,
    /// Domain-owned handle (`domain`, e.g. `alice.example.com`).
    Domain,
}

/// Canonical lowercase ASCII handle validated fail-closed on deserialization.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NormalizedHandle {
    value: String,
    kind: HandleKind,
}

impl fmt::Display for NormalizedHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

impl Serialize for NormalizedHandle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.value)
    }
}

impl<'de> Deserialize<'de> for NormalizedHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

impl NormalizedHandle {
    /// Strictly parse an already-normalized lowercase ASCII handle.
    ///
    /// Rejects uppercase characters, surrounding/internal whitespace, control characters,
    /// empty/single-label domains, trailing dots, numeric TLDs, and malformed local parts.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidHandle`] when `input` violates the handle grammar.
    pub fn parse(input: &str) -> Result<Self, RpcWireError> {
        if input.is_empty() || input.len() > MAX_HANDLE_BYTES {
            return Err(RpcWireError::InvalidHandle);
        }
        if let Some((local, domain)) = input.split_once('@') {
            if domain.contains('@') || !is_valid_local_part(local) || !is_valid_domain(domain) {
                return Err(RpcWireError::InvalidHandle);
            }
            Ok(Self {
                value: input.to_owned(),
                kind: HandleKind::Hosted,
            })
        } else {
            if !is_valid_domain(input) {
                return Err(RpcWireError::InvalidHandle);
            }
            Ok(Self {
                value: input.to_owned(),
                kind: HandleKind::Domain,
            })
        }
    }

    /// Trim surrounding whitespace, lowercase ASCII characters, and strictly validate.
    ///
    /// Use only for local caller normalization; wire deserialization always calls [`Self::parse`].
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidHandle`] if the normalized string violates the grammar.
    pub fn normalize_and_parse(input: &str) -> Result<Self, RpcWireError> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_HANDLE_BYTES {
            return Err(RpcWireError::InvalidHandle);
        }
        let normalized = trimmed.to_ascii_lowercase();
        Self::parse(&normalized)
    }

    /// Borrow the canonical handle string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Return whether this handle is hosted (`local@domain`) or domain-owned.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        self.kind
    }
}

/// Validated submission request carrying one signed KERI event frame to `WitnessRpc`.
///
/// # Trust Scope
/// Enforces CESR event framing, canonical SAID/JSON structure, byte bounds, sequence-number
/// domain (`icp`/`dip` at `sn == 0`; `rot`/`drt`/`ixn` at `sn >= 1`), and presence of controller
/// signatures. Domain ports and callers own cryptographic signature verification and KEL validation
/// via `selo_verify::Verifier`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessSubmitRequest {
    event_frame: CesrFrame,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessSubmitRequestWire {
    event_frame: CesrFrame,
}

impl<'de> Deserialize<'de> for WitnessSubmitRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessSubmitRequestWire::deserialize(deserializer)?;
        Self::new(wire.event_frame).map_err(de::Error::custom)
    }
}

impl WitnessSubmitRequest {
    /// Wrap one signed KERI event frame bounded by [`MAX_WITNESS_EVENT_RPC_BYTES`].
    ///
    /// # Errors
    /// Returns [`RpcWireError::SizeBound`], [`RpcWireError::EventParse`],
    /// [`RpcWireError::TrailingBytes`], or [`RpcWireError::MissingSignature`].
    pub fn new(event_frame: CesrFrame) -> Result<Self, RpcWireError> {
        let _parsed = parse_signed_rpc_event(&event_frame)?;
        Ok(Self { event_frame })
    }

    /// Borrow the canonical signed KERI event frame.
    #[must_use]
    pub const fn event_frame(&self) -> &CesrFrame {
        &self.event_frame
    }

    /// Consume into the underlying [`CesrFrame`].
    #[must_use]
    pub fn into_event_frame(self) -> CesrFrame {
        self.event_frame
    }
}

/// Validated witness receipt response issued only after durable commit (`SyncAll` / `synchronous_commit = on`).
///
/// # Trust Scope
/// Enforces detached `rct` CESR framing, byte bounds, `u64` sequence-number bounds, valid
/// subject AID, absence of `-F` transferable receipts, and `-C` receiptor prefix matching
/// `witness_aid` (or `-B` witness indexed signatures). Callers own cryptographic receipt
/// signature verification against the pinned witness key (`selo_verify::Verifier`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessReceiptResponse {
    witness_aid: InfraNodeAid,
    receipt_frame: ReceiptFrame,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessReceiptResponseWire {
    witness_aid: InfraNodeAid,
    receipt_frame: ReceiptFrame,
}

impl<'de> Deserialize<'de> for WitnessReceiptResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessReceiptResponseWire::deserialize(deserializer)?;
        Self::new(wire.witness_aid, wire.receipt_frame).map_err(de::Error::custom)
    }
}

impl WitnessReceiptResponse {
    /// Validate that `receipt_frame` fits [`MAX_RECEIPT_RPC_BYTES`], carries no `-F`
    /// transferable endorsements, and binds `witness_aid` cleanly.
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on size, framing, or signer-mismatch failure.
    pub fn new(
        witness_aid: InfraNodeAid,
        receipt_frame: ReceiptFrame,
    ) -> Result<Self, RpcWireError> {
        validate_frame_bounds(receipt_frame.as_bytes(), MAX_RECEIPT_RPC_BYTES)?;
        let parsed = receipt_frame.parse_default()?;
        let _sn = u64::try_from(parsed.receipt().sn().value())
            .map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
        let _aid = PrincipalAid::try_from(parsed.receipt().prefix().clone().into_static())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        if !parsed.trans_receipts().is_empty() {
            return Err(RpcWireError::MetadataFrameMismatch);
        }
        let couples = parsed.couples();
        if couples.is_empty() {
            if parsed.wigs().is_empty() {
                return Err(RpcWireError::MissingSignature);
            }
        } else if !couples
            .iter()
            .all(|couple| couple.receiptor() == witness_aid.as_basic_prefix())
        {
            return Err(RpcWireError::MetadataFrameMismatch);
        }
        Ok(Self {
            witness_aid,
            receipt_frame,
        })
    }

    /// Non-transferable Witness `InfraNodeAid` that issued the receipt.
    #[must_use]
    pub const fn witness_aid(&self) -> &InfraNodeAid {
        &self.witness_aid
    }

    /// Exact canonical detached CESR `rct` receipt frame.
    #[must_use]
    pub const fn receipt_frame(&self) -> &ReceiptFrame {
        &self.receipt_frame
    }

    /// Consume into the underlying [`ReceiptFrame`].
    #[must_use]
    pub fn into_receipt_frame(self) -> ReceiptFrame {
        self.receipt_frame
    }
}

/// Reason a submitted event was parked in the witness's bounded-TTL `EscrowActor`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WitnessEscrowReason {
    /// Prior sequence number has not yet been committed.
    OutOfOrder,
    /// Multi-signature threshold has not yet been met.
    PartialSignatures,
    /// Delegating seal anchor has not yet been observed.
    UnanchoredDelegation,
}

/// Proven domain or policy refusal returned by `WitnessRpc::submit_event`.
///
/// Never encodes `CommitUncertain` or `Unavailable` (Law 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WitnessRejection {
    /// Event conflicted with an already-committed event at `sn`.
    Duplicity {
        /// Sequence number where duplicity occurred.
        sn: u64,
    },
    /// Event failed cryptographic or structural verification.
    InvalidEvent,
    /// Submitting or responding witness is not trusted for this event.
    UntrustedWitness,
    /// Per-AID or global submission/escrow quota was exhausted.
    QuotaExceeded,
}

/// Authoritative outcome of `WitnessRpc::submit_event`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WitnessSubmitOutcome {
    /// Event was durably committed and receipted.
    Receipted(Box<WitnessReceiptResponse>),
    /// Event was parked in the bounded-TTL escrow awaiting missing prerequisites.
    Escrowed {
        /// Witness holding the escrowed event.
        witness_aid: InfraNodeAid,
        /// Closed escrow reason.
        reason: WitnessEscrowReason,
    },
    /// Proven domain/policy refusal (event was not committed).
    Rejected(WitnessRejection),
    /// Post-`recover()` write outcome remained ambiguous (`EntityError::Uncertain`).
    CommitUncertain,
    /// Witness storage or service was unavailable before commit.
    Unavailable,
}

/// Request fetching the latest committed key state for `aid` from `WitnessRpc`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessKeyStateRequest {
    /// Subject controller AID whose key state is requested.
    #[serde(with = "serde_principal_aid")]
    pub aid: PrincipalAid,
}

/// Validated witness key-state response anchored by the exact signed latest event frame.
///
/// # Trust Scope
/// Enforces CESR framing, byte bounds, metadata-to-frame agreement, KERI sequence-number and
/// establishment-vs-`ixn` consistency, and `/ksn/{aid}` witness-prefix / state-field /
/// well-formedness binding. Callers own cryptographic signature verification of `latest_event`
/// and `key_state_notice` (`selo_verify::Verifier` / `keri::DiscoveryJudge`) and quorum checks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessKeyState {
    witness_aid: InfraNodeAid,
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    latest_sn: u64,
    latest_said: EventSaid,
    last_establishment: KelCoordinate,
    latest_event: CesrFrame,
    key_state_notice: Option<ReplyFrame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKeyStateWire {
    witness_aid: InfraNodeAid,
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    latest_sn: u64,
    latest_said: EventSaid,
    last_establishment: KelCoordinate,
    latest_event: CesrFrame,
    key_state_notice: Option<ReplyFrame>,
}

impl<'de> Deserialize<'de> for WitnessKeyState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessKeyStateWire::deserialize(deserializer)?;
        let validated = Self::new(
            wire.witness_aid,
            wire.last_establishment,
            wire.latest_event,
            wire.key_state_notice,
        )
        .map_err(de::Error::custom)?;
        if validated.aid != wire.aid
            || validated.latest_sn != wire.latest_sn
            || validated.latest_said != wire.latest_said
        {
            return Err(de::Error::custom(RpcWireError::MetadataFrameMismatch));
        }
        Ok(validated)
    }
}

impl WitnessKeyState {
    /// Construct a validated [`WitnessKeyState`], deriving `(aid, latest_sn, latest_said)`
    /// directly from `latest_event`.
    ///
    /// # Errors
    /// Returns [`RpcWireError`] if byte budgets, event signature presence, establishment-vs-`ixn`
    /// consistency, or `/ksn/{aid}` discovery-claim & witness-signer binding fail.
    pub fn new(
        witness_aid: InfraNodeAid,
        last_establishment: KelCoordinate,
        latest_event: CesrFrame,
        key_state_notice: Option<ReplyFrame>,
    ) -> Result<Self, RpcWireError> {
        let parsed = parse_signed_rpc_event_message(&latest_event)?;
        validate_establishment_consistency(&parsed.summary, &last_establishment)?;
        if let Some(ref ksn) = key_state_notice {
            validate_key_state_notice(
                &witness_aid,
                &parsed.summary,
                parsed.message.event(),
                &last_establishment,
                ksn,
            )?;
            let combined = latest_event
                .as_bytes()
                .len()
                .saturating_add(ksn.as_bytes().len());
            if combined > MAX_RPC_RAW_PAYLOAD_BYTES {
                return Err(RpcWireError::SizeBound {
                    limit: MAX_RPC_RAW_PAYLOAD_BYTES,
                });
            }
        }
        Ok(Self {
            witness_aid,
            aid: parsed.summary.aid,
            latest_sn: parsed.summary.sn,
            latest_said: parsed.summary.said,
            last_establishment,
            latest_event,
            key_state_notice,
        })
    }

    /// Responding witness AID.
    #[must_use]
    pub const fn witness_aid(&self) -> &InfraNodeAid {
        &self.witness_aid
    }

    /// Subject controller AID derived from `latest_event`.
    #[must_use]
    pub const fn aid(&self) -> &PrincipalAid {
        &self.aid
    }

    /// Latest committed sequence number derived from `latest_event`.
    #[must_use]
    pub const fn latest_sn(&self) -> u64 {
        self.latest_sn
    }

    /// Latest committed event SAID derived from `latest_event`.
    #[must_use]
    pub const fn latest_said(&self) -> &EventSaid {
        &self.latest_said
    }

    /// Last committed establishment event coordinate.
    #[must_use]
    pub const fn last_establishment(&self) -> &KelCoordinate {
        &self.last_establishment
    }

    /// Exact canonical signed latest event frame.
    #[must_use]
    pub const fn latest_event(&self) -> &CesrFrame {
        &self.latest_event
    }

    /// Optional witness-signed `/ksn/{aid}` discovery notice.
    #[must_use]
    pub const fn key_state_notice(&self) -> Option<&ReplyFrame> {
        self.key_state_notice.as_ref()
    }
}

/// Authoritative outcome of `WitnessRpc::get_key_state`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WitnessKeyStateOutcome {
    /// Key state found for the requested AID.
    Found(Box<WitnessKeyState>),
    /// AID is unknown to this witness.
    NotFound,
    /// Witness storage or service was unavailable.
    Unavailable,
}

/// Bounded paginated request retrieving KEL records starting at `from_sn`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessKelPageRequest {
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    from_sn: u64,
    max_events: u16,
    max_raw_bytes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKelPageRequestWire {
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    from_sn: u64,
    max_events: u16,
    max_raw_bytes: u32,
}

impl<'de> Deserialize<'de> for WitnessKelPageRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessKelPageRequestWire::deserialize(deserializer)?;
        Self::new(wire.aid, wire.from_sn, wire.max_events, wire.max_raw_bytes)
            .map_err(de::Error::custom)
    }
}

impl WitnessKelPageRequest {
    /// Construct a validated paginated KEL request.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidPaginationBound`] if `max_events` is outside
    /// `1..=MAX_KEL_PAGE_EVENTS` or `max_raw_bytes` is outside
    /// `MIN_KEL_PAGE_MAX_RAW_BYTES..=MAX_KEL_PAGE_RAW_BYTES`.
    pub fn new(
        aid: PrincipalAid,
        from_sn: u64,
        max_events: u16,
        max_raw_bytes: u32,
    ) -> Result<Self, RpcWireError> {
        if !(1..=MAX_KEL_PAGE_EVENTS).contains(&max_events)
            || !(MIN_KEL_PAGE_MAX_RAW_BYTES..=MAX_KEL_PAGE_RAW_BYTES).contains(&max_raw_bytes)
        {
            return Err(RpcWireError::InvalidPaginationBound);
        }
        Ok(Self {
            aid,
            from_sn,
            max_events,
            max_raw_bytes,
        })
    }

    /// Construct a request with default item-count and raw-byte bounds.
    #[must_use]
    pub const fn default_from(aid: PrincipalAid, from_sn: u64) -> Self {
        Self {
            aid,
            from_sn,
            max_events: DEFAULT_KEL_PAGE_MAX_EVENTS,
            max_raw_bytes: DEFAULT_KEL_PAGE_MAX_RAW_BYTES,
        }
    }

    /// Subject AID whose KEL is requested.
    #[must_use]
    pub const fn aid(&self) -> &PrincipalAid {
        &self.aid
    }

    /// Inclusive first sequence number requested.
    #[must_use]
    pub const fn from_sn(&self) -> u64 {
        self.from_sn
    }

    /// Maximum event records allowed in the response page.
    #[must_use]
    pub const fn max_events(&self) -> u16 {
        self.max_events
    }

    /// Maximum combined raw CESR bytes allowed in the response page.
    #[must_use]
    pub const fn max_raw_bytes(&self) -> u32 {
        self.max_raw_bytes
    }
}

/// Closed continuation cursor for [`WitnessKelPage`] (never a `bool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KelPageCursor {
    /// No further committed events follow this page.
    Complete,
    /// Additional events begin at `next_sn` (strictly `last.sn + 1`).
    More {
        /// Inclusive next sequence number to request.
        next_sn: u64,
    },
}

/// One committed KERI event and its detached witness receipts inside a [`WitnessKelPage`].
///
/// # Trust Scope
/// Enforces CESR framing, byte/count budgets, sequence-number domain, and `(prefix, sn, said)`
/// binding across the event frame and every attached detached receipt. Callers own cryptographic
/// event, KEL, and witness receipt verification (`selo_verify::Verifier`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessKelRecord {
    sn: u64,
    event_frame: CesrFrame,
    receipt_frames: Vec<ReceiptFrame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKelRecordWire {
    sn: u64,
    event_frame: CesrFrame,
    receipt_frames: Vec<ReceiptFrame>,
}

impl<'de> Deserialize<'de> for WitnessKelRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessKelRecordWire::deserialize(deserializer)?;
        Self::new(wire.sn, wire.event_frame, wire.receipt_frames).map_err(de::Error::custom)
    }
}

impl WitnessKelRecord {
    /// Validate one KEL record and confirm every detached receipt targets `(prefix, sn, said)`.
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on byte budget, count, signature, or coordinate mismatch.
    pub fn new(
        sn: u64,
        event_frame: CesrFrame,
        receipt_frames: Vec<ReceiptFrame>,
    ) -> Result<Self, RpcWireError> {
        if receipt_frames.len() > MAX_RECEIPTS_PER_KEL_RECORD {
            return Err(RpcWireError::PageBudgetExceeded);
        }
        let summary = parse_signed_rpc_event(&event_frame)?;
        if summary.sn != sn {
            return Err(RpcWireError::MetadataFrameMismatch);
        }
        let mut total = event_frame.as_bytes().len();
        for receipt in &receipt_frames {
            validate_frame_bounds(receipt.as_bytes(), MAX_RECEIPT_RPC_BYTES)?;
            let parsed = receipt.parse_default()?;
            let rct = parsed.receipt();
            let rct_sn = u64::try_from(rct.sn().value())
                .map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
            if rct.prefix() != summary.aid.as_ref()
                || rct_sn != sn
                || rct.said() != summary.said.as_said()
            {
                return Err(RpcWireError::MetadataFrameMismatch);
            }
            total = total.saturating_add(receipt.as_bytes().len());
        }
        if total > MAX_WITNESS_KEL_RECORD_RPC_BYTES {
            return Err(RpcWireError::SizeBound {
                limit: MAX_WITNESS_KEL_RECORD_RPC_BYTES,
            });
        }
        Ok(Self {
            sn,
            event_frame,
            receipt_frames,
        })
    }

    /// Sequence number of this committed event.
    #[must_use]
    pub const fn sn(&self) -> u64 {
        self.sn
    }

    /// Exact canonical signed event frame.
    #[must_use]
    pub const fn event_frame(&self) -> &CesrFrame {
        &self.event_frame
    }

    /// Detached canonical receipt frames endorsing this event.
    #[must_use]
    pub fn receipt_frames(&self) -> &[ReceiptFrame] {
        &self.receipt_frames
    }

    /// Total raw CESR bytes across the event frame and all attached receipt frames.
    #[must_use]
    pub fn raw_byte_len(&self) -> usize {
        self.receipt_frames
            .iter()
            .fold(self.event_frame.as_bytes().len(), |acc, rct| {
                acc.saturating_add(rct.as_bytes().len())
            })
    }
}

/// Bounded, contiguous page of KEL records returned by `WitnessRpc::get_kel_page`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WitnessKelPage {
    witness_aid: InfraNodeAid,
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    events: Vec<WitnessKelRecord>,
    cursor: KelPageCursor,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessKelPageWire {
    witness_aid: InfraNodeAid,
    #[serde(with = "serde_principal_aid")]
    aid: PrincipalAid,
    events: Vec<WitnessKelRecord>,
    cursor: KelPageCursor,
}

impl<'de> Deserialize<'de> for WitnessKelPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessKelPageWire::deserialize(deserializer)?;
        Self::new(wire.witness_aid, wire.aid, wire.events, wire.cursor).map_err(de::Error::custom)
    }
}

impl WitnessKelPage {
    /// Validate record count, total raw-byte budget, AID uniformity, contiguous `sn`, and cursor.
    ///
    /// Empty `events` is valid only with [`KelPageCursor::Complete`] (known AID with
    /// `from_sn > latest_sn`).
    ///
    /// # Errors
    /// Returns [`RpcWireError::PageBudgetExceeded`] or [`RpcWireError::MetadataFrameMismatch`].
    pub fn new(
        witness_aid: InfraNodeAid,
        aid: PrincipalAid,
        events: Vec<WitnessKelRecord>,
        cursor: KelPageCursor,
    ) -> Result<Self, RpcWireError> {
        if events.len() > usize::from(MAX_KEL_PAGE_EVENTS) {
            return Err(RpcWireError::PageBudgetExceeded);
        }
        let mut total_bytes: usize = 0;
        let mut prev_sn: Option<u64> = None;
        let mut prev_said: Option<EventSaid> = None;
        for record in &events {
            let parsed = parse_signed_rpc_event_message(&record.event_frame)?;
            validate_kel_page_record(&aid, record.sn, &parsed, prev_sn, prev_said.as_ref())?;
            prev_sn = Some(record.sn);
            prev_said = Some(parsed.summary.said);
            total_bytes = total_bytes.saturating_add(record.raw_byte_len());
            if total_bytes > MAX_KEL_PAGE_RAW_BYTES as usize {
                return Err(RpcWireError::PageBudgetExceeded);
            }
        }
        validate_kel_cursor(prev_sn, cursor)?;
        Ok(Self {
            witness_aid,
            aid,
            events,
            cursor,
        })
    }

    /// Responding witness AID.
    #[must_use]
    pub const fn witness_aid(&self) -> &InfraNodeAid {
        &self.witness_aid
    }

    /// Subject AID of every record in this page.
    #[must_use]
    pub const fn aid(&self) -> &PrincipalAid {
        &self.aid
    }

    /// Contiguous committed KEL records.
    #[must_use]
    pub fn events(&self) -> &[WitnessKelRecord] {
        &self.events
    }

    /// Pagination continuation cursor.
    #[must_use]
    pub const fn cursor(&self) -> KelPageCursor {
        self.cursor
    }
}

/// Authoritative outcome of `WitnessRpc::get_kel_page`.
///
/// `NotFound` indicates an unknown AID; a known AID polled with `from_sn > latest_sn`
/// returns `Page` with empty `events` and [`KelPageCursor::Complete`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WitnessKelPageOutcome {
    /// Bounded KEL page returned.
    Page(Box<WitnessKelPage>),
    /// AID is unknown to this witness.
    NotFound,
    /// Witness storage or service was unavailable.
    Unavailable,
}

/// Validated handle-claim request binding `(handle, owner_aid)` to a signed BADA `rpy` frame.
///
/// # Trust Scope
/// Enforces `ReplyFrame` framing, byte bounds, [`HANDLE_CLAIM_ROUTE`], canonical
/// `{"i":"...","handle":"..."}` attributes, and owner signer-prefix / establishment-seal
/// consistency (`-C` for non-transferable basic prefixes, `-F` for transferable AIDs). Registrar
/// ports and callers own cryptographic signature verification against the owner's key state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HandleClaimRequest {
    handle: NormalizedHandle,
    #[serde(with = "serde_principal_aid")]
    owner_aid: PrincipalAid,
    signed_reply: ReplyFrame,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandleClaimRequestWire {
    handle: NormalizedHandle,
    #[serde(with = "serde_principal_aid")]
    owner_aid: PrincipalAid,
    signed_reply: ReplyFrame,
}

impl<'de> Deserialize<'de> for HandleClaimRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = HandleClaimRequestWire::deserialize(deserializer)?;
        Self::new(wire.handle, wire.owner_aid, wire.signed_reply).map_err(de::Error::custom)
    }
}

impl HandleClaimRequest {
    /// Validate reply size, [`HANDLE_CLAIM_ROUTE`], canonical `{"i","handle"}` attributes,
    /// and matching owner signer attachments (`-C` non-transferable or `-F` transferable).
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on size, parse, route, attribute, or signer mismatch.
    pub fn new(
        handle: NormalizedHandle,
        owner_aid: PrincipalAid,
        signed_reply: ReplyFrame,
    ) -> Result<Self, RpcWireError> {
        validate_handle_claim_reply(&handle, &owner_aid, &signed_reply)?;
        Ok(Self {
            handle,
            owner_aid,
            signed_reply,
        })
    }

    /// Normalized handle being claimed.
    #[must_use]
    pub const fn handle(&self) -> &NormalizedHandle {
        &self.handle
    }

    /// Claiming controller AID.
    #[must_use]
    pub const fn owner_aid(&self) -> &PrincipalAid {
        &self.owner_aid
    }

    /// Exact canonical signed BADA `rpy` frame.
    #[must_use]
    pub const fn signed_reply(&self) -> &ReplyFrame {
        &self.signed_reply
    }
}

/// Request resolving a normalized handle via `RegistrarRpc::resolve_handle`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleResolveRequest {
    /// Normalized handle to look up.
    pub handle: NormalizedHandle,
}

/// Validated handle registration record returned by `RegistrarRpc`.
///
/// # Trust Scope
/// Enforces `revision >= 1` plus all [`HandleClaimRequest`] structural framing, route, attribute,
/// and signer-prefix invariants. Callers own cryptographic signature verification of `signed_reply`
/// against `owner_aid`'s verified key state (`selo_verify::Verifier` / `keri::DiscoveryJudge`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HandleRecord {
    registrar_aid: InfraNodeAid,
    handle: NormalizedHandle,
    #[serde(with = "serde_principal_aid")]
    owner_aid: PrincipalAid,
    signed_reply: ReplyFrame,
    revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandleRecordWire {
    registrar_aid: InfraNodeAid,
    handle: NormalizedHandle,
    #[serde(with = "serde_principal_aid")]
    owner_aid: PrincipalAid,
    signed_reply: ReplyFrame,
    revision: u64,
}

impl<'de> Deserialize<'de> for HandleRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = HandleRecordWire::deserialize(deserializer)?;
        Self::new(
            wire.registrar_aid,
            wire.handle,
            wire.owner_aid,
            wire.signed_reply,
            wire.revision,
        )
        .map_err(de::Error::custom)
    }
}

impl HandleRecord {
    /// Validate `revision >= 1` and all [`HandleClaimRequest`] reply-binding invariants.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidRevision`] or reply-binding validation failures.
    pub fn new(
        registrar_aid: InfraNodeAid,
        handle: NormalizedHandle,
        owner_aid: PrincipalAid,
        signed_reply: ReplyFrame,
        revision: u64,
    ) -> Result<Self, RpcWireError> {
        if revision == 0 {
            return Err(RpcWireError::InvalidRevision);
        }
        validate_handle_claim_reply(&handle, &owner_aid, &signed_reply)?;
        Ok(Self {
            registrar_aid,
            handle,
            owner_aid,
            signed_reply,
            revision,
        })
    }

    /// Registrar node AID attesting this record.
    #[must_use]
    pub const fn registrar_aid(&self) -> &InfraNodeAid {
        &self.registrar_aid
    }

    /// Claimed normalized handle.
    #[must_use]
    pub const fn handle(&self) -> &NormalizedHandle {
        &self.handle
    }

    /// Owner controller AID bound by `signed_reply`.
    #[must_use]
    pub const fn owner_aid(&self) -> &PrincipalAid {
        &self.owner_aid
    }

    /// Exact canonical signed BADA `rpy` claim frame.
    #[must_use]
    pub const fn signed_reply(&self) -> &ReplyFrame {
        &self.signed_reply
    }

    /// Monotonic registration revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

/// Proven domain or policy refusal returned by `RegistrarRpc::claim_handle`.
///
/// Never encodes `CommitUncertain` or `Unavailable` (Law 3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RegistrarRejection {
    /// Handle is already owned by another AID.
    HandleTaken {
        /// Existing owner AID recorded by the Registrar.
        #[serde(with = "serde_principal_aid")]
        existing_owner_aid: PrincipalAid,
    },
    /// Signed `rpy` frame did not validly bind `(handle, owner_aid)`.
    InvalidClaimBinding,
    /// Claim timestamp/sequence was stale or replayed.
    StaleOrReplayedClaim,
    /// Caller lacked authority to claim or update this handle.
    UnauthorizedController,
    /// Per-AID or global Registrar claim quota was exceeded.
    QuotaExceeded,
}

/// Authoritative outcome of `RegistrarRpc::claim_handle`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HandleClaimOutcome {
    /// Claim committed and recorded.
    Claimed(Box<HandleRecord>),
    /// Proven domain/policy refusal (claim was not committed).
    Rejected(RegistrarRejection),
    /// Post-`recover()` write outcome remained ambiguous (`EntityError::Uncertain`).
    CommitUncertain,
    /// Registrar storage or service was unavailable before commit.
    Unavailable,
}

/// Authoritative outcome of `RegistrarRpc::resolve_handle`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HandleResolveOutcome {
    /// Active claim record found for the handle.
    Found(Box<HandleRecord>),
    /// No claim is registered for the handle.
    NotFound,
    /// Registrar storage or service was unavailable.
    Unavailable,
}

/// A [`SealedRelayEnvelope`] paired with its authenticated [`EnvelopeContext`] for
/// ergonomic `RelayClient::enqueue_encrypted` submission (HLD §8.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundRelayEnvelope {
    context: EnvelopeContext,
    sealed: SealedRelayEnvelope,
}

impl BoundRelayEnvelope {
    /// Validate that `context` identifies valid principals and `sealed` fits within
    /// [`MAX_RELAY_ENVELOPE_RPC_BYTES`].
    ///
    /// # Errors
    /// Returns [`RpcWireError::SizeBound`] when `sealed` exceeds [`MAX_RELAY_ENVELOPE_RPC_BYTES`]
    /// or [`RpcWireError::IdentifierValidation`] when either AID in `context` is invalid.
    pub fn new(
        context: EnvelopeContext,
        sealed: SealedRelayEnvelope,
    ) -> Result<Self, RpcWireError> {
        validate_frame_bounds(sealed.as_bytes(), MAX_RELAY_ENVELOPE_RPC_BYTES)?;
        let _sender_aid = PrincipalAid::try_from(context.sender_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        let _recipient_aid = PrincipalAid::try_from(context.recipient_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        Ok(Self { context, sealed })
    }

    /// Borrow the bound HPKE [`EnvelopeContext`].
    #[must_use]
    pub const fn context(&self) -> &EnvelopeContext {
        &self.context
    }

    /// Borrow the validated [`SealedRelayEnvelope`].
    #[must_use]
    pub const fn sealed(&self) -> &SealedRelayEnvelope {
        &self.sealed
    }

    /// Consume into the underlying [`SealedRelayEnvelope`].
    #[must_use]
    pub fn into_sealed(self) -> SealedRelayEnvelope {
        self.sealed
    }
}

/// Validated request enqueuing an E2EE Relay envelope (and optional `<= 2 KiB` push teaser).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayEnqueueRequest {
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    encrypted_envelope: SealedRelayEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    push_teaser: Option<SealedPushTeaser>,
    wake_class: WakeClass,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayEnqueueRequestWire {
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    encrypted_envelope: SealedRelayEnvelope,
    #[serde(default)]
    push_teaser: Option<SealedPushTeaser>,
    wake_class: WakeClass,
}

impl<'de> Deserialize<'de> for RelayEnqueueRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayEnqueueRequestWire::deserialize(deserializer)?;
        let context = EnvelopeContext::new(
            wire.sender_aid.as_ref().clone(),
            wire.recipient_aid.as_ref().clone(),
            wire.command_id,
            wire.wake_class,
        );
        Self::new(&context, wire.encrypted_envelope, wire.push_teaser).map_err(de::Error::custom)
    }
}

impl RelayEnqueueRequest {
    /// Validate envelope size (`<= 7 KiB`) and combined `envelope + teaser` size (`<= 9 KiB`).
    ///
    /// # Errors
    /// Returns [`RpcWireError::SizeBound`] or [`RpcWireError::IdentifierValidation`].
    pub fn new(
        context: &EnvelopeContext,
        encrypted_envelope: SealedRelayEnvelope,
        push_teaser: Option<SealedPushTeaser>,
    ) -> Result<Self, RpcWireError> {
        validate_frame_bounds(encrypted_envelope.as_bytes(), MAX_RELAY_ENVELOPE_RPC_BYTES)?;
        let combined = encrypted_envelope
            .as_bytes()
            .len()
            .saturating_add(push_teaser.as_ref().map_or(0, |t| t.as_bytes().len()));
        if combined > MAX_RPC_RAW_PAYLOAD_BYTES {
            return Err(RpcWireError::SizeBound {
                limit: MAX_RPC_RAW_PAYLOAD_BYTES,
            });
        }
        let sender_aid = PrincipalAid::try_from(context.sender_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        let recipient_aid = PrincipalAid::try_from(context.recipient_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        Ok(Self {
            sender_aid,
            recipient_aid,
            command_id: context.command_id().clone(),
            encrypted_envelope,
            push_teaser,
            wake_class: context.wake_class(),
        })
    }

    /// Sender AID bound into the HPKE AAD [`EnvelopeContext`].
    #[must_use]
    pub const fn sender_aid(&self) -> &PrincipalAid {
        &self.sender_aid
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Deterministic idempotency key (`CommandId`).
    #[must_use]
    pub const fn command_id(&self) -> &CommandId {
        &self.command_id
    }

    /// Validated `X-Wing` + `AES-256-GCM` ciphertext envelope.
    #[must_use]
    pub const fn encrypted_envelope(&self) -> &SealedRelayEnvelope {
        &self.encrypted_envelope
    }

    /// Optional `<= 2 KiB` encrypted push teaser for `selo-push` / iOS NSE / Android FCM.
    #[must_use]
    pub const fn push_teaser(&self) -> Option<&SealedPushTeaser> {
        self.push_teaser.as_ref()
    }

    /// Closed wake urgency class.
    #[must_use]
    pub const fn wake_class(&self) -> WakeClass {
        self.wake_class
    }

    /// Reconstruct the [`EnvelopeContext`] bound to this request.
    #[must_use]
    pub fn envelope_context(&self) -> EnvelopeContext {
        EnvelopeContext::new(
            self.sender_aid.as_ref().clone(),
            self.recipient_aid.as_ref().clone(),
            self.command_id.clone(),
            self.wake_class,
        )
    }
}

/// Closed disposition indicating whether `RelayRpc::enqueue` inserted or deduplicated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayEnqueueDisposition {
    /// New envelope appended at `seq_id`.
    Enqueued,
    /// Existing envelope with identical `(recipient_aid, command_id)` reused at `seq_id`.
    Deduplicated,
}

/// Receipt returned by `RelayRpc::enqueue` after durable queue admission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayEnqueueReceipt {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    seq_id: u64,
    disposition: RelayEnqueueDisposition,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayEnqueueReceiptWire {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    seq_id: u64,
    disposition: RelayEnqueueDisposition,
}

impl<'de> Deserialize<'de> for RelayEnqueueReceipt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayEnqueueReceiptWire::deserialize(deserializer)?;
        Self::new(
            wire.recipient_aid,
            wire.command_id,
            wire.seq_id,
            wire.disposition,
        )
        .map_err(de::Error::custom)
    }
}

impl RelayEnqueueReceipt {
    /// Construct a validated receipt enforcing `seq_id >= 1`.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidSequenceNumber`] when `seq_id == 0`.
    pub fn new(
        recipient_aid: PrincipalAid,
        command_id: CommandId,
        seq_id: u64,
        disposition: RelayEnqueueDisposition,
    ) -> Result<Self, RpcWireError> {
        if seq_id == 0 {
            return Err(RpcWireError::InvalidSequenceNumber);
        }
        Ok(Self {
            recipient_aid,
            command_id,
            seq_id,
            disposition,
        })
    }

    /// Target mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Deterministic command identifier.
    #[must_use]
    pub const fn command_id(&self) -> &CommandId {
        &self.command_id
    }

    /// Assigned monotonic queue sequence identifier (`>= 1`).
    #[must_use]
    pub const fn seq_id(&self) -> u64 {
        self.seq_id
    }

    /// Whether the message was newly enqueued or deduplicated.
    #[must_use]
    pub const fn disposition(&self) -> RelayEnqueueDisposition {
        self.disposition
    }
}

/// Proven domain or policy refusal returned by `RelayRpc` operations.
///
/// Never encodes `CommitUncertain` or `Unavailable` (Law 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayRejection {
    /// Recipient mailbox or sender quota was exhausted.
    MailboxQuotaExceeded,
    /// Envelope or teaser exceeded Relay policy size limits.
    PayloadTooLarge,
    /// Authenticated caller lacked permission for the requested sender/recipient AID.
    UnauthorizedCaller,
    /// Recipient mailbox is unknown or not permitted to receive Relay traffic.
    UnauthorizedRecipient,
}

/// Authoritative outcome of `RelayRpc::enqueue`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayEnqueueOutcome {
    /// Message accepted and assigned a monotonic `seq_id`.
    Accepted(RelayEnqueueReceipt),
    /// Proven domain/policy refusal (message was not enqueued).
    Rejected(RelayRejection),
    /// Post-write outcome remained ambiguous.
    CommitUncertain,
    /// Relay storage or service was unavailable before write.
    Unavailable,
}

/// Bounded paginated request draining a recipient mailbox strictly after `after_seq_id`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayFetchRequest {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    after_seq_id: u64,
    max_items: u16,
    max_raw_bytes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayFetchRequestWire {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    after_seq_id: u64,
    max_items: u16,
    max_raw_bytes: u32,
}

impl<'de> Deserialize<'de> for RelayFetchRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayFetchRequestWire::deserialize(deserializer)?;
        Self::new(
            wire.recipient_aid,
            wire.after_seq_id,
            wire.max_items,
            wire.max_raw_bytes,
        )
        .map_err(de::Error::custom)
    }
}

impl RelayFetchRequest {
    /// Construct a validated paginated Relay fetch request.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidPaginationBound`] if `max_items` is outside
    /// `1..=MAX_RELAY_FETCH_ITEMS` or `max_raw_bytes` is outside
    /// `MIN_RELAY_FETCH_MAX_RAW_BYTES..=MAX_RELAY_FETCH_RAW_BYTES`.
    pub fn new(
        recipient_aid: PrincipalAid,
        after_seq_id: u64,
        max_items: u16,
        max_raw_bytes: u32,
    ) -> Result<Self, RpcWireError> {
        if !(1..=MAX_RELAY_FETCH_ITEMS).contains(&max_items)
            || !(MIN_RELAY_FETCH_MAX_RAW_BYTES..=MAX_RELAY_FETCH_RAW_BYTES).contains(&max_raw_bytes)
        {
            return Err(RpcWireError::InvalidPaginationBound);
        }
        Ok(Self {
            recipient_aid,
            after_seq_id,
            max_items,
            max_raw_bytes,
        })
    }

    /// Construct a fetch request with default item-count and raw-byte bounds.
    #[must_use]
    pub const fn default_after(recipient_aid: PrincipalAid, after_seq_id: u64) -> Self {
        Self {
            recipient_aid,
            after_seq_id,
            max_items: DEFAULT_RELAY_FETCH_MAX_ITEMS,
            max_raw_bytes: DEFAULT_RELAY_FETCH_MAX_RAW_BYTES,
        }
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Exclusive lower bound sequence identifier (`0` drains from the beginning).
    #[must_use]
    pub const fn after_seq_id(&self) -> u64 {
        self.after_seq_id
    }

    /// Maximum envelopes allowed in the response page.
    #[must_use]
    pub const fn max_items(&self) -> u16 {
        self.max_items
    }

    /// Maximum combined raw ciphertext bytes allowed in the response page.
    #[must_use]
    pub const fn max_raw_bytes(&self) -> u32 {
        self.max_raw_bytes
    }
}

/// One queued encrypted message returned inside [`RelayFetchPage`], carrying every field
/// needed to reconstruct [`EnvelopeContext`] for `selo_core::open_relay`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QueuedRelayMessage {
    seq_id: u64,
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    command_id: CommandId,
    encrypted_envelope: SealedRelayEnvelope,
    wake_class: WakeClass,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueuedRelayMessageWire {
    seq_id: u64,
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    command_id: CommandId,
    encrypted_envelope: SealedRelayEnvelope,
    wake_class: WakeClass,
}

impl<'de> Deserialize<'de> for QueuedRelayMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = QueuedRelayMessageWire::deserialize(deserializer)?;
        Self::from_wire_parts(
            wire.seq_id,
            wire.sender_aid,
            wire.command_id,
            wire.wake_class,
            wire.encrypted_envelope,
        )
        .map_err(de::Error::custom)
    }
}

impl QueuedRelayMessage {
    /// Construct a validated queued Relay message (`seq_id >= 1`, envelope `<= 7 KiB`).
    ///
    /// # Errors
    /// Returns [`RpcWireError`] on zero `seq_id`, oversized envelope, or invalid sender/recipient AID.
    pub fn new(
        seq_id: u64,
        context: &EnvelopeContext,
        encrypted_envelope: SealedRelayEnvelope,
    ) -> Result<Self, RpcWireError> {
        let sender_aid = PrincipalAid::try_from(context.sender_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        let _recipient_aid = PrincipalAid::try_from(context.recipient_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        Self::from_wire_parts(
            seq_id,
            sender_aid,
            context.command_id().clone(),
            context.wake_class(),
            encrypted_envelope,
        )
    }

    fn from_wire_parts(
        seq_id: u64,
        sender_aid: PrincipalAid,
        command_id: CommandId,
        wake_class: WakeClass,
        encrypted_envelope: SealedRelayEnvelope,
    ) -> Result<Self, RpcWireError> {
        if seq_id == 0 {
            return Err(RpcWireError::InvalidSequenceNumber);
        }
        validate_frame_bounds(encrypted_envelope.as_bytes(), MAX_RELAY_ENVELOPE_RPC_BYTES)?;
        Ok(Self {
            seq_id,
            sender_aid,
            command_id,
            encrypted_envelope,
            wake_class,
        })
    }

    /// Monotonic queue sequence identifier (`>= 1`).
    #[must_use]
    pub const fn seq_id(&self) -> u64 {
        self.seq_id
    }

    /// Sender AID bound into the HPKE AAD [`EnvelopeContext`].
    #[must_use]
    pub const fn sender_aid(&self) -> &PrincipalAid {
        &self.sender_aid
    }

    /// Deterministic idempotency key (`CommandId`).
    #[must_use]
    pub const fn command_id(&self) -> &CommandId {
        &self.command_id
    }

    /// Validated `X-Wing` + `AES-256-GCM` ciphertext envelope.
    #[must_use]
    pub const fn encrypted_envelope(&self) -> &SealedRelayEnvelope {
        &self.encrypted_envelope
    }

    /// Closed wake urgency class.
    #[must_use]
    pub const fn wake_class(&self) -> WakeClass {
        self.wake_class
    }

    /// Reconstruct the [`EnvelopeContext`] for `selo_core::open_relay` using `recipient_aid`.
    #[must_use]
    pub fn envelope_context(&self, recipient_aid: &PrincipalAid) -> EnvelopeContext {
        EnvelopeContext::new(
            self.sender_aid.as_ref().clone(),
            recipient_aid.as_ref().clone(),
            self.command_id.clone(),
            self.wake_class,
        )
    }
}

/// Closed continuation cursor for [`RelayFetchPage`] (never a `bool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayFetchCursor {
    /// Mailbox has been drained through the current head.
    Complete,
    /// Additional messages follow; next fetch must pass `after_seq_id == last.seq_id()`.
    More {
        /// Exact sequence ID of the last envelope returned in this page.
        after_seq_id: u64,
    },
}

/// Bounded ordered page of encrypted messages returned by `RelayRpc::fetch`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayFetchPage {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    envelopes: Vec<QueuedRelayMessage>,
    cursor: RelayFetchCursor,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayFetchPageWire {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    envelopes: Vec<QueuedRelayMessage>,
    cursor: RelayFetchCursor,
}

impl<'de> Deserialize<'de> for RelayFetchPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayFetchPageWire::deserialize(deserializer)?;
        Self::new(wire.recipient_aid, wire.envelopes, wire.cursor).map_err(de::Error::custom)
    }
}

impl RelayFetchPage {
    /// Validate item count, raw-byte budget, strictly increasing `seq_id >= 1`, unique
    /// `command_id`s, and exact cursor continuity.
    ///
    /// # Errors
    /// Returns [`RpcWireError::PageBudgetExceeded`], [`RpcWireError::DuplicateCommandId`],
    /// [`RpcWireError::InvalidSequenceNumber`], or [`RpcWireError::MetadataFrameMismatch`].
    pub fn new(
        recipient_aid: PrincipalAid,
        envelopes: Vec<QueuedRelayMessage>,
        cursor: RelayFetchCursor,
    ) -> Result<Self, RpcWireError> {
        if envelopes.len() > usize::from(MAX_RELAY_FETCH_ITEMS) {
            return Err(RpcWireError::PageBudgetExceeded);
        }
        let mut total_bytes: usize = 0;
        let mut prev_seq: Option<u64> = None;
        let mut seen_commands = BTreeSet::new();
        for msg in &envelopes {
            if msg.seq_id == 0 {
                return Err(RpcWireError::InvalidSequenceNumber);
            }
            if let Some(prev) = prev_seq
                && msg.seq_id <= prev
            {
                return Err(RpcWireError::MetadataFrameMismatch);
            }
            if !seen_commands.insert(msg.command_id.clone()) {
                return Err(RpcWireError::DuplicateCommandId);
            }
            prev_seq = Some(msg.seq_id);
            total_bytes = total_bytes.saturating_add(msg.encrypted_envelope.as_bytes().len());
            if total_bytes > MAX_RELAY_FETCH_RAW_BYTES as usize {
                return Err(RpcWireError::PageBudgetExceeded);
            }
        }
        validate_relay_cursor(prev_seq, cursor)?;
        Ok(Self {
            recipient_aid,
            envelopes,
            cursor,
        })
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Ordered queued messages.
    #[must_use]
    pub fn envelopes(&self) -> &[QueuedRelayMessage] {
        &self.envelopes
    }

    /// Pagination continuation cursor.
    #[must_use]
    pub const fn cursor(&self) -> RelayFetchCursor {
        self.cursor
    }
}

/// Authoritative outcome of `RelayRpc::fetch`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayFetchOutcome {
    /// Ordered bounded page of queued messages.
    Messages(RelayFetchPage),
    /// Proven policy/authorization refusal.
    Rejected(RelayRejection),
    /// Relay storage or service was unavailable.
    Unavailable,
}

/// Validated request acknowledging Relay messages up to and including `up_to_seq_id`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayAckRequest {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    up_to_seq_id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayAckRequestWire {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    up_to_seq_id: u64,
}

impl<'de> Deserialize<'de> for RelayAckRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayAckRequestWire::deserialize(deserializer)?;
        Self::new(wire.recipient_aid, wire.up_to_seq_id).map_err(de::Error::custom)
    }
}

impl RelayAckRequest {
    /// Construct a validated acknowledgement request enforcing `up_to_seq_id >= 1`.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidSequenceNumber`] when `up_to_seq_id == 0`.
    pub fn new(recipient_aid: PrincipalAid, up_to_seq_id: u64) -> Result<Self, RpcWireError> {
        if up_to_seq_id == 0 {
            return Err(RpcWireError::InvalidSequenceNumber);
        }
        Ok(Self {
            recipient_aid,
            up_to_seq_id,
        })
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Inclusive highest sequence ID acknowledged (`>= 1`).
    #[must_use]
    pub const fn up_to_seq_id(&self) -> u64 {
        self.up_to_seq_id
    }
}

/// Receipt confirming deletion of Relay messages through `acknowledged_up_to_seq_id`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayAckReceipt {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    acknowledged_up_to_seq_id: u64,
    removed_count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayAckReceiptWire {
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    acknowledged_up_to_seq_id: u64,
    removed_count: u64,
}

impl<'de> Deserialize<'de> for RelayAckReceipt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayAckReceiptWire::deserialize(deserializer)?;
        Self::new(
            wire.recipient_aid,
            wire.acknowledged_up_to_seq_id,
            wire.removed_count,
        )
        .map_err(de::Error::custom)
    }
}

impl RelayAckReceipt {
    /// Construct a validated acknowledgement receipt enforcing `acknowledged_up_to_seq_id >= 1`.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidSequenceNumber`] when `acknowledged_up_to_seq_id == 0`.
    pub fn new(
        recipient_aid: PrincipalAid,
        acknowledged_up_to_seq_id: u64,
        removed_count: u64,
    ) -> Result<Self, RpcWireError> {
        if acknowledged_up_to_seq_id == 0 {
            return Err(RpcWireError::InvalidSequenceNumber);
        }
        Ok(Self {
            recipient_aid,
            acknowledged_up_to_seq_id,
            removed_count,
        })
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Inclusive highest sequence ID acknowledged (`>= 1`).
    #[must_use]
    pub const fn acknowledged_up_to_seq_id(&self) -> u64 {
        self.acknowledged_up_to_seq_id
    }

    /// Number of queued rows removed by this acknowledgement.
    #[must_use]
    pub const fn removed_count(&self) -> u64 {
        self.removed_count
    }
}

/// Authoritative outcome of `RelayRpc::ack`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelayAckOutcome {
    /// Acknowledgement committed.
    Acknowledged(RelayAckReceipt),
    /// Proven policy/authorization refusal.
    Rejected(RelayRejection),
    /// Post-write outcome remained ambiguous.
    CommitUncertain,
    /// Relay storage or service was unavailable before write.
    Unavailable,
}

/// Typed wake event emitted over the internal mesh from Relay to stateless `selo-push` (HLD §5.3).
///
/// Carries `sender_aid`, `recipient_aid`, `command_id`, and `wake_class` so zero-network
/// iOS NSE / Android FCM extensions can reconstruct [`EnvelopeContext`] and decrypt
/// `push_teaser` directly via `selo_core::open_push_teaser`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RelayWakeSignal {
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    seq_id: u64,
    wake_class: WakeClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    push_teaser: Option<SealedPushTeaser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayWakeSignalWire {
    #[serde(with = "serde_principal_aid")]
    sender_aid: PrincipalAid,
    #[serde(with = "serde_principal_aid")]
    recipient_aid: PrincipalAid,
    command_id: CommandId,
    seq_id: u64,
    wake_class: WakeClass,
    #[serde(default)]
    push_teaser: Option<SealedPushTeaser>,
}

impl<'de> Deserialize<'de> for RelayWakeSignal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RelayWakeSignalWire::deserialize(deserializer)?;
        let context = EnvelopeContext::new(
            wire.sender_aid.as_ref().clone(),
            wire.recipient_aid.as_ref().clone(),
            wire.command_id,
            wire.wake_class,
        );
        Self::new(wire.seq_id, &context, wire.push_teaser).map_err(de::Error::custom)
    }
}

impl RelayWakeSignal {
    /// Construct a validated wake signal enforcing `seq_id >= 1`.
    ///
    /// # Errors
    /// Returns [`RpcWireError::InvalidSequenceNumber`] or [`RpcWireError::IdentifierValidation`].
    pub fn new(
        seq_id: u64,
        context: &EnvelopeContext,
        push_teaser: Option<SealedPushTeaser>,
    ) -> Result<Self, RpcWireError> {
        if seq_id == 0 {
            return Err(RpcWireError::InvalidSequenceNumber);
        }
        let sender_aid = PrincipalAid::try_from(context.sender_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        let recipient_aid = PrincipalAid::try_from(context.recipient_aid().clone())
            .map_err(|source| RpcWireError::IdentifierValidation { source })?;
        Ok(Self {
            sender_aid,
            recipient_aid,
            command_id: context.command_id().clone(),
            seq_id,
            wake_class: context.wake_class(),
            push_teaser,
        })
    }

    /// Sender AID bound into the push teaser's HPKE AAD [`EnvelopeContext`].
    #[must_use]
    pub const fn sender_aid(&self) -> &PrincipalAid {
        &self.sender_aid
    }

    /// Recipient mailbox AID.
    #[must_use]
    pub const fn recipient_aid(&self) -> &PrincipalAid {
        &self.recipient_aid
    }

    /// Deterministic command identifier (also usable as `apns-collapse-id` / `collapse_key`).
    #[must_use]
    pub const fn command_id(&self) -> &CommandId {
        &self.command_id
    }

    /// Monotonic relay sequence identifier (`>= 1`).
    #[must_use]
    pub const fn seq_id(&self) -> u64 {
        self.seq_id
    }

    /// Closed wake urgency class.
    #[must_use]
    pub const fn wake_class(&self) -> WakeClass {
        self.wake_class
    }

    /// Optional `<= 2 KiB` encrypted push teaser forwarded inline to APNs/FCM.
    #[must_use]
    pub const fn push_teaser(&self) -> Option<&SealedPushTeaser> {
        self.push_teaser.as_ref()
    }

    /// Reconstruct the [`EnvelopeContext`] for `selo_core::open_push_teaser`.
    #[must_use]
    pub fn envelope_context(&self) -> EnvelopeContext {
        EnvelopeContext::new(
            self.sender_aid.as_ref().clone(),
            self.recipient_aid.as_ref().clone(),
            self.command_id.clone(),
            self.wake_class,
        )
    }
}

struct ParsedEventSummary {
    aid: PrincipalAid,
    sn: u64,
    said: EventSaid,
    message_type: MessageType,
}

struct ParsedRpcEvent<'a> {
    message: EventMessage<'a>,
    summary: ParsedEventSummary,
}

fn validate_frame_bounds(bytes: &[u8], limit: usize) -> Result<(), RpcWireError> {
    if bytes.is_empty() || bytes.len() > limit {
        return Err(RpcWireError::SizeBound { limit });
    }
    Ok(())
}

fn validate_non_empty_transferable_groups(
    groups: &[keri_codec::TransferableReceipt<'_>],
) -> Result<(), RpcWireError> {
    if groups.iter().any(|group| group.signatures().is_empty()) {
        return Err(RpcWireError::EmptySignatureGroup);
    }
    Ok(())
}

fn parse_signed_rpc_event(frame: &CesrFrame) -> Result<ParsedEventSummary, RpcWireError> {
    Ok(parse_signed_rpc_event_message(frame)?.summary)
}

fn parse_signed_rpc_event_message(frame: &CesrFrame) -> Result<ParsedRpcEvent<'_>, RpcWireError> {
    validate_frame_bounds(frame.as_bytes(), MAX_WITNESS_EVENT_RPC_BYTES)?;
    let (parsed, rest) = EventMessage::parse(frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)
        .map_err(|source| RpcWireError::EventParse { source })?;
    if !rest.is_empty() {
        return Err(RpcWireError::TrailingBytes);
    }
    if parsed.sigs().is_empty() {
        return Err(RpcWireError::MissingSignature);
    }
    let event = parsed.event();
    let sn = u64::try_from(event.sn().value())
        .map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
    validate_event_sn_domain(event.message_type(), sn)?;
    let aid = PrincipalAid::try_from(event.prefix().clone().into_static())
        .map_err(|source| RpcWireError::IdentifierValidation { source })?;
    let said = EventSaid::from_said(event.said().clone().into_static());
    let summary = ParsedEventSummary {
        aid,
        sn,
        said,
        message_type: event.message_type(),
    };
    Ok(ParsedRpcEvent {
        message: parsed,
        summary,
    })
}

fn validate_event_sn_domain(message_type: MessageType, sn: u64) -> Result<(), RpcWireError> {
    let valid = match message_type {
        MessageType::Icp | MessageType::Dip => sn == 0,
        MessageType::Rot | MessageType::Drt | MessageType::Ixn => sn >= 1,
        _ => false,
    };
    if !valid {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn event_prior_said<'a>(event: &'a KeriEvent<'a>) -> Option<&'a Said<'a>> {
    match event {
        KeriEvent::Inception(_) | KeriEvent::DelegatedInception(_) => None,
        KeriEvent::Rotation(rot) => Some(rot.prior_event_said()),
        KeriEvent::DelegatedRotation(drt) => Some(drt.rotation().prior_event_said()),
        KeriEvent::Interaction(ixn) => Some(ixn.prior_event_said()),
    }
}

fn validate_kel_page_record(
    aid: &PrincipalAid,
    record_sn: u64,
    parsed: &ParsedRpcEvent<'_>,
    prev_sn: Option<u64>,
    prev_said: Option<&EventSaid>,
) -> Result<(), RpcWireError> {
    if &parsed.summary.aid != aid {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    if let Some(prev) = prev_sn
        && prev.checked_add(1) != Some(record_sn)
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    if let Some(expected_prior) = prev_said
        && event_prior_said(parsed.message.event()) != Some(expected_prior.as_said())
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn validate_establishment_consistency(
    summary: &ParsedEventSummary,
    last_establishment: &KelCoordinate,
) -> Result<(), RpcWireError> {
    match summary.message_type {
        MessageType::Icp | MessageType::Dip => {
            if summary.sn != 0
                || last_establishment.sn != 0
                || last_establishment.said != summary.said
            {
                return Err(RpcWireError::MetadataFrameMismatch);
            }
        }
        MessageType::Rot | MessageType::Drt => {
            if summary.sn == 0
                || last_establishment.sn != summary.sn
                || last_establishment.said != summary.said
            {
                return Err(RpcWireError::MetadataFrameMismatch);
            }
        }
        MessageType::Ixn => {
            if summary.sn == 0
                || last_establishment.sn >= summary.sn
                || last_establishment.said == summary.said
            {
                return Err(RpcWireError::MetadataFrameMismatch);
            }
        }
        _ => return Err(RpcWireError::MetadataFrameMismatch),
    }
    Ok(())
}

fn validate_key_state_notice(
    witness_aid: &InfraNodeAid,
    summary: &ParsedEventSummary,
    event: &KeriEvent<'_>,
    last_establishment: &KelCoordinate,
    ksn: &ReplyFrame,
) -> Result<(), RpcWireError> {
    validate_frame_bounds(ksn.as_bytes(), MAX_KSN_REPLY_RPC_BYTES)?;
    let routed_msg = ksn.parse_default()?;
    if !routed_msg.transferable_signers().is_empty() {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    let couples = routed_msg.nontransferable_signers();
    if couples.is_empty()
        || !couples
            .iter()
            .all(|couple| couple.receiptor() == witness_aid.as_basic_prefix())
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    let claim = routed_msg
        .routed()
        .discovery_claim()
        .map_err(|source| RpcWireError::DiscoveryClaimParse { source })?;
    let Some(DiscoveryClaim::KeyState { notice }) = claim else {
        return Err(RpcWireError::MetadataFrameMismatch);
    };
    validate_ksn_well_formed(&notice)?;
    let notice_sn =
        u64::try_from(notice.sn).map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
    let notice_est_sn = u64::try_from(notice.last_est_sn)
        .map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
    if notice.subject != *summary.aid.as_ref()
        || notice_sn != summary.sn
        || notice.said != *summary.said.as_said()
        || notice_est_sn != last_establishment.sn
        || notice.last_est_said != *last_establishment.said.as_said()
        || notice.event_type != summary.message_type
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    validate_ksn_establishment_state(&notice, event)
}

fn validate_ksn_well_formed(notice: &KeyStateNotice<'_>) -> Result<(), RpcWireError> {
    if MemberSet::check_witnesses(&notice.witnesses, "b").is_err()
        || Toad::exact(notice.witness_threshold.value(), notice.witnesses.len()).is_err()
        || notice
            .threshold
            .check_well_formed(notice.keys.len())
            .is_err()
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    if notice.next_keys.is_empty() {
        if notice.next_threshold != SigningThreshold::Simple(0) {
            return Err(RpcWireError::MetadataFrameMismatch);
        }
    } else if notice
        .next_threshold
        .check_well_formed(notice.next_keys.len())
        .is_err()
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    if matches!(notice.subject, Identifier::Basic(_)) && notice.delegator.is_some() {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    if notice.delegator.as_ref() == Some(&notice.subject) {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn validate_ksn_establishment_state(
    notice: &KeyStateNotice<'_>,
    event: &KeriEvent<'_>,
) -> Result<(), RpcWireError> {
    let matches = match event {
        KeriEvent::Inception(icp) => {
            validate_ksn_inception_fields(notice, icp) && notice.delegator.is_none()
        }
        KeriEvent::DelegatedInception(dip) => {
            validate_ksn_inception_fields(notice, dip.inception())
                && notice.delegator.as_ref() == Some(dip.delegator())
        }
        KeriEvent::Rotation(rot) => {
            validate_ksn_rotation_fields(notice, rot) && notice.delegator.is_none()
        }
        KeriEvent::DelegatedRotation(drt) => {
            validate_ksn_rotation_fields(notice, drt.rotation()) && notice.delegator.is_some()
        }
        KeriEvent::Interaction(_) => !notice.config.contains(&ConfigTrait::EstOnly),
    };
    if !matches {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn validate_ksn_inception_fields(notice: &KeyStateNotice<'_>, icp: &InceptionEvent<'_>) -> bool {
    notice.threshold == *icp.threshold()
        && notice.keys == icp.keys()
        && notice.next_threshold == *icp.next_threshold()
        && notice.next_keys == icp.next_keys()
        && notice.witness_threshold == icp.witness_threshold()
        && notice.witnesses == icp.witnesses()
        && notice.config == icp.config()
}

fn validate_ksn_rotation_fields(notice: &KeyStateNotice<'_>, rot: &RotationEvent<'_>) -> bool {
    notice.threshold == *rot.threshold()
        && notice.keys == rot.keys()
        && notice.next_threshold == *rot.next_threshold()
        && notice.next_keys == rot.next_keys()
        && notice.witness_threshold == rot.witness_threshold()
        && notice.witnesses.ends_with(rot.witness_additions())
        && rot
            .witness_removals()
            .iter()
            .all(|cut| !notice.witnesses.contains(cut))
}

fn validate_kel_cursor(prev_sn: Option<u64>, cursor: KelPageCursor) -> Result<(), RpcWireError> {
    match (prev_sn, cursor) {
        (_, KelPageCursor::Complete) => Ok(()),
        (Some(last), KelPageCursor::More { next_sn }) if last.checked_add(1) == Some(next_sn) => {
            Ok(())
        }
        _ => Err(RpcWireError::MetadataFrameMismatch),
    }
}

fn validate_relay_cursor(
    prev_seq: Option<u64>,
    cursor: RelayFetchCursor,
) -> Result<(), RpcWireError> {
    match (prev_seq, cursor) {
        (_, RelayFetchCursor::Complete) => Ok(()),
        (Some(last), RelayFetchCursor::More { after_seq_id })
            if after_seq_id == last && after_seq_id < u64::MAX =>
        {
            Ok(())
        }
        _ => Err(RpcWireError::MetadataFrameMismatch),
    }
}

fn validate_handle_claim_reply(
    handle: &NormalizedHandle,
    owner_aid: &PrincipalAid,
    signed_reply: &ReplyFrame,
) -> Result<(), RpcWireError> {
    validate_frame_bounds(signed_reply.as_bytes(), MAX_HANDLE_CLAIM_REPLY_RPC_BYTES)?;
    let parsed = signed_reply.parse_default()?;
    let routed = parsed.routed();
    if routed.route() != HANDLE_CLAIM_ROUTE {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    let attrs: HandleClaimAttributes = serde_json::from_str(routed.payload().payload())
        .map_err(|source| RpcWireError::HandleAttributesParse { source })?;
    if attrs.i != owner_aid.to_qb64() || attrs.handle != handle.as_str() {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    let canonical_attrs = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        owner_aid.to_qb64(),
        handle.as_str()
    );
    if routed.payload().payload() != canonical_attrs {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    match owner_aid.as_ref() {
        Identifier::Basic(prefix) if !prefix.code().is_transferable() => {
            validate_basic_owner_signers(prefix, &parsed)
        }
        _ => validate_transferable_owner_signers(owner_aid.as_ref(), &parsed),
    }
}

fn validate_basic_owner_signers(
    owner: &BasicPrefix<'_>,
    parsed: &RoutedMessage<'_>,
) -> Result<(), RpcWireError> {
    let couples = parsed.nontransferable_signers();
    if !parsed.transferable_signers().is_empty()
        || couples.is_empty()
        || !couples.iter().all(|couple| couple.receiptor() == owner)
    {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn validate_transferable_owner_signers(
    owner: &Identifier<'_>,
    parsed: &RoutedMessage<'_>,
) -> Result<(), RpcWireError> {
    let transferable = parsed.transferable_signers();
    let Some(first) = transferable.first() else {
        return Err(RpcWireError::MetadataFrameMismatch);
    };
    if !parsed.nontransferable_signers().is_empty() {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    let _est_sn = u64::try_from(first.sn().value())
        .map_err(|_overflow| RpcWireError::InvalidSequenceNumber)?;
    if !transferable.iter().all(|group| {
        group.receiptor() == owner
            && !group.signatures().is_empty()
            && group.sn() == first.sn()
            && group.said() == first.said()
    }) {
        return Err(RpcWireError::MetadataFrameMismatch);
    }
    Ok(())
}

fn is_cesr_qb64_ascii(input: &str) -> bool {
    input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_local_part(local: &str) -> bool {
    let bytes = local.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HANDLE_LOCAL_BYTES {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut prev_dot = false;
    for &b in bytes {
        if !(is_alnum(b) || b == b'.' || b == b'_' || b == b'-') {
            return false;
        }
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    true
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_HANDLE_BYTES {
        return false;
    }
    let mut label_count: usize = 0;
    let mut last_label = "";
    for label in domain.split('.') {
        if !is_valid_domain_label(label) {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2 && last_label.len() >= 2 && !last_label.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LABEL_BYTES {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}
