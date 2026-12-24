//! Role-branded identifiers: designation is not authority, and equal bytes in
//! two roles are never interchangeable.
//!
//! Every role serializes as its canonical qualified Base64 text and re-validates
//! that text on deserialization, so one identifier has exactly one wire form.

use alloc::string::String;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use cesr::core::matter::code::CesrCode;
use cesr::core::primitives::Number;
use keri_events::{BasicPrefix, Identifier, Said, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{parse_identifier_qb64, parse_said_qb64};

/// Failure admitting an identifier into a role.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RoleIdentifierError {
    /// Text is not the canonical qualified Base64 of the primitive the role requires.
    #[error("identifier is not canonical qualified Base64 of the required primitive")]
    Malformed,
    /// An infrastructure node identifier must be a non-transferable basic prefix.
    #[error("infrastructure node identifier must be a non-transferable basic prefix")]
    TransferableInfraPrefix,
    /// A controller identifier must be transferable: its key authority lives
    /// in a key event log, which a non-transferable basic prefix cannot have.
    #[error("controller identifier must be transferable")]
    NonTransferableController,
    /// A device node identifier must be self-addressing: a delegated
    /// identifier is the digest of its own delegated inception.
    #[error("device node identifier must be self-addressing")]
    DeviceNotSelfAddressing,
}

/// A KERI sequence number could not advance past the largest ordinal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("KERI sequence number overflow")]
pub struct SequenceOverflowError;

/// Derivation code and raw bytes of one CESR primitive: equal exactly when the
/// canonical qualified Base64 text is equal.
#[derive(Eq, PartialEq, Ord, PartialOrd, Hash)]
struct CanonicalIdentity<'a> {
    code: &'a str,
    raw: &'a [u8],
}

fn prefix_identity<'a>(prefix: &'a BasicPrefix<'_>) -> CanonicalIdentity<'a> {
    let matter = prefix.as_matter();
    CanonicalIdentity {
        code: matter.code().as_str(),
        raw: matter.raw(),
    }
}

fn said_identity<'a>(said: &'a Said<'_>) -> CanonicalIdentity<'a> {
    let matter = said.as_matter();
    CanonicalIdentity {
        code: matter.code().as_str(),
        raw: matter.raw(),
    }
}

fn identifier_identity<'a>(identifier: &'a Identifier<'_>) -> CanonicalIdentity<'a> {
    match identifier {
        Identifier::Basic(prefix) => prefix_identity(prefix),
        Identifier::SelfAddressing(said) => said_identity(said),
    }
}

/// Canonical qualified Base64 text of `identifier`.
pub(crate) fn identifier_qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

const fn transferable_controller(identifier: &Identifier<'_>) -> Result<(), RoleIdentifierError> {
    if identifier.is_transferable() {
        Ok(())
    } else {
        Err(RoleIdentifierError::NonTransferableController)
    }
}

const fn self_addressing_device(identifier: &Identifier<'_>) -> Result<(), RoleIdentifierError> {
    match identifier {
        Identifier::SelfAddressing(_) => Ok(()),
        Identifier::Basic(_) => Err(RoleIdentifierError::DeviceNotSelfAddressing),
    }
}

macro_rules! canonical_text_role {
    ($role:ident, $identity:path) => {
        impl Ord for $role {
            fn cmp(&self, other: &Self) -> Ordering {
                $identity(&self.0).cmp(&$identity(&other.0))
            }
        }

        impl PartialOrd for $role {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Hash for $role {
            fn hash<H: Hasher>(&self, state: &mut H) {
                $identity(&self.0).hash(state);
            }
        }

        impl fmt::Display for $role {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_qb64())
            }
        }

        impl Serialize for $role {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_qb64())
            }
        }

        impl<'de> Deserialize<'de> for $role {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::parse(&text).map_err(de::Error::custom)
            }
        }
    };
}

/// Non-transferable basic prefix of one of Selo's own meshed infrastructure
/// nodes (witness, registrar, relay, watcher, router).
///
/// The identifier is the node's public key, so a peer authenticates it with no
/// key event log. External KERI witnesses are not restricted to this role.
///
/// ```compile_fail,E0308
/// use selo_core::{ControllerAid, InfraNodeAid};
/// fn requires_controller(_: &ControllerAid) {}
/// fn misuse(node: &InfraNodeAid) {
///     requires_controller(node);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct InfraNodeAid(BasicPrefix<'static>);

impl InfraNodeAid {
    /// Admit `prefix` as an infrastructure node identifier.
    ///
    /// # Errors
    /// Returns [`RoleIdentifierError::TransferableInfraPrefix`] if the prefix
    /// carries a transferable verifying-key code.
    pub fn new(prefix: BasicPrefix<'static>) -> Result<Self, RoleIdentifierError> {
        if prefix.code().is_transferable() {
            return Err(RoleIdentifierError::TransferableInfraPrefix);
        }
        Ok(Self(prefix))
    }

    /// Parse canonical qualified Base64 text.
    ///
    /// # Errors
    /// Returns [`RoleIdentifierError::Malformed`] if `qb64` is not a canonical
    /// basic prefix, or [`RoleIdentifierError::TransferableInfraPrefix`] if its
    /// code is transferable.
    pub fn parse(qb64: &str) -> Result<Self, RoleIdentifierError> {
        match parse_identifier_qb64(qb64) {
            Some(Identifier::Basic(prefix)) => Self::new(prefix),
            Some(Identifier::SelfAddressing(_)) | None => Err(RoleIdentifierError::Malformed),
        }
    }

    /// Borrow the validated non-transferable basic prefix.
    #[must_use]
    pub const fn as_basic_prefix(&self) -> &BasicPrefix<'static> {
        &self.0
    }

    /// The public verifying key this identifier is.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<'static> {
        VerifyingKey::from_matter(self.0.as_matter().clone())
    }

    /// Canonical qualified Base64 text.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        self.0.to_qb64()
    }
}

canonical_text_role!(InfraNodeAid, prefix_identity);

/// Accountable root or organizational controller identifier: transferable,
/// so its key authority lives in a key event log.
///
/// ```compile_fail,E0308
/// use selo_core::{ControllerAid, DeviceNodeAid};
/// fn requires_device(_: &DeviceNodeAid) {}
/// fn misuse(controller: &ControllerAid) {
///     requires_device(controller);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct ControllerAid(Identifier<'static>);

/// Per-device delegated identifier: the sole legal key of a relay mailbox.
///
/// A delegated identifier is self-addressing, so no basic prefix — and no
/// infrastructure node — is a device.
///
/// ```compile_fail,E0308
/// use selo_core::{ControllerAid, DeviceNodeAid};
/// fn requires_controller(_: &ControllerAid) {}
/// fn misuse(device: &DeviceNodeAid) {
///     requires_controller(device);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct DeviceNodeAid(Identifier<'static>);

macro_rules! identifier_role {
    ($role:ident, $admissible:path, $refusal:literal) => {
        impl $role {
            /// Admit `identifier` into this role.
            ///
            /// # Errors
            #[doc = $refusal]
            pub fn new(identifier: Identifier<'static>) -> Result<Self, RoleIdentifierError> {
                $admissible(&identifier)?;
                Ok(Self(identifier))
            }

            /// Parse canonical qualified Base64 text.
            ///
            /// # Errors
            /// Returns [`RoleIdentifierError::Malformed`] if `qb64` is not a
            /// canonical basic prefix or self-addressing identifier, or the
            /// error [`Self::new`] returns for an identifier the role refuses.
            pub fn parse(qb64: &str) -> Result<Self, RoleIdentifierError> {
                parse_identifier_qb64(qb64)
                    .ok_or(RoleIdentifierError::Malformed)
                    .and_then(Self::new)
            }

            /// The self-addressing identifier whose inception event has the
            /// SAID `inception`.
            ///
            /// A self-addressing identifier is the SAID of its own inception
            /// and is always transferable, so this role admits every one.
            #[must_use]
            pub fn incepted_by(inception: &EventSaid) -> Self {
                Self(Identifier::SelfAddressing(inception.0.clone()))
            }

            /// Borrow the underlying KERI identifier.
            #[must_use]
            pub const fn as_identifier(&self) -> &Identifier<'static> {
                &self.0
            }

            /// Canonical qualified Base64 text.
            #[must_use]
            pub fn to_qb64(&self) -> String {
                identifier_qb64(&self.0)
            }
        }

        canonical_text_role!($role, identifier_identity);
    };
}

identifier_role!(
    ControllerAid,
    transferable_controller,
    "Returns [`RoleIdentifierError::NonTransferableController`] for a non-transferable basic prefix."
);
identifier_role!(
    DeviceNodeAid,
    self_addressing_device,
    "Returns [`RoleIdentifierError::DeviceNotSelfAddressing`] for a basic prefix."
);

/// Identifier a sealed envelope names as its sender.
///
/// Any identifier can send: a controller or a delegated device proves the
/// claim against its verified key event log, an infrastructure node against
/// its own public key. Naming a sender is a claim, never authority.
///
/// ```compile_fail,E0308
/// use selo_core::{DeviceNodeAid, SenderAid};
/// fn requires_recipient(_: &DeviceNodeAid) {}
/// fn misuse(sender: &SenderAid) {
///     requires_recipient(sender);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct SenderAid(Identifier<'static>);

impl SenderAid {
    /// Brand `identifier` as an envelope sender.
    #[must_use]
    pub const fn new(identifier: Identifier<'static>) -> Self {
        Self(identifier)
    }

    /// Parse canonical qualified Base64 text.
    ///
    /// # Errors
    /// Returns [`RoleIdentifierError::Malformed`] if `qb64` is not a canonical
    /// basic prefix or self-addressing identifier.
    pub fn parse(qb64: &str) -> Result<Self, RoleIdentifierError> {
        parse_identifier_qb64(qb64)
            .map(Self)
            .ok_or(RoleIdentifierError::Malformed)
    }

    /// Borrow the underlying KERI identifier.
    #[must_use]
    pub const fn as_identifier(&self) -> &Identifier<'static> {
        &self.0
    }

    /// Canonical qualified Base64 text.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        identifier_qb64(&self.0)
    }
}

canonical_text_role!(SenderAid, identifier_identity);

impl From<ControllerAid> for SenderAid {
    fn from(controller: ControllerAid) -> Self {
        Self(controller.0)
    }
}

impl From<DeviceNodeAid> for SenderAid {
    fn from(device: DeviceNodeAid) -> Self {
        Self(device.0)
    }
}

impl From<InfraNodeAid> for SenderAid {
    fn from(node: InfraNodeAid) -> Self {
        Self(Identifier::Basic(node.0))
    }
}

/// SAID of one key event.
///
/// ```compile_fail,E0308
/// use selo_core::{CommandSaid, EventSaid};
/// fn requires_command(_: &CommandSaid) {}
/// fn misuse(event: &EventSaid) {
///     requires_command(event);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct EventSaid(Said<'static>);

/// SAID identifying one idempotent command.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct CommandSaid(Said<'static>);

/// SAID of one sealed relay envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct EnvelopeSaid(Said<'static>);

/// SAID of one duplicity-evidence record.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct DelEvidenceSaid(Said<'static>);

macro_rules! said_role {
    ($role:ident) => {
        impl $role {
            /// Brand `said` with this role.
            #[must_use]
            pub const fn new(said: Said<'static>) -> Self {
                Self(said)
            }

            /// Parse canonical qualified Base64 text.
            ///
            /// # Errors
            /// Returns [`RoleIdentifierError::Malformed`] if `qb64` is not a
            /// canonical digest.
            pub fn parse(qb64: &str) -> Result<Self, RoleIdentifierError> {
                parse_said_qb64(qb64)
                    .map(Self)
                    .ok_or(RoleIdentifierError::Malformed)
            }

            /// Borrow the underlying SAID.
            #[must_use]
            pub const fn as_said(&self) -> &Said<'static> {
                &self.0
            }

            /// Canonical qualified Base64 text.
            #[must_use]
            pub fn to_qb64(&self) -> String {
                self.0.to_qb64()
            }
        }

        canonical_text_role!($role, said_identity);
    };
}

said_role!(EventSaid);
said_role!(CommandSaid);
said_role!(EnvelopeSaid);
said_role!(DelEvidenceSaid);

/// KERI sequence number over the full 128-bit ordinal range.
///
/// Serializes as the canonical KERI `s` text: lowercase hexadecimal with no
/// leading zero, so no encoding narrows the ordinal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct SequenceNo(u128);

impl SequenceNo {
    /// The inception ordinal.
    pub const ZERO: Self = Self(0);

    const MAX_HEX_DIGITS: usize = 32;

    /// Brand `value` as a sequence number.
    #[must_use]
    pub const fn new(value: u128) -> Self {
        Self(value)
    }

    /// The ordinal value.
    #[must_use]
    pub const fn value(self) -> u128 {
        self.0
    }

    /// The sequence number of the next event.
    ///
    /// # Errors
    /// Returns [`SequenceOverflowError`] at the largest ordinal.
    pub const fn next(self) -> Result<Self, SequenceOverflowError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(SequenceOverflowError),
        }
    }

    fn parse_canonical_hex(text: &str) -> Option<Self> {
        let canonical = !text.is_empty()
            && text.len() <= Self::MAX_HEX_DIGITS
            && (text == "0" || !text.starts_with('0'))
            && text
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit));
        if !canonical {
            return None;
        }
        u128::from_str_radix(text, 16).ok().map(Self)
    }
}

impl From<Number> for SequenceNo {
    fn from(number: Number) -> Self {
        Self(number.value())
    }
}

impl From<SequenceNo> for Number {
    fn from(sn: SequenceNo) -> Self {
        Self::new(sn.0)
    }
}

impl fmt::Display for SequenceNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

impl Serialize for SequenceNo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SequenceNo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_canonical_hex(&text)
            .ok_or_else(|| de::Error::custom("sequence number is not canonical KERI hex"))
    }
}
