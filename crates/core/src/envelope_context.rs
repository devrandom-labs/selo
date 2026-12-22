//! Routing context a sealed frame is bound to, and the command SAID that
//! context carries.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::convert::Infallible;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use cesr::core::matter::error::MatterBuildError;
use keri_events::Said;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::WakeClass;
use crate::error::RelayCryptoError;
use crate::identifiers::{CommandSaid, DeviceNodeAid, SenderAid};
use crate::sealed_inner::append_u16_prefixed;

const COMMAND_ID_DOMAIN: &[u8] = b"selo.command-id.v1\0";

const fn wake_class_tag(wake_class: WakeClass) -> u8 {
    match wake_class {
        WakeClass::UserActionRequired => 0x01,
        WakeClass::BackgroundSync => 0x02,
    }
}

impl CommandSaid {
    /// Deterministically derive a canonical `BLAKE3-256` (`E...`) command SAID over
    /// `(sender, recipient, command_bytes)` using domain-separated length-prefixed framing.
    ///
    /// Callers must include per-invocation uniqueness inside `command_bytes` so a
    /// recipient deduplicates retries without collapsing distinct invocations.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidContextEncoding`] or [`RelayCryptoError::KeyEncoding`].
    pub fn derive(
        sender: &SenderAid,
        recipient: &DeviceNodeAid,
        command_bytes: &[u8],
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let cmd_len = u64::try_from(command_bytes.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidContextEncoding)?;
        let mut framed = Vec::new();
        framed.extend_from_slice(COMMAND_ID_DOMAIN);
        append_u16_prefixed(&mut framed, sender.to_qb64().as_bytes())?;
        append_u16_prefixed(&mut framed, recipient.to_qb64().as_bytes())?;
        framed.extend_from_slice(&cmd_len.to_be_bytes());

        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        hasher.update(&framed);
        hasher.update(command_bytes);
        let raw_hash = hasher.finalize();
        drop(hasher);

        let matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(Cow::Owned(raw_hash.as_bytes().to_vec()))
            .map_err(|source| RelayCryptoError::KeyEncoding {
                source: MatterBuildError::Parsing(source),
            })?
            .build()
            .map_err(|source| RelayCryptoError::KeyEncoding { source })?;
        Ok(Self::new(Said::from_matter(matter)))
    }
}

/// Routing context bound into a sealed frame's HPKE associated data and into
/// the transcript its sender signs.
///
/// The sealed frame does not carry it: whoever opens the frame must be handed
/// the same four values the sender sealed under.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeContext {
    sender_aid: SenderAid,
    recipient_node: DeviceNodeAid,
    command_said: CommandSaid,
    wake_class: WakeClass,
}

impl EnvelopeContext {
    /// Bind a sender, the recipient device, the command, and its wake class.
    #[must_use]
    pub const fn new(
        sender_aid: SenderAid,
        recipient_node: DeviceNodeAid,
        command_said: CommandSaid,
        wake_class: WakeClass,
    ) -> Self {
        Self {
            sender_aid,
            recipient_node,
            command_said,
            wake_class,
        }
    }

    /// Identifier the sender signs as.
    #[must_use]
    pub const fn sender_aid(&self) -> &SenderAid {
        &self.sender_aid
    }

    /// Device whose mailbox the frame is sealed for.
    #[must_use]
    pub const fn recipient_node(&self) -> &DeviceNodeAid {
        &self.recipient_node
    }

    /// SAID of the command the frame carries.
    #[must_use]
    pub const fn command_said(&self) -> &CommandSaid {
        &self.command_said
    }

    /// Wake classification the push service must honour.
    #[must_use]
    pub const fn wake_class(&self) -> WakeClass {
        self.wake_class
    }
}

/// Append the context as `sender || recipient || command` length-prefixed
/// qualified Base64 text followed by the wake class tag.
pub(crate) fn append_context_fields<E: core::error::Error>(
    out: &mut Vec<u8>,
    context: &EnvelopeContext,
) -> Result<(), RelayCryptoError<E>> {
    append_u16_prefixed(out, context.sender_aid().to_qb64().as_bytes())?;
    append_u16_prefixed(out, context.recipient_node().to_qb64().as_bytes())?;
    append_u16_prefixed(out, context.command_said().to_qb64().as_bytes())?;
    out.push(wake_class_tag(context.wake_class()));
    Ok(())
}
