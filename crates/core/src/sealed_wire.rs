//! Sealed HPKE wire frames:
//! `version || purpose || key id || encapsulated key || ciphertext || tag`.
//!
//! A sealed frame is opaque ciphertext, never a CESR frame. On a binary
//! encoding it travels as one native byte string (CBOR major type 2); on a
//! human-readable encoding it travels as unpadded URL-safe Base64 text, four
//! characters per three bytes, where an integer array costs up to four
//! characters per byte. Either way the size bound and the outer header are
//! re-checked on decode.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use base64::Engine as _;
use base64::display::Base64Display;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::error::RelayCryptoError;
use crate::frame::HIGH_ASSURANCE_MAX_FRAME_BYTES;
use crate::xwing_keys::{
    HPKE_AEAD_TAG_BYTES, XWING_ENCAPPED_KEY_BYTES, XWING_KEY_ID_BYTES, XWingKeyId, XWingKeyPurpose,
};

/// Hard wire size ceiling (`2 KiB`) for a [`SealedPushTeaser`] carried inline
/// in an APNs or FCM payload.
pub const MAX_PUSH_TEASER_WIRE_BYTES: usize = 2_048;

/// Minimum valid sealed wire length:
/// `outer(1 version + 1 purpose + 16 key id + 1120 encapsulated key + 16 tag = 1154)`
/// + `inner(1 version + 1 signature count + 2 length + 88 smallest indexed signature + 4 plaintext length = 96)`.
pub const MIN_SEALED_WIRE_BYTES: usize = 1_250;

pub(crate) const WIRE_VERSION_V1: u8 = 0x01;
const KEY_ID_START: usize = 2;
const ENCAPPED_KEY_START: usize = KEY_ID_START + XWING_KEY_ID_BYTES;
pub(crate) const OUTER_HEADER_BYTES: usize = ENCAPPED_KEY_START + XWING_ENCAPPED_KEY_BYTES;
pub(crate) const OUTER_OVERHEAD_BYTES: usize = OUTER_HEADER_BYTES + HPKE_AEAD_TAG_BYTES;

/// Refuse a frame of `wire_bytes` bytes over the bound of its purpose.
pub(crate) fn check_wire_upper_bound<E: core::error::Error>(
    purpose: XWingKeyPurpose,
    wire_bytes: usize,
) -> Result<(), RelayCryptoError<E>> {
    let max_bytes = max_wire_bytes(purpose);
    if wire_bytes <= max_bytes {
        return Ok(());
    }
    Err(match purpose {
        XWingKeyPurpose::PushTeaser => RelayCryptoError::PushTeaserTooLarge {
            wire_bytes,
            max_bytes,
        },
        XWingKeyPurpose::RelayEnvelope => RelayCryptoError::RelayEnvelopeTooLarge {
            wire_bytes,
            max_bytes,
        },
    })
}

/// Largest sealed frame of `purpose`.
pub(crate) const fn max_wire_bytes(purpose: XWingKeyPurpose) -> usize {
    match purpose {
        XWingKeyPurpose::RelayEnvelope => HIGH_ASSURANCE_MAX_FRAME_BYTES,
        XWingKeyPurpose::PushTeaser => MAX_PUSH_TEASER_WIRE_BYTES,
    }
}

fn validate_outer_wire<E: core::error::Error>(
    bytes: &[u8],
    purpose: XWingKeyPurpose,
) -> Result<(), RelayCryptoError<E>> {
    let (version, purpose_tag) = match *bytes {
        [version, purpose_tag, ..] if bytes.len() >= MIN_SEALED_WIRE_BYTES => {
            (version, purpose_tag)
        }
        _ => {
            return Err(RelayCryptoError::WireFrameTooShort {
                actual: bytes.len(),
                min: MIN_SEALED_WIRE_BYTES,
            });
        }
    };
    check_wire_upper_bound(purpose, bytes.len())?;
    if version != WIRE_VERSION_V1 {
        return Err(RelayCryptoError::UnsupportedWireVersion { version });
    }
    if purpose_tag != purpose.tag() {
        return Err(RelayCryptoError::WirePurposeMismatch {
            expected: purpose,
            actual: purpose_tag,
        });
    }
    Ok(())
}

/// Bytes `chars` unpadded Base64 characters decode to, or `None` for a length
/// no byte string encodes to.
const fn unpadded_decoded_len(chars: usize) -> Option<usize> {
    let Some(whole) = (chars / 4).checked_mul(3) else {
        return None;
    };
    match chars % 4 {
        0 => Some(whole),
        2 => whole.checked_add(1),
        3 => whole.checked_add(2),
        _ => None,
    }
}

/// Decode canonical unpadded URL-safe Base64 `text` of one sealed frame.
///
/// The decoded length is bounded before any byte is decoded. `URL_SAFE_NO_PAD`
/// refuses padding and non-zero trailing bits, so one frame has one text form.
fn decode_wire_text<E: core::error::Error>(
    text: &str,
    purpose: XWingKeyPurpose,
) -> Result<Bytes, RelayCryptoError<E>> {
    let wire_bytes =
        unpadded_decoded_len(text.len()).ok_or(RelayCryptoError::WireTextEncoding {
            reason: base64::DecodeError::InvalidLength(text.len()),
        })?;
    check_wire_upper_bound(purpose, wire_bytes)?;
    URL_SAFE_NO_PAD
        .decode(text)
        .map(Bytes::from)
        .map_err(|reason| RelayCryptoError::WireTextEncoding { reason })
}

fn serialize_wire<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.collect_str(&Base64Display::new(bytes, &URL_SAFE_NO_PAD))
    } else {
        serializer.serialize_bytes(bytes)
    }
}

/// Accepts exactly the form [`serialize_wire`] emits for the encoding in use:
/// text for a human-readable one, a native byte string for a binary one.
struct WireVisitor {
    purpose: XWingKeyPurpose,
}

impl de::Visitor<'_> for WireVisitor {
    type Value = Bytes;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a sealed frame as one byte string or unpadded URL-safe Base64 text")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Bytes, E> {
        decode_wire_text::<Infallible>(text, self.purpose).map_err(E::custom)
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
        Ok(Bytes::copy_from_slice(bytes))
    }

    fn visit_byte_buf<E: de::Error>(self, bytes: Vec<u8>) -> Result<Bytes, E> {
        Ok(Bytes::from(bytes))
    }
}

fn deserialize_wire<'de, D: Deserializer<'de>>(
    deserializer: D,
    purpose: XWingKeyPurpose,
) -> Result<Bytes, D::Error> {
    let visitor = WireVisitor { purpose };
    if deserializer.is_human_readable() {
        deserializer.deserialize_str(visitor)
    } else {
        deserializer.deserialize_byte_buf(visitor)
    }
}

/// Outer layout of one frame a sealed type already validated, so every range
/// below lies inside the frame.
#[derive(Clone, Copy)]
pub(crate) struct SealedLayout<'a> {
    wire: &'a [u8],
}

impl<'a> SealedLayout<'a> {
    pub(crate) fn recipient_key_id(self) -> XWingKeyId {
        let mut id = [0_u8; XWING_KEY_ID_BYTES];
        id.copy_from_slice(&self.wire[KEY_ID_START..ENCAPPED_KEY_START]);
        XWingKeyId::from_bytes(id)
    }

    pub(crate) fn encapped_key(self) -> &'a [u8] {
        &self.wire[ENCAPPED_KEY_START..OUTER_HEADER_BYTES]
    }

    pub(crate) fn ciphertext(self) -> &'a [u8] {
        &self.wire[OUTER_HEADER_BYTES..]
    }
}

macro_rules! sealed_wire {
    ($name:ident, $purpose:expr) => {
        impl $name {
            /// Admit `bytes` as one sealed frame of this kind.
            ///
            /// # Errors
            /// Returns [`RelayCryptoError::WireFrameTooShort`] under
            /// [`MIN_SEALED_WIRE_BYTES`], the purpose's
            /// [`RelayCryptoError::RelayEnvelopeTooLarge`] or
            /// [`RelayCryptoError::PushTeaserTooLarge`] over its bound,
            /// [`RelayCryptoError::UnsupportedWireVersion`] for an unknown
            /// version byte, or [`RelayCryptoError::WirePurposeMismatch`] for
            /// a frame sealed for another purpose.
            pub fn from_bytes(bytes: Bytes) -> Result<Self, RelayCryptoError<Infallible>> {
                Self::admit(bytes)
            }

            /// [`Self::from_bytes`] for a caller whose error carries a signer failure.
            pub(crate) fn admit<E: core::error::Error>(
                bytes: Bytes,
            ) -> Result<Self, RelayCryptoError<E>> {
                validate_outer_wire(&bytes, $purpose)?;
                Ok(Self(bytes))
            }

            /// Borrow the exact sealed wire bytes.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Borrow the shared buffer, cloneable without copying the frame.
            #[must_use]
            pub const fn shared(&self) -> &Bytes {
                &self.0
            }

            /// Consume the frame into its shared buffer.
            #[must_use]
            pub fn into_bytes(self) -> Bytes {
                self.0
            }

            /// Recipient key identifier from the outer header.
            #[must_use]
            pub fn recipient_key_id(&self) -> XWingKeyId {
                self.layout().recipient_key_id()
            }

            /// Borrow the 1,120-byte X-Wing encapsulated key from the outer header.
            #[must_use]
            pub fn encapped_key_bytes(&self) -> &[u8] {
                self.layout().encapped_key()
            }

            /// Borrow the `AES-256-GCM` ciphertext followed by its 16-byte tag.
            #[must_use]
            pub fn ciphertext_bytes(&self) -> &[u8] {
                self.layout().ciphertext()
            }

            pub(crate) fn layout(&self) -> SealedLayout<'_> {
                SealedLayout { wire: &self.0 }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serialize_wire(&self.0, serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let bytes = deserialize_wire(deserializer, $purpose)?;
                Self::from_bytes(bytes).map_err(de::Error::custom)
            }
        }
    };
}

/// Sealed relay envelope of
/// [`MIN_SEALED_WIRE_BYTES`]`..=`[`HIGH_ASSURANCE_MAX_FRAME_BYTES`] bytes whose
/// outer header names [`XWingKeyPurpose::RelayEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct SealedRelayEnvelope(Bytes);

sealed_wire!(SealedRelayEnvelope, XWingKeyPurpose::RelayEnvelope);

/// Sealed push teaser of
/// [`MIN_SEALED_WIRE_BYTES`]`..=`[`MAX_PUSH_TEASER_WIRE_BYTES`] bytes whose
/// outer header names [`XWingKeyPurpose::PushTeaser`].
///
/// Distinct from [`SealedRelayEnvelope`]: the bound is what an APNs or FCM
/// payload carries inline, and a frame sealed to the main relay key is refused.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct SealedPushTeaser(Bytes);

sealed_wire!(SealedPushTeaser, XWingKeyPurpose::PushTeaser);

#[cfg(test)]
mod tests {
    use super::unpadded_decoded_len;

    #[test]
    fn unpadded_decoded_len_matches_every_tail_length() {
        assert_eq!(unpadded_decoded_len(0), Some(0));
        assert_eq!(unpadded_decoded_len(1), None);
        assert_eq!(unpadded_decoded_len(2), Some(1));
        assert_eq!(unpadded_decoded_len(3), Some(2));
        assert_eq!(unpadded_decoded_len(4), Some(3));
        assert_eq!(unpadded_decoded_len(5), None);
        assert_eq!(unpadded_decoded_len(6), Some(4));
        assert_eq!(unpadded_decoded_len(7), Some(5));
        assert_eq!(unpadded_decoded_len(8), Some(6));
        assert_eq!(unpadded_decoded_len(2_731), Some(2_048));
    }
}
