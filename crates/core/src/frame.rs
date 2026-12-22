//! Bounded opaque byte frames that travel as one binary byte string.
//!
//! Serialization always emits a native byte string (`serde_bytes`), never a
//! sequence of integers. Deserialization follows `serde_bytes::ByteBuf`, which
//! also accepts the integer-sequence form formats without native bytes use, and
//! re-applies the size bound either way.

use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_bytes::ByteBuf;

use crate::error::{FrameValidationError, TeaserBoundError};
use crate::relay_crypto::MAX_PUSH_TEASER_WIRE_BYTES;

/// Largest frame the high-assurance mesh carries (`128 KiB`).
pub const HIGH_ASSURANCE_MAX_FRAME_BYTES: usize = 131_072;

/// Opaque CESR wire frame of `1..=`[`HIGH_ASSURANCE_MAX_FRAME_BYTES`] bytes.
///
/// The bytes are carried verbatim, so no outer encoding re-serializes canonical
/// KERI material or disturbs a SAID or signature. The frame is opaque: parse it
/// once with `keri_codec::ParsedCesrFrame` to learn what it holds.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct CesrFrame(Bytes);

impl CesrFrame {
    /// Admit `bytes` as one bounded frame.
    ///
    /// # Errors
    /// Returns [`FrameValidationError::Empty`] or
    /// [`FrameValidationError::Oversize`].
    pub fn new(bytes: Bytes) -> Result<Self, FrameValidationError> {
        match bytes.len() {
            0 => Err(FrameValidationError::Empty),
            len if len > HIGH_ASSURANCE_MAX_FRAME_BYTES => {
                Err(FrameValidationError::Oversize { len })
            }
            _ => Ok(Self(bytes)),
        }
    }

    /// Borrow the exact wire bytes.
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
}

impl Serialize for CesrFrame {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CesrFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let buffer = ByteBuf::deserialize(deserializer)?;
        Self::new(Bytes::from(buffer.into_vec())).map_err(de::Error::custom)
    }
}

/// Sealed push-teaser bytes of `1..=`[`MAX_PUSH_TEASER_WIRE_BYTES`] bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct BoundedTeaserBytes(Bytes);

impl BoundedTeaserBytes {
    /// Admit `bytes` as one bounded teaser.
    ///
    /// # Errors
    /// Returns [`TeaserBoundError::Empty`] or [`TeaserBoundError::Oversize`].
    pub fn new(bytes: Bytes) -> Result<Self, TeaserBoundError> {
        match bytes.len() {
            0 => Err(TeaserBoundError::Empty),
            len if len > MAX_PUSH_TEASER_WIRE_BYTES => Err(TeaserBoundError::Oversize { len }),
            _ => Ok(Self(bytes)),
        }
    }

    /// Borrow the exact teaser bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume the teaser into its shared buffer.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl Serialize for BoundedTeaserBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BoundedTeaserBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let buffer = ByteBuf::deserialize(deserializer)?;
        Self::new(Bytes::from(buffer.into_vec())).map_err(de::Error::custom)
    }
}
