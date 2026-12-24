//! CBOR as the format of a witness's durable events and snapshots.

use mnesis_store::{SerdeCodec, SerdeFormat};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// CBOR, in which a signed frame is one byte string.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cbor;

/// The codec that writes a key event log's events and snapshots as CBOR.
pub type KelCborCodec = SerdeCodec<Cbor>;

/// Why a value was not written as, or read from, CBOR.
#[derive(Debug, thiserror::Error)]
pub enum CborFault {
    /// The value cannot be written.
    #[error("value cannot be written as CBOR: {0}")]
    Encode(#[source] ciborium::ser::Error<std::io::Error>),
    /// The bytes are not the CBOR of the value asked for.
    #[error("bytes are not the CBOR of the value asked for: {0}")]
    Decode(#[source] ciborium::de::Error<std::io::Error>),
    /// Bytes follow the value.
    #[error("{len} bytes follow the CBOR value")]
    TrailingBytes {
        /// How many bytes follow it.
        len: usize,
    },
}

impl SerdeFormat for Cbor {
    type Error = CborFault;

    fn serialize<T: Serialize>(&self, value: &T) -> Result<Vec<u8>, CborFault> {
        let mut written = Vec::new();
        ciborium::ser::into_writer(value, &mut written).map_err(CborFault::Encode)?;
        Ok(written)
    }

    fn deserialize<T: DeserializeOwned>(&self, bytes: &[u8]) -> Result<T, CborFault> {
        let mut unread = bytes;
        let value = ciborium::de::from_reader(&mut unread).map_err(CborFault::Decode)?;
        if unread.is_empty() {
            Ok(value)
        } else {
            Err(CborFault::TrailingBytes { len: unread.len() })
        }
    }
}
