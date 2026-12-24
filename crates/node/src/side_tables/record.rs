//! How a side table writes its keys and records.

use fjall::{Keyspace, Readable};
use mnesis_store::SerdeFormat;
use selo_actors::Cbor;
use selo_core::{ControllerAid, SequenceNo};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::SideTableFault;

/// Ends an identifier in a key. Identifiers are Base64 text, which holds no zero byte, so
/// no identifier's keys begin another's.
const END_OF_IDENTIFIER: u8 = 0;

/// The key of position `sn` in the log of `subject`.
///
/// Keys of one log are contiguous, and ascend with the sequence number because it is
/// written big-endian at a fixed width.
pub(crate) fn position_key(subject: &ControllerAid, sn: SequenceNo) -> Vec<u8> {
    identifier_prefix(&subject.to_qb64())
        .into_iter()
        .chain(sn.value().to_be_bytes())
        .collect()
}

/// What every key under the identifier `qb64` begins with, and no key under another
/// identifier does.
pub(crate) fn identifier_prefix(qb64: &str) -> Vec<u8> {
    qb64.bytes().chain([END_OF_IDENTIFIER]).collect()
}

/// `record` as its table stores it.
pub(crate) fn written_record<Record: Serialize>(
    record: &Record,
) -> Result<Vec<u8>, SideTableFault> {
    Cbor.serialize(record).map_err(SideTableFault::Record)
}

/// The record the bytes `stored` are.
pub(crate) fn read_stored<Record: DeserializeOwned>(
    stored: &[u8],
) -> Result<Record, SideTableFault> {
    Cbor.deserialize(stored).map_err(SideTableFault::Record)
}

/// The record `source` holds under `key`, if it holds one.
pub(crate) fn read_record<Record: DeserializeOwned>(
    source: &impl Readable,
    table: impl AsRef<Keyspace>,
    key: &[u8],
) -> Result<Option<Record>, SideTableFault> {
    source
        .get(table, key)?
        .map(|stored| read_stored(&stored))
        .transpose()
}

#[cfg(test)]
mod tests {
    use selo_core::{ControllerAid, SequenceNo};

    use super::position_key;

    type Failure = Box<dyn std::error::Error>;

    const SUBJECT: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn position_key_is_the_identifier_a_zero_byte_and_the_big_endian_sequence_number()
    -> Result<(), Failure> {
        let subject = ControllerAid::parse(SUBJECT)?;
        let sn = 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10_u128;

        let key = position_key(&subject, SequenceNo::new(sn));

        let expected: Vec<u8> = SUBJECT.bytes().chain([0]).chain(1..=16).collect();
        assert_eq!(key, expected);
        Ok(())
    }

    #[test]
    fn position_keys_of_one_log_ascend_with_the_sequence_number() -> Result<(), Failure> {
        let subject = ControllerAid::parse(SUBJECT)?;
        let ascending = [
            0,
            1,
            255,
            256,
            u128::from(u64::MAX),
            u128::MAX - 1,
            u128::MAX,
        ];

        let keys = ascending.map(|sn| position_key(&subject, SequenceNo::new(sn)));

        assert!(keys.is_sorted(), "the keys are {keys:?}");
        assert!(keys.windows(2).all(|pair| pair[0] != pair[1]));
        Ok(())
    }
}
