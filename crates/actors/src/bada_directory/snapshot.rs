//! The snapshot of a directory: the records it holds, from which it is folded again.

use mnesis::AggregateState;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::directory_state::BadaDirectoryState;
use super::ledger::{BadaDirectoryEvent, DirectoryRecord};

impl Serialize for BadaDirectoryState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.records())
    }
}

impl<'de> Deserialize<'de> for BadaDirectoryState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Vec::<DirectoryRecord>::deserialize(deserializer)?
            .into_iter()
            .map(BadaDirectoryEvent::GrantRecorded)
            .fold(Self::initial(), |directory, recorded| {
                directory.apply(&recorded)
            }))
    }
}
