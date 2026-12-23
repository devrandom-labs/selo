//! The snapshot of a key event log: its committed records, from which the log is folded
//! again.
//!
//! The key state is not written. It is folded from the records on restore, by the same
//! trusted fold that replays the log's events, so a snapshot cannot disagree with its own
//! records. A snapshot therefore saves the reads of a replay and none of its parsing, and
//! each snapshot rewrites every frame the log holds.

use mnesis::AggregateState;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

use super::ledger::{CommittedKelRecord, KelLedgerEvent};
use super::log_state::{KelAggregateState, KelLogHealth};

/// Why a key event log is not written as, or restored from, a snapshot.
#[derive(Debug, thiserror::Error)]
pub enum KelSnapshotFault {
    /// The log failed to replay, so it holds no state worth restoring.
    #[error("a key event log that failed to replay is not snapshotted")]
    CorruptedLog,
    /// The snapshot's records do not fold into a key event log.
    #[error("the records of the snapshot do not fold into a key event log")]
    UnfoldableRecords,
}

/// The committed records of a log, as a snapshot writes them.
#[derive(Serialize)]
struct SnapshotView<'log> {
    records: &'log [CommittedKelRecord],
    branch_generation: u64,
    record_generations: &'log [u64],
}

/// The committed records a snapshot holds.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotRecord {
    records: Vec<CommittedKelRecord>,
    #[serde(default)]
    branch_generation: u64,
    #[serde(default)]
    record_generations: Vec<u64>,
}

impl Serialize for KelAggregateState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.health() {
            KelLogHealth::Sound => SnapshotView {
                records: self.records(),
                branch_generation: self.branch_generation(),
                record_generations: self.record_generations(),
            }
            .serialize(serializer),
            KelLogHealth::Corrupted => Err(ser::Error::custom(KelSnapshotFault::CorruptedLog)),
        }
    }
}

impl<'de> Deserialize<'de> for KelAggregateState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let snapshot = SnapshotRecord::deserialize(deserializer)?;
        let restored = snapshot
            .records
            .into_iter()
            .map(KelLedgerEvent::EventCommitted)
            .fold(Self::initial(), |log, committed| log.apply(&committed))
            .restore_generations(snapshot.branch_generation, snapshot.record_generations);
        match restored.health() {
            KelLogHealth::Sound => Ok(restored),
            KelLogHealth::Corrupted => Err(de::Error::custom(KelSnapshotFault::UnfoldableRecords)),
        }
    }
}
