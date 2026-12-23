//! The witness's receipts, kept in a Fjall side table.

use std::ops::Bound;

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    PlaceReceipt, ReadReceipt, ReadReceiptRange, ReceiptCoordinate, ReceiptLookup,
    ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange, ReceiptSupersession,
    ReceiptSupersessionRefusal, RecordedReceipt, StoreFault, SupersedeReceipt,
};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, identifier_prefix, position_key, read_record,
    read_stored, refused_before_writing, settle_read, settle_write, written_record,
};

/// The last position a key event log can have.
const LAST_POSITION: SequenceNo = SequenceNo::new(u128::MAX);

/// Prefix byte reserved for per-subject branch-generation metadata. Every Base64
/// identifier begins with an ASCII character (`>= 0x2D`), so this keyspace prefix
/// never collides with any receipt position key or position range scan.
const GENERATION_PREFIX: u8 = 0;

fn generation_key(subject: &ControllerAid) -> Vec<u8> {
    [GENERATION_PREFIX]
        .into_iter()
        .chain(identifier_prefix(&subject.to_qb64()))
        .collect()
}

/// The receipt a position holds, and the event it covers.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReceipt {
    sn: SequenceNo,
    #[serde(default)]
    branch_generation: u64,
    event_said: EventSaid,
    receipt: CesrFrame,
}

impl StoredReceipt {
    fn of(covered: &ReceiptCoordinate, branch_generation: u64, receipt: &CesrFrame) -> Self {
        Self {
            sn: covered.sn,
            branch_generation,
            event_said: covered.event_said.clone(),
            receipt: receipt.clone(),
        }
    }
}

/// The receipts of one witness, in the node's side tables.
#[derive(Clone)]
pub struct FjallReceiptStore {
    database: SingleWriterTxDatabase,
    receipts: SingleWriterTxKeyspace,
}

impl FjallReceiptStore {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        receipts: SingleWriterTxKeyspace,
    ) -> Self {
        Self { database, receipts }
    }

    fn place(
        &self,
        placement: &PlaceReceipt,
    ) -> Result<ReceiptPlacement, WriteHalt<ReceiptPlacementRefusal>> {
        let covered = &placement.coordinate;
        let key = position_key(&covered.subject, covered.sn);
        let gen_key = generation_key(&covered.subject);
        let mut writing = durable_write(&self.database);
        let current_generation: u64 = read_record(&writing, &self.receipts, &gen_key)
            .map_err(refused_before_writing)?
            .unwrap_or(0);
        if placement.observed_log_generation < current_generation {
            return Err(WriteHalt::Refused(
                ReceiptPlacementRefusal::StaleBranchGeneration {
                    current: current_generation,
                    offered: placement.observed_log_generation,
                },
            ));
        }
        let held: Option<StoredReceipt> =
            read_record(&writing, &self.receipts, &key).map_err(refused_before_writing)?;
        match held {
            None => {
                let record = written_record(&StoredReceipt::of(
                    covered,
                    placement.branch_generation,
                    &placement.receipt,
                ))
                .map_err(refused_before_writing)?;
                if placement.branch_generation > current_generation {
                    let encoded_gen = written_record(&placement.branch_generation)
                        .map_err(refused_before_writing)?;
                    writing.insert(&self.receipts, gen_key, encoded_gen);
                }
                if placement.branch_generation > 0 {
                    let discarded = Self::older_positions_after(
                        &writing,
                        &self.receipts,
                        &covered.subject,
                        &key,
                        placement.branch_generation,
                    )
                    .map_err(refused_before_writing)?;
                    for obsolete in discarded {
                        writing.remove(&self.receipts, obsolete);
                    }
                }
                writing.insert(&self.receipts, key, record);
                commit(writing)?;
                Ok(ReceiptPlacement::Stored)
            }
            Some(held) if held.event_said == covered.event_said => {
                let mut mutated = false;
                if placement.branch_generation > current_generation {
                    let encoded_gen = written_record(&placement.branch_generation)
                        .map_err(refused_before_writing)?;
                    writing.insert(&self.receipts, gen_key, encoded_gen);
                    mutated = true;
                }
                if placement.branch_generation > 0 {
                    let discarded = Self::older_positions_after(
                        &writing,
                        &self.receipts,
                        &covered.subject,
                        &key,
                        placement.branch_generation,
                    )
                    .map_err(refused_before_writing)?;
                    if !discarded.is_empty() {
                        mutated = true;
                        for obsolete in discarded {
                            writing.remove(&self.receipts, obsolete);
                        }
                    }
                }
                if mutated {
                    commit(writing)?;
                }
                Ok(ReceiptPlacement::AlreadyStored {
                    receipt: held.receipt,
                })
            }
            Some(held) => Err(WriteHalt::Refused(
                ReceiptPlacementRefusal::OtherEventRecorded {
                    recorded: held.event_said,
                },
            )),
        }
    }

    fn older_positions_after(
        writing: &fjall::SingleWriterWriteTx,
        receipts: &SingleWriterTxKeyspace,
        subject: &ControllerAid,
        from_key: &[u8],
        cutoff_generation: u64,
    ) -> Result<Vec<fjall::UserKey>, SideTableFault> {
        let later = (
            Bound::Excluded(from_key.to_vec()),
            Bound::Included(position_key(subject, LAST_POSITION)),
        );
        let mut discarded = Vec::new();
        for position in writing.range(receipts, later) {
            let (entry_key, raw_value) = position.into_inner().map_err(SideTableFault::Engine)?;
            let stored: StoredReceipt = read_stored(&raw_value)?;
            if stored.branch_generation < cutoff_generation {
                discarded.push(entry_key);
            }
        }
        Ok(discarded)
    }

    fn supersede(
        &self,
        supersession: &SupersedeReceipt,
    ) -> Result<ReceiptSupersession, WriteHalt<ReceiptSupersessionRefusal>> {
        let superseding = &supersession.coordinate;
        let key = position_key(&superseding.subject, superseding.sn);
        let gen_key = generation_key(&superseding.subject);
        let mut writing = durable_write(&self.database);
        let current_generation: u64 = read_record(&writing, &self.receipts, &gen_key)
            .map_err(refused_before_writing)?
            .unwrap_or(0);
        let held: Option<StoredReceipt> =
            read_record(&writing, &self.receipts, &key).map_err(refused_before_writing)?;
        let Some(held) = held else {
            return Err(WriteHalt::Refused(
                ReceiptSupersessionRefusal::NothingRecorded,
            ));
        };
        if held.event_said == superseding.event_said {
            return Ok(ReceiptSupersession::AlreadySuperseding {
                receipt: held.receipt,
            });
        }
        if held.event_said != supersession.superseded {
            return Err(WriteHalt::Refused(
                ReceiptSupersessionRefusal::OtherEventRecorded {
                    recorded: held.event_said,
                },
            ));
        }
        if supersession.branch_generation <= held.branch_generation {
            return Err(WriteHalt::Refused(
                ReceiptSupersessionRefusal::StaleBranchGeneration {
                    current: held.branch_generation,
                    offered: supersession.branch_generation,
                },
            ));
        }
        let record = written_record(&StoredReceipt::of(
            superseding,
            supersession.branch_generation,
            &supersession.receipt,
        ))
        .map_err(refused_before_writing)?;
        let next_generation = current_generation.max(supersession.branch_generation);
        let encoded_gen = written_record(&next_generation).map_err(refused_before_writing)?;
        let discarded = Self::older_positions_after(
            &writing,
            &self.receipts,
            &superseding.subject,
            &key,
            supersession.branch_generation,
        )
        .map_err(refused_before_writing)?;
        writing.insert(&self.receipts, key, record);
        writing.insert(&self.receipts, gen_key, encoded_gen);
        for position in discarded {
            writing.remove(&self.receipts, position);
        }
        commit(writing)?;
        Ok(ReceiptSupersession::Superseded)
    }

    fn lookup(&self, read: &ReadReceipt) -> Result<ReceiptLookup, SideTableFault> {
        let asked = &read.coordinate;
        let key = position_key(&asked.subject, asked.sn);
        let held: Option<StoredReceipt> =
            read_record(&self.database.read_tx(), &self.receipts, &key)?;
        Ok(held.map_or(ReceiptLookup::Absent, |held| {
            if held.event_said == asked.event_said {
                ReceiptLookup::Present {
                    receipt: held.receipt,
                }
            } else {
                ReceiptLookup::OtherEventRecorded {
                    recorded: held.event_said,
                }
            }
        }))
    }

    fn range(&self, read: &ReadReceiptRange) -> Result<ReceiptRange, SideTableFault> {
        let asked =
            position_key(&read.subject, read.from_sn)..=position_key(&read.subject, LAST_POSITION);
        let receipts = self
            .database
            .read_tx()
            .range(&self.receipts, asked)
            .take(usize::from(read.limit.get()))
            .map(|position| {
                let stored = position.value()?;
                let held: StoredReceipt = read_stored(&stored)?;
                Ok(RecordedReceipt {
                    sn: held.sn,
                    event_said: held.event_said,
                    receipt: held.receipt,
                })
            })
            .collect::<Result<Vec<_>, SideTableFault>>()?;
        Ok(ReceiptRange { receipts })
    }
}

impl Service<PlaceReceipt, StoreFault> for FjallReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, placement: PlaceReceipt) -> Outcome<PlaceReceipt, StoreFault> {
        settle_write(placement, move |placement| table.place(placement)).await
    }
}

impl Service<SupersedeReceipt, StoreFault> for FjallReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        table: Self,
        supersession: SupersedeReceipt,
    ) -> Outcome<SupersedeReceipt, StoreFault> {
        settle_write(supersession, move |supersession| {
            table.supersede(supersession)
        })
        .await
    }
}

impl Service<ReadReceipt, StoreFault> for FjallReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadReceipt) -> Outcome<ReadReceipt, StoreFault> {
        settle_read(read, move |read| table.lookup(read)).await
    }
}

impl Service<ReadReceiptRange, StoreFault> for FjallReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadReceiptRange) -> Outcome<ReadReceiptRange, StoreFault> {
        settle_read(read, move |read| table.range(read)).await
    }
}
