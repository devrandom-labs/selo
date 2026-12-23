//! The witness's receipts, kept in a Fjall side table.

use std::ops::Bound;

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    PlaceReceipt, ReadReceipt, ReadReceiptRange, ReceiptCoordinate, ReceiptLookup,
    ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange, ReceiptSupersession,
    ReceiptSupersessionRefusal, RecordedReceipt, StoreFault, SupersedeReceipt,
};
use selo_core::{CesrFrame, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, position_key, read_record, read_stored,
    refused_before_writing, settle_read, settle_write, written_record,
};

/// The last position a key event log can have.
const LAST_POSITION: SequenceNo = SequenceNo::new(u128::MAX);

/// The receipt a position holds, and the event it covers.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReceipt {
    sn: SequenceNo,
    event_said: EventSaid,
    receipt: CesrFrame,
}

impl StoredReceipt {
    fn of(covered: &ReceiptCoordinate, receipt: &CesrFrame) -> Self {
        Self {
            sn: covered.sn,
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
        let mut writing = durable_write(&self.database);
        let held: Option<StoredReceipt> =
            read_record(&writing, &self.receipts, &key).map_err(refused_before_writing)?;
        match held {
            None => {
                let record = written_record(&StoredReceipt::of(covered, &placement.receipt))
                    .map_err(refused_before_writing)?;
                writing.insert(&self.receipts, key, record);
                commit(writing)?;
                Ok(ReceiptPlacement::Stored)
            }
            Some(held) if held.event_said == covered.event_said => {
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

    fn supersede(
        &self,
        supersession: &SupersedeReceipt,
    ) -> Result<ReceiptSupersession, WriteHalt<ReceiptSupersessionRefusal>> {
        let superseding = &supersession.coordinate;
        let key = position_key(&superseding.subject, superseding.sn);
        let mut writing = durable_write(&self.database);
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
        let record = written_record(&StoredReceipt::of(superseding, &supersession.receipt))
            .map_err(refused_before_writing)?;
        let later = (
            Bound::Excluded(key.clone()),
            Bound::Included(position_key(&superseding.subject, LAST_POSITION)),
        );
        let discarded = writing
            .range(&self.receipts, later)
            .map(|position| position.key().map_err(SideTableFault::Engine))
            .collect::<Result<Vec<_>, _>>()
            .map_err(refused_before_writing)?;
        writing.insert(&self.receipts, key, record);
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
