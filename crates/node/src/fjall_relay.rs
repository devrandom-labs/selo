//! The relay's device mailboxes, kept in a Fjall side table.

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxBudgets, MailboxSlice,
    RelayEnqueueRefusal, StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxSeq,
    RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use serde::{Deserialize, Serialize};

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, identifier_prefix, read_record, read_stored,
    refused_before_writing, settle_read, settle_write, written_record,
};

/// Marks the key of what a mailbox counts: its next position and its held bytes.
const COUNTS: u8 = b'c';

/// Marks the key that gives the position an envelope is queued at, by the envelope's SAID.
const POSITION: u8 = b'p';

/// Marks the key of a queued envelope, by its position. It is the greatest of the marks,
/// so a mailbox's queued envelopes are its last keys.
const QUEUED: u8 = b'q';

/// The last position a mailbox can give.
const LAST_POSITION: MailboxSeq = MailboxSeq::new(std::num::NonZeroU64::MAX);

/// The key marked `mark` in the mailbox whose keys begin with `prefix`.
fn mailbox_key(prefix: &[u8], mark: u8, rest: &[u8]) -> Vec<u8> {
    prefix.iter().chain([&mark]).chain(rest).copied().collect()
}

/// The key of the envelope queued at `seq`. Keys of one mailbox ascend with the position
/// because it is written big-endian at a fixed width.
fn queued_key(prefix: &[u8], seq: MailboxSeq) -> Vec<u8> {
    mailbox_key(prefix, QUEUED, &seq.value().to_be_bytes())
}

/// The refusal of an envelope that does not fit `slice`.
const fn slice_full(slice: MailboxSlice, budget_bytes: u64) -> RelayEnqueueRefusal {
    match slice {
        MailboxSlice::Owner => RelayEnqueueRefusal::OwnerSliceFull { budget_bytes },
        MailboxSlice::External => RelayEnqueueRefusal::ExternalSliceFull { budget_bytes },
    }
}

/// The slice a stored envelope's bytes are charged to.
#[derive(Clone, Copy, Serialize, Deserialize)]
enum StoredSlice {
    Owner,
    External,
}

impl StoredSlice {
    const fn of(slice: MailboxSlice) -> Self {
        match slice {
            MailboxSlice::Owner => Self::Owner,
            MailboxSlice::External => Self::External,
        }
    }
}

/// One queued envelope as its mailbox stores it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvelope {
    item: RelayQueuedItem,
    slice: StoredSlice,
}

/// What a mailbox counts, kept beside its envelopes so that no enqueue reads them.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMailbox {
    /// The position the next envelope takes, or `None` once the last one is given.
    next: Option<MailboxSeq>,
    /// The sealed bytes queued on the owner slice.
    owner_bytes: u64,
    /// The sealed bytes queued on the external slice.
    external_bytes: u64,
}

impl StoredMailbox {
    /// A mailbox that never queued an envelope.
    const EMPTY: Self = Self {
        next: Some(MailboxSeq::FIRST),
        owner_bytes: 0,
        external_bytes: 0,
    };

    /// This mailbox holding `held` bytes on `slice`.
    const fn holding(self, slice: StoredSlice, held: u64) -> Self {
        match slice {
            StoredSlice::Owner => Self {
                owner_bytes: held,
                ..self
            },
            StoredSlice::External => Self {
                external_bytes: held,
                ..self
            },
        }
    }

    const fn held(self, slice: StoredSlice) -> u64 {
        match slice {
            StoredSlice::Owner => self.owner_bytes,
            StoredSlice::External => self.external_bytes,
        }
    }

    /// This mailbox with `sealed_bytes` more on `slice`, when that stays within
    /// `budget_bytes`. A total too large to count is over every budget.
    fn holding_more(
        self,
        slice: MailboxSlice,
        sealed_bytes: usize,
        budget_bytes: u64,
    ) -> Option<Self> {
        let slice = StoredSlice::of(slice);
        u64::try_from(sealed_bytes)
            .ok()
            .and_then(|more| self.held(slice).checked_add(more))
            .filter(|held| *held <= budget_bytes)
            .map(|held| self.holding(slice, held))
    }

    /// This mailbox without the bytes of the envelope `gone`.
    fn holding_less(self, gone: &StoredEnvelope) -> Result<Self, SideTableFault> {
        let held_bytes = self.held(gone.slice);
        u64::try_from(gone.item.sealed_envelope.as_bytes().len())
            .ok()
            .and_then(|fewer| held_bytes.checked_sub(fewer))
            .map(|held| self.holding(gone.slice, held))
            .ok_or(SideTableFault::MailboxUndercounted { held_bytes })
    }
}

/// The mailboxes of one relay, in the node's side tables.
#[derive(Clone)]
pub struct FjallRelayQueue {
    database: SingleWriterTxDatabase,
    relay: SingleWriterTxKeyspace,
    budgets: MailboxBudgets,
}

impl FjallRelayQueue {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        relay: SingleWriterTxKeyspace,
        budgets: MailboxBudgets,
    ) -> Self {
        Self {
            database,
            relay,
            budgets,
        }
    }

    fn enqueue(
        &self,
        enqueue: &EnqueueEnvelope,
    ) -> Result<RelayEnqueueReceipt, WriteHalt<RelayEnqueueRefusal>> {
        let envelope = &enqueue.envelope;
        let prefix = identifier_prefix(&envelope.recipient_node.to_qb64());
        let position_key = mailbox_key(
            &prefix,
            POSITION,
            envelope.envelope_said.to_qb64().as_bytes(),
        );
        let mut writing = durable_write(&self.database);
        let queued_at: Option<MailboxSeq> =
            read_record(&writing, &self.relay, &position_key).map_err(refused_before_writing)?;
        if let Some(seq) = queued_at {
            return Ok(RelayEnqueueReceipt {
                seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }
        let mailbox = self
            .mailbox(&writing, &prefix)
            .map_err(refused_before_writing)?;
        let budget_bytes = self.budgets.of(enqueue.slice);
        let sealed_bytes = envelope.sealed_envelope.as_bytes().len();
        let Some(fuller) = mailbox.holding_more(enqueue.slice, sealed_bytes, budget_bytes) else {
            return Err(WriteHalt::Refused(slice_full(enqueue.slice, budget_bytes)));
        };
        let Some(seq) = fuller.next else {
            return Err(WriteHalt::Refused(RelayEnqueueRefusal::PositionsExhausted));
        };
        let queued = written_record(&StoredEnvelope {
            item: envelope.queued_at(seq),
            slice: StoredSlice::of(enqueue.slice),
        })
        .map_err(refused_before_writing)?;
        let position = written_record(&seq).map_err(refused_before_writing)?;
        let counted = written_record(&StoredMailbox {
            next: seq.next(),
            ..fuller
        })
        .map_err(refused_before_writing)?;
        writing.insert(&self.relay, queued_key(&prefix, seq), queued);
        writing.insert(&self.relay, position_key, position);
        writing.insert(&self.relay, mailbox_key(&prefix, COUNTS, &[]), counted);
        commit(writing)?;
        Ok(RelayEnqueueReceipt {
            seq,
            disposition: EnqueueDisposition::Enqueued,
        })
    }

    fn fetch(&self, fetch: &FetchEnvelopes) -> Result<MailboxBatch, SideTableFault> {
        let prefix = identifier_prefix(&fetch.recipient.to_qb64());
        let first = match fetch.fetch.after {
            MailboxCursor::Start => Some(MailboxSeq::FIRST),
            MailboxCursor::After(received) => received.next(),
        };
        let items = first
            .into_iter()
            .flat_map(|first| {
                self.database.read_tx().range(
                    &self.relay,
                    queued_key(&prefix, first)..=queued_key(&prefix, LAST_POSITION),
                )
            })
            .take(usize::from(fetch.fetch.limit.get()))
            .map(|queued| {
                let stored = queued.value()?;
                read_stored::<StoredEnvelope>(&stored).map(|envelope| envelope.item)
            })
            .scan(0_usize, |carried, item| match item {
                Ok(item) => {
                    *carried = carried.checked_add(item.sealed_envelope.as_bytes().len())?;
                    (*carried <= MAX_FRAME_BATCH_BYTES).then_some(Ok(item))
                }
                Err(fault) => Some(Err(fault)),
            })
            .collect::<Result<Vec<_>, SideTableFault>>()?;
        MailboxBatch::new(items).map_err(SideTableFault::Batch)
    }

    fn acknowledge(&self, ack: &AckEnvelopes) -> Result<RelayAckReceipt, WriteHalt<StoreFault>> {
        let prefix = identifier_prefix(&ack.recipient.to_qb64());
        let receipt = RelayAckReceipt {
            acked_through: ack.through,
        };
        let mut writing = durable_write(&self.database);
        let acknowledged = writing
            .range(
                &self.relay,
                queued_key(&prefix, MailboxSeq::FIRST)..=queued_key(&prefix, ack.through),
            )
            .map(|queued| {
                let stored = queued.value()?;
                read_stored::<StoredEnvelope>(&stored)
            })
            .collect::<Result<Vec<_>, SideTableFault>>()
            .map_err(refused_before_writing)?;
        if acknowledged.is_empty() {
            return Ok(receipt);
        }
        let lighter = acknowledged
            .iter()
            .try_fold(
                self.mailbox(&writing, &prefix)
                    .map_err(refused_before_writing)?,
                StoredMailbox::holding_less,
            )
            .map_err(refused_before_writing)?;
        let counted = written_record(&lighter).map_err(refused_before_writing)?;
        for gone in &acknowledged {
            writing.remove(&self.relay, queued_key(&prefix, gone.item.seq));
            writing.remove(
                &self.relay,
                mailbox_key(
                    &prefix,
                    POSITION,
                    gone.item.envelope_said.to_qb64().as_bytes(),
                ),
            );
        }
        writing.insert(&self.relay, mailbox_key(&prefix, COUNTS, &[]), counted);
        commit(writing)?;
        Ok(receipt)
    }

    /// What `source` counts for the mailbox whose keys begin with `prefix`.
    fn mailbox(
        &self,
        source: &impl Readable,
        prefix: &[u8],
    ) -> Result<StoredMailbox, SideTableFault> {
        Ok(
            read_record(source, &self.relay, &mailbox_key(prefix, COUNTS, &[]))?
                .unwrap_or(StoredMailbox::EMPTY),
        )
    }
}

impl Service<EnqueueEnvelope, StoreFault> for FjallRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, enqueue: EnqueueEnvelope) -> Outcome<EnqueueEnvelope, StoreFault> {
        settle_write(enqueue, move |enqueue| table.enqueue(enqueue)).await
    }
}

impl Service<FetchEnvelopes, StoreFault> for FjallRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, fetch: FetchEnvelopes) -> Outcome<FetchEnvelopes, StoreFault> {
        settle_read(fetch, move |fetch| table.fetch(fetch)).await
    }
}

impl Service<AckEnvelopes, StoreFault> for FjallRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, ack: AckEnvelopes) -> Outcome<AckEnvelopes, StoreFault> {
        settle_write(ack, move |ack| table.acknowledge(ack)).await
    }
}
