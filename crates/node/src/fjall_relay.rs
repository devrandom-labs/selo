//! The relay's device mailboxes, kept in a Fjall side table.

use std::collections::BTreeMap;
use std::future::{Future, ready};

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    AckEnvelopes, EnqueueEnvelope, EnqueueExternalEnvelope, FetchEnvelopes, MailboxQuotaPolicy,
    MailboxSenderClass, RelayEnqueueRefusal, SliceUsage, StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxSeq,
    RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use selo_core::SenderAid;
use serde::{Deserialize, Serialize};

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, identifier_prefix, read_record, read_stored,
    refused_before_writing, settle_read, settle_write, written_record,
};

/// Marks the key of what a mailbox counts: its next position and the bytes each slice holds.
/// It is the least of the marks, so a mailbox's counts are its first key.
const COUNTS: u8 = b'c';

/// Marks the key of the bytes one sender holds of one slice, by the slice and the sender.
const HELD: u8 = b'h';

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

/// The key of the bytes `sender` holds of the slice of `class`.
fn held_key(prefix: &[u8], class: StoredSenderClass, sender: &SenderAid) -> Vec<u8> {
    prefix
        .iter()
        .copied()
        .chain([HELD, class.key_mark()])
        .chain(sender.to_qb64().bytes())
        .collect()
}

/// The class a stored envelope's bytes are charged as.
#[derive(Clone, Copy, Serialize, Deserialize)]
enum StoredSenderClass {
    Owner,
    Trusted,
    Open,
}

impl StoredSenderClass {
    const fn of(class: MailboxSenderClass) -> Self {
        match class {
            MailboxSenderClass::OwnerController => Self::Owner,
            MailboxSenderClass::TrustedAllowlisted => Self::Trusted,
            MailboxSenderClass::OpenExternal => Self::Open,
        }
    }

    /// The byte that names this class in a key.
    const fn key_mark(self) -> u8 {
        match self {
            Self::Owner => b'o',
            Self::Trusted => b't',
            Self::Open => b'x',
        }
    }
}

/// One queued envelope as its mailbox stores it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvelope {
    item: RelayQueuedItem,
    sender_class: StoredSenderClass,
}

/// What a mailbox counts, kept beside its envelopes so that no enqueue reads them.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMailbox {
    /// The position the next envelope takes, or `None` once the last one is given.
    next: Option<MailboxSeq>,
    /// The sealed bytes queued on the owner slice.
    owner_bytes: u32,
    /// The sealed bytes queued on the trusted slice.
    trusted_bytes: u32,
    /// The sealed bytes queued on the open slice.
    open_bytes: u32,
}

impl StoredMailbox {
    /// A mailbox that never queued an envelope.
    const EMPTY: Self = Self {
        next: Some(MailboxSeq::FIRST),
        owner_bytes: 0,
        trusted_bytes: 0,
        open_bytes: 0,
    };

    /// This mailbox holding `held` bytes on the slice of `class`.
    const fn holding(self, class: StoredSenderClass, held: u32) -> Self {
        match class {
            StoredSenderClass::Owner => Self {
                owner_bytes: held,
                ..self
            },
            StoredSenderClass::Trusted => Self {
                trusted_bytes: held,
                ..self
            },
            StoredSenderClass::Open => Self {
                open_bytes: held,
                ..self
            },
        }
    }

    const fn held(self, class: StoredSenderClass) -> u32 {
        match class {
            StoredSenderClass::Owner => self.owner_bytes,
            StoredSenderClass::Trusted => self.trusted_bytes,
            StoredSenderClass::Open => self.open_bytes,
        }
    }
}

/// What a mailbox counts once the envelopes of an acknowledgement are gone.
struct LighterMailbox {
    counts: StoredMailbox,
    /// The bytes each sender of an acknowledged envelope still holds, by its key.
    senders: BTreeMap<Vec<u8>, u32>,
}

/// The mailboxes of one relay, in the node's side tables.
#[derive(Clone)]
pub struct FjallRelayQueue {
    database: SingleWriterTxDatabase,
    relay: SingleWriterTxKeyspace,
    policy: MailboxQuotaPolicy,
}

impl FjallRelayQueue {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        relay: SingleWriterTxKeyspace,
        policy: MailboxQuotaPolicy,
    ) -> Self {
        Self {
            database,
            relay,
            policy,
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
        let class = StoredSenderClass::of(enqueue.sender_class);
        let sender_key = held_key(&prefix, class, &envelope.sender_aid);
        let mailbox = self
            .mailbox(&writing, &prefix)
            .map_err(refused_before_writing)?;
        let held = SliceUsage {
            slice_bytes: mailbox.held(class),
            sender_bytes: self
                .sender_bytes(&writing, &sender_key)
                .map_err(refused_before_writing)?,
        };
        let charged = self
            .policy
            .charged(
                enqueue.sender_class,
                held,
                envelope.sealed_envelope.as_bytes().len(),
            )
            .map_err(|quota| WriteHalt::Refused(RelayEnqueueRefusal::OverQuota(quota)))?;
        let Some(seq) = mailbox.next else {
            return Err(WriteHalt::Refused(RelayEnqueueRefusal::PositionsExhausted));
        };
        let queued = written_record(&StoredEnvelope {
            item: envelope.queued_at(seq),
            sender_class: class,
        })
        .map_err(refused_before_writing)?;
        let position = written_record(&seq).map_err(refused_before_writing)?;
        let counted = written_record(&StoredMailbox {
            next: seq.next(),
            ..mailbox.holding(class, charged.slice_bytes)
        })
        .map_err(refused_before_writing)?;
        let sender_held = written_record(&charged.sender_bytes).map_err(refused_before_writing)?;
        writing.insert(&self.relay, queued_key(&prefix, seq), queued);
        writing.insert(&self.relay, position_key, position);
        writing.insert(&self.relay, mailbox_key(&prefix, COUNTS, &[]), counted);
        writing.insert(&self.relay, sender_key, sender_held);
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
        let lighter = self
            .without(&writing, &prefix, &acknowledged)
            .map_err(refused_before_writing)?;
        let counted = written_record(&lighter.counts).map_err(refused_before_writing)?;
        // A sender that holds nothing is forgotten, so a mailbox keeps no key for a sender
        // whose envelopes are all acknowledged.
        for (sender_key, held) in &lighter.senders {
            if *held == 0 {
                writing.remove(&self.relay, sender_key.as_slice());
            } else {
                let sender_held = written_record(held).map_err(refused_before_writing)?;
                writing.insert(&self.relay, sender_key.as_slice(), sender_held);
            }
        }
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

    /// What the mailbox whose keys begin with `prefix` counts without the envelopes
    /// `acknowledged`, as `source` holds it.
    fn without(
        &self,
        source: &impl Readable,
        prefix: &[u8],
        acknowledged: &[StoredEnvelope],
    ) -> Result<LighterMailbox, SideTableFault> {
        let whole = LighterMailbox {
            counts: self.mailbox(source, prefix)?,
            senders: BTreeMap::new(),
        };
        acknowledged.iter().try_fold(whole, |mut lighter, gone| {
            let sender_key = held_key(prefix, gone.sender_class, &gone.item.sender_aid);
            let sender_bytes = match lighter.senders.get(&sender_key) {
                Some(held) => *held,
                None => self.sender_bytes(source, &sender_key)?,
            };
            let left = SliceUsage {
                slice_bytes: lighter.counts.held(gone.sender_class),
                sender_bytes,
            }
            .released(gone.item.sealed_envelope.as_bytes().len())
            .map_err(SideTableFault::MailboxUndercounted)?;
            lighter.counts = lighter.counts.holding(gone.sender_class, left.slice_bytes);
            lighter.senders.insert(sender_key, left.sender_bytes);
            Ok(lighter)
        })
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

    /// The bytes `source` counts under the sender key `sender_key`: none when it holds no
    /// such key.
    fn sender_bytes(
        &self,
        source: &impl Readable,
        sender_key: &[u8],
    ) -> Result<u32, SideTableFault> {
        Ok(read_record(source, &self.relay, sender_key)?.unwrap_or(0))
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

impl Service<EnqueueExternalEnvelope, StoreFault> for FjallRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    /// This backend does not remember signed messages yet, so it queues no envelope on the
    /// strength of one: without that memory the same message could deliver any number.
    fn run(
        _table: Self,
        operation: EnqueueExternalEnvelope,
    ) -> impl Future<Output = Outcome<EnqueueExternalEnvelope, StoreFault>> + Send + 'static {
        ready(Outcome::Rejected {
            operation,
            reason: StoreFault::unserved("externally proven enqueues").into(),
        })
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
