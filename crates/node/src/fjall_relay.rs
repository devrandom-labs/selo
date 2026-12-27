//! The relay's device mailboxes, kept in a Fjall side table.

use std::collections::BTreeMap;

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace, SingleWriterWriteTx};
use selo_actors::{
    AckEnvelopes, EnqueueEnvelope, EnqueueExternalEnvelope, EvictExpiredExternalReplays,
    FetchEnvelopes, MailboxQuotaPolicy, MailboxSenderClass, RelayEnqueueRefusal, SliceUsage,
    StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxEnqueue,
    MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use selo_core::{EnvelopeSaid, SenderAid};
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

/// Begins the key of every signed `exn` the relay remembers, by recipient and `exn` SAID. It
/// is no Base64 character, so no mailbox's keys begin with it.
const REPLAY: &[u8] = b"!r";

/// Begins the key that orders every remembered `exn` by when it may be forgotten.
const REPLAY_EXPIRY: &[u8] = b"!e";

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

/// The key of the `exn` SAID `exn_qb64` used towards the mailbox whose keys begin with `prefix`.
fn replay_key(prefix: &[u8], exn_qb64: &str) -> Vec<u8> {
    REPLAY
        .iter()
        .chain(prefix)
        .chain(exn_qb64.as_bytes())
        .copied()
        .collect()
}

/// How many lowercase hexadecimal digits an expiry index key writes its time in.
const EXPIRY_DIGITS: usize = 16;

/// The key that orders the `exn` remembered under `replay` by `expires_at_unix_s`. Keys
/// ascend with the time because its lowercase hexadecimal digits are of a fixed width.
fn replay_expiry_key(expires_at_unix_s: u64, replay: &[u8]) -> Vec<u8> {
    REPLAY_EXPIRY
        .iter()
        .copied()
        .chain(format!("{expires_at_unix_s:0EXPIRY_DIGITS$x}").into_bytes())
        .chain(replay.iter().copied())
        .collect()
}

/// The time and the replay key an expiry index key names.
fn split_replay_expiry_key(key: &[u8]) -> Option<(u64, &[u8])> {
    let (expiry, replay) = key
        .strip_prefix(REPLAY_EXPIRY)?
        .split_first_chunk::<EXPIRY_DIGITS>()?;
    let digits = expiry
        .iter()
        .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        .then(|| str::from_utf8(expiry).ok())
        .flatten()?;
    let expires_at_unix_s = u64::from_str_radix(digits, 16).ok()?;
    Some((expires_at_unix_s, replay))
}

/// What a relay remembers of the envelope an `exn` delivered, once the envelope is gone.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReplay {
    first_envelope_said: EnvelopeSaid,
    first_seq: MailboxSeq,
    expires_at_unix_s: u64,
}

impl StoredReplay {
    const fn is_live(&self, evaluated_at_unix_s: u64) -> bool {
        self.expires_at_unix_s > evaluated_at_unix_s
    }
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
        let mut writing = durable_write(&self.database);
        let receipt = self.append(&mut writing, &enqueue.envelope, enqueue.sender_class)?;
        if receipt.disposition == EnqueueDisposition::Enqueued {
            commit(writing)?;
        }
        Ok(receipt)
    }

    /// Queue an envelope proven by a signed `exn`, unless the `exn` was used before.
    ///
    /// The `exn` is remembered in the transaction that queues its envelope, and outlives it.
    fn enqueue_external(
        &self,
        enqueue: &EnqueueExternalEnvelope,
    ) -> Result<RelayEnqueueReceipt, WriteHalt<RelayEnqueueRefusal>> {
        let envelope = &enqueue.envelope;
        let prefix = identifier_prefix(&envelope.recipient_node.to_qb64());
        let replay = replay_key(&prefix, &enqueue.exn_said.to_qb64());
        let mut writing = durable_write(&self.database);
        let remembered: Option<StoredReplay> =
            read_record(&writing, &self.relay, &replay).map_err(refused_before_writing)?;
        if let Some(used) = &remembered
            && used.is_live(enqueue.evaluated_at_unix_s)
        {
            return if used.first_envelope_said == envelope.envelope_said {
                Ok(RelayEnqueueReceipt {
                    seq: used.first_seq,
                    disposition: EnqueueDisposition::Deduplicated,
                })
            } else {
                Err(WriteHalt::Refused(
                    RelayEnqueueRefusal::ReplayedExternalExn {
                        exn_said: enqueue.exn_said.clone(),
                    },
                ))
            };
        }
        let receipt = self.append(
            &mut writing,
            envelope,
            MailboxSenderClass::from(enqueue.sender_class),
        )?;
        if receipt.disposition == EnqueueDisposition::Deduplicated {
            return Ok(receipt);
        }
        if let Some(expired) = remembered {
            writing.remove(
                &self.relay,
                replay_expiry_key(expired.expires_at_unix_s, &replay),
            );
        }
        let stored = written_record(&StoredReplay {
            first_envelope_said: envelope.envelope_said.clone(),
            first_seq: receipt.seq,
            expires_at_unix_s: enqueue.replay_expires_at_unix_s,
        })
        .map_err(refused_before_writing)?;
        writing.insert(
            &self.relay,
            replay_expiry_key(enqueue.replay_expires_at_unix_s, &replay),
            Vec::new(),
        );
        writing.insert(&self.relay, replay, stored);
        commit(writing)?;
        Ok(receipt)
    }

    /// Forget every `exn` that may be forgotten at `evaluated_at_unix_s`, answering how many.
    fn evict_external_replays(
        &self,
        evaluated_at_unix_s: u64,
    ) -> Result<u64, WriteHalt<StoreFault>> {
        let mut writing = durable_write(&self.database);
        let expired = self
            .expired_replays(&writing, evaluated_at_unix_s)
            .map_err(refused_before_writing)?;
        if expired.is_empty() {
            return Ok(0);
        }
        let gone = u64::try_from(expired.len())
            .map_err(|uncounted| WriteHalt::Refused(StoreFault::new(uncounted)))?;
        for ExpiredReplay { indexed, replay } in expired {
            writing.remove(&self.relay, replay);
            writing.remove(&self.relay, indexed);
        }
        commit(writing)?;
        Ok(gone)
    }

    /// The expiry index key and the replay key of every `exn` `source` remembers that may be
    /// forgotten at `evaluated_at_unix_s`, earliest first.
    fn expired_replays(
        &self,
        source: &impl Readable,
        evaluated_at_unix_s: u64,
    ) -> Result<Vec<ExpiredReplay>, SideTableFault> {
        let mut expired = Vec::new();
        for indexed in source.prefix(&self.relay, REPLAY_EXPIRY) {
            let key = indexed.key()?;
            let (expires_at_unix_s, replay) =
                split_replay_expiry_key(&key).ok_or(SideTableFault::IndexKey)?;
            if expires_at_unix_s > evaluated_at_unix_s {
                break;
            }
            expired.push(ExpiredReplay {
                indexed: key.to_vec(),
                replay: replay.to_vec(),
            });
        }
        Ok(expired)
    }

    /// Queue `envelope` in `writing` as sent by a sender of `class`, unless its mailbox
    /// already queues it. Nothing is committed.
    fn append(
        &self,
        writing: &mut SingleWriterWriteTx<'_>,
        envelope: &MailboxEnqueue,
        sender_class: MailboxSenderClass,
    ) -> Result<RelayEnqueueReceipt, WriteHalt<RelayEnqueueRefusal>> {
        let prefix = identifier_prefix(&envelope.recipient_node.to_qb64());
        let position_key = mailbox_key(
            &prefix,
            POSITION,
            envelope.envelope_said.to_qb64().as_bytes(),
        );
        let queued_at: Option<MailboxSeq> =
            read_record(&*writing, &self.relay, &position_key).map_err(refused_before_writing)?;
        if let Some(seq) = queued_at {
            return Ok(RelayEnqueueReceipt {
                seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }
        let class = StoredSenderClass::of(sender_class);
        let sender_key = held_key(&prefix, class, &envelope.sender_aid);
        let mailbox = self
            .mailbox(&*writing, &prefix)
            .map_err(refused_before_writing)?;
        let held = SliceUsage {
            slice_bytes: mailbox.held(class),
            sender_bytes: self
                .sender_bytes(&*writing, &sender_key)
                .map_err(refused_before_writing)?,
        };
        let charged = self
            .policy
            .charged(
                sender_class,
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

    async fn run(
        table: Self,
        enqueue: EnqueueExternalEnvelope,
    ) -> Outcome<EnqueueExternalEnvelope, StoreFault> {
        settle_write(enqueue, move |enqueue| table.enqueue_external(enqueue)).await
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

/// The keys under which one forgettable `exn` is remembered.
struct ExpiredReplay {
    /// Its key in the expiry index.
    indexed: Vec<u8>,
    /// Its replay key.
    replay: Vec<u8>,
}

impl Service<EvictExpiredExternalReplays, StoreFault> for FjallRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        table: Self,
        evict: EvictExpiredExternalReplays,
    ) -> Outcome<EvictExpiredExternalReplays, StoreFault> {
        settle_write(evict, move |evict| {
            table.evict_external_replays(evict.evaluated_at_unix_s)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, any, prop_oneof};
    use proptest::{collection, prop_assert_eq, proptest};

    use super::{replay_expiry_key, split_replay_expiry_key};

    fn expiry() -> impl Strategy<Value = u64> {
        prop_oneof![
            Just(0),
            Just(1),
            Just(u64::MAX - 1),
            Just(u64::MAX),
            any::<u64>()
        ]
    }

    proptest! {
        #[test]
        fn expiry_keys_round_trip_and_order_by_time(
            first in expiry(),
            second in expiry(),
            replay in collection::vec(any::<u8>(), 0..48),
        ) {
            let first_key = replay_expiry_key(first, &replay);
            let second_key = replay_expiry_key(second, &replay);
            prop_assert_eq!(split_replay_expiry_key(&first_key), Some((first, replay.as_slice())));
            prop_assert_eq!(first_key.cmp(&second_key), first.cmp(&second));
        }
    }

    #[test]
    fn an_expiry_key_is_fixed_width_lowercase_hexadecimal() {
        assert_eq!(
            replay_expiry_key(0xab, b"!rx"),
            b"!e00000000000000ab!rx".to_vec()
        );
    }

    #[test]
    fn keys_no_expiry_was_written_as_do_not_read() {
        for key in [
            b"!e00000000000000AB!rx".as_slice(),
            b"!e+0000000000000ab!rx",
            b"!e0000000000000ab",
            b"!r00000000000000ab!rx",
        ] {
            assert_eq!(split_replay_expiry_key(key), None);
        }
    }
}
