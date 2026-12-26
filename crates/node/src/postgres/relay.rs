//! Relay device mailbox queue backed by PostgreSQL (`selo.relay_mailboxes`,
//! `selo.relay_senders`, `selo.relay_envelopes`), serializing per-device mutations with
//! `FOR UPDATE` on `selo.relay_mailboxes` and enforcing the three-slice quota policy
//! (`Owner`, `Trusted`, `Open` + per-sender caps), monotonic `MailboxSeq`, and
//! idempotent `envelope_said` deduplication.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use bombay::actors::external::{Outcome, Service};
use mnesis_store::SerdeFormat;
use selo_actors::{
    AckEnvelopes, Cbor, EnqueueEnvelope, EnqueueExternalEnvelope, EvictExpiredExternalReplays,
    FetchEnvelopes, MailboxQuotaPolicy, MailboxSenderClass, RelayEnqueueRefusal, SliceUsage,
    StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxEnqueue,
    MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use sqlx::{PgPool, Postgres, Transaction};

use super::{
    PgWriteHalt, PostgresSideTableFault, begin_read_committed, commit_durable, parse_u64_be,
    pg_refused_before_commit, settle_pg_read, settle_pg_write, u64_be,
};

const CLASS_OWNER: i16 = 0;
const CLASS_TRUSTED: i16 = 1;
const CLASS_OPEN: i16 = 2;

const fn encode_sender_class(class: MailboxSenderClass) -> i16 {
    match class {
        MailboxSenderClass::OwnerController => CLASS_OWNER,
        MailboxSenderClass::TrustedAllowlisted => CLASS_TRUSTED,
        MailboxSenderClass::OpenExternal => CLASS_OPEN,
    }
}

fn decode_sender_class(raw: i16) -> Result<MailboxSenderClass, PostgresSideTableFault> {
    match raw {
        CLASS_OWNER => Ok(MailboxSenderClass::OwnerController),
        CLASS_TRUSTED => Ok(MailboxSenderClass::TrustedAllowlisted),
        CLASS_OPEN => Ok(MailboxSenderClass::OpenExternal),
        other => Err(PostgresSideTableFault::CorruptRow {
            detail: format!("unknown stored mailbox sender class {other}"),
        }),
    }
}

fn parse_mailbox_seq(bytes: &[u8]) -> Result<MailboxSeq, PostgresSideTableFault> {
    let value = parse_u64_be(bytes)?;
    let nonzero = NonZeroU64::new(value).ok_or_else(|| PostgresSideTableFault::CorruptRow {
        detail: String::from("stored mailbox sequence number is zero"),
    })?;
    Ok(MailboxSeq::new(nonzero))
}

fn parse_u32_bytes(raw: i64, label: &str) -> Result<u32, PostgresSideTableFault> {
    u32::try_from(raw).map_err(|_ovf| PostgresSideTableFault::CorruptRow {
        detail: format!("stored {label} byte count `{raw}` out of u32 range"),
    })
}

#[derive(Clone, Copy)]
struct MailboxCounts {
    next: Option<MailboxSeq>,
    owner_bytes: u32,
    trusted_bytes: u32,
    open_bytes: u32,
}

impl MailboxCounts {
    const fn held(self, class: MailboxSenderClass) -> u32 {
        match class {
            MailboxSenderClass::OwnerController => self.owner_bytes,
            MailboxSenderClass::TrustedAllowlisted => self.trusted_bytes,
            MailboxSenderClass::OpenExternal => self.open_bytes,
        }
    }

    const fn holding(self, class: MailboxSenderClass, bytes: u32) -> Self {
        match class {
            MailboxSenderClass::OwnerController => Self {
                owner_bytes: bytes,
                ..self
            },
            MailboxSenderClass::TrustedAllowlisted => Self {
                trusted_bytes: bytes,
                ..self
            },
            MailboxSenderClass::OpenExternal => Self {
                open_bytes: bytes,
                ..self
            },
        }
    }
}

#[derive(sqlx::FromRow)]
struct MailboxRow {
    next_seq_be: Option<Vec<u8>>,
    owner_bytes: i64,
    trusted_bytes: i64,
    open_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct ReplayRow {
    first_envelope_said: String,
    first_seq_be: Vec<u8>,
    expires_at_be: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct AckedRow {
    sender_class: i16,
    sender_aid: String,
    sealed_len: i64,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SenderUsageKey {
    sender_class: i16,
    sender_aid: String,
}

async fn lock_mailbox(
    tx: &mut Transaction<'_, Postgres>,
    recipient: &str,
) -> Result<MailboxCounts, PostgresSideTableFault> {
    let first_seq = u64_be(MailboxSeq::FIRST.value());
    sqlx::query(
        "INSERT INTO selo.relay_mailboxes \
             (recipient, next_seq_be, owner_bytes, trusted_bytes, open_bytes) \
         VALUES ($1, $2, 0, 0, 0) \
         ON CONFLICT (recipient) DO NOTHING",
    )
    .bind(recipient)
    .bind(first_seq.as_slice())
    .execute(&mut **tx)
    .await?;
    let row: MailboxRow = sqlx::query_as(
        "SELECT next_seq_be, owner_bytes, trusted_bytes, open_bytes \
         FROM selo.relay_mailboxes WHERE recipient = $1 FOR UPDATE",
    )
    .bind(recipient)
    .fetch_one(&mut **tx)
    .await?;
    let next = row
        .next_seq_be
        .as_deref()
        .map(parse_mailbox_seq)
        .transpose()?;
    Ok(MailboxCounts {
        next,
        owner_bytes: parse_u32_bytes(row.owner_bytes, "owner_bytes")?,
        trusted_bytes: parse_u32_bytes(row.trusted_bytes, "trusted_bytes")?,
        open_bytes: parse_u32_bytes(row.open_bytes, "open_bytes")?,
    })
}

async fn read_sender_held(
    tx: &mut Transaction<'_, Postgres>,
    recipient: &str,
    sender_class: i16,
    sender_aid: &str,
) -> Result<u32, PostgresSideTableFault> {
    let raw: Option<i64> = sqlx::query_scalar(
        "SELECT held_bytes FROM selo.relay_senders \
         WHERE recipient = $1 AND sender_class = $2 AND sender_aid = $3",
    )
    .bind(recipient)
    .bind(sender_class)
    .bind(sender_aid)
    .fetch_optional(&mut **tx)
    .await?;
    match raw {
        Some(bytes) => parse_u32_bytes(bytes, "held_bytes"),
        None => Ok(0),
    }
}

struct PendingEnqueueWrite<'a> {
    recipient: &'a str,
    envelope_said: &'a str,
    class_code: i16,
    sender_aid: &'a str,
    seq: MailboxSeq,
    sealed_len: usize,
    item_cbor: &'a [u8],
    charged_sender_bytes: u32,
    updated_counts: MailboxCounts,
}

async fn persist_enqueue_write(
    tx: &mut Transaction<'_, Postgres>,
    write: &PendingEnqueueWrite<'_>,
) -> Result<(), PostgresSideTableFault> {
    let seq_bytes = u64_be(write.seq.value());
    let next_seq_bytes = write.seq.next().map(|next| u64_be(next.value()).to_vec());
    let sealed_len_i64 =
        i64::try_from(write.sealed_len).map_err(|_ovf| PostgresSideTableFault::CorruptRow {
            detail: format!("envelope length {} exceeds i64", write.sealed_len),
        })?;
    sqlx::query(
        "INSERT INTO selo.relay_envelopes \
             (recipient, seq_be, envelope_said, sender_class, sender_aid, sealed_len, item_cbor) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(write.recipient)
    .bind(seq_bytes.as_slice())
    .bind(write.envelope_said)
    .bind(write.class_code)
    .bind(write.sender_aid)
    .bind(sealed_len_i64)
    .bind(write.item_cbor)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO selo.relay_senders (recipient, sender_class, sender_aid, held_bytes) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (recipient, sender_class, sender_aid) \
         DO UPDATE SET held_bytes = EXCLUDED.held_bytes",
    )
    .bind(write.recipient)
    .bind(write.class_code)
    .bind(write.sender_aid)
    .bind(i64::from(write.charged_sender_bytes))
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE selo.relay_mailboxes \
         SET next_seq_be = $2, owner_bytes = $3, trusted_bytes = $4, open_bytes = $5 \
         WHERE recipient = $1",
    )
    .bind(write.recipient)
    .bind(next_seq_bytes)
    .bind(i64::from(write.updated_counts.owner_bytes))
    .bind(i64::from(write.updated_counts.trusted_bytes))
    .bind(i64::from(write.updated_counts.open_bytes))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn refund_acknowledged_balances(
    tx: &mut Transaction<'_, Postgres>,
    recipient: &str,
    mut counts: MailboxCounts,
    acked: &[AckedRow],
) -> Result<MailboxCounts, PostgresSideTableFault> {
    let mut sender_balances: BTreeMap<SenderUsageKey, u32> = BTreeMap::new();
    for gone in acked {
        let class = decode_sender_class(gone.sender_class)?;
        let key = SenderUsageKey {
            sender_class: gone.sender_class,
            sender_aid: gone.sender_aid.clone(),
        };
        let current_sender = match sender_balances.get(&key) {
            Some(&held) => held,
            None => read_sender_held(tx, recipient, gone.sender_class, &gone.sender_aid).await?,
        };
        let released_len = usize::try_from(gone.sealed_len).map_err(|_neg| {
            PostgresSideTableFault::CorruptRow {
                detail: format!("negative stored envelope length {}", gone.sealed_len),
            }
        })?;
        let left = SliceUsage {
            slice_bytes: counts.held(class),
            sender_bytes: current_sender,
        }
        .released(released_len)
        .map_err(PostgresSideTableFault::MailboxUndercounted)?;
        counts = counts.holding(class, left.slice_bytes);
        sender_balances.insert(key, left.sender_bytes);
    }

    for (key, held) in &sender_balances {
        if *held == 0 {
            sqlx::query(
                "DELETE FROM selo.relay_senders \
                 WHERE recipient = $1 AND sender_class = $2 AND sender_aid = $3",
            )
            .bind(recipient)
            .bind(key.sender_class)
            .bind(&key.sender_aid)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "UPDATE selo.relay_senders SET held_bytes = $4 \
                 WHERE recipient = $1 AND sender_class = $2 AND sender_aid = $3",
            )
            .bind(recipient)
            .bind(key.sender_class)
            .bind(&key.sender_aid)
            .bind(i64::from(*held))
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(counts)
}

/// Relay device mailbox queue persisted in PostgreSQL (`selo.relay_*`).
#[derive(Clone)]
pub struct PostgresRelayQueue {
    pool: PgPool,
    policy: MailboxQuotaPolicy,
}

impl PostgresRelayQueue {
    pub(crate) const fn new(pool: PgPool, policy: MailboxQuotaPolicy) -> Self {
        Self { pool, policy }
    }

    async fn enqueue(
        &self,
        enqueue: &EnqueueEnvelope,
    ) -> Result<RelayEnqueueReceipt, PgWriteHalt<RelayEnqueueRefusal>> {
        let recipient = enqueue.envelope.recipient_node.to_qb64();
        let mut tx = begin_read_committed(&self.pool)
            .await
            .map_err(pg_refused_before_commit)?;
        let mailbox = lock_mailbox(&mut tx, &recipient)
            .await
            .map_err(pg_refused_before_commit)?;
        let receipt = self
            .append(&mut tx, mailbox, &enqueue.envelope, enqueue.sender_class)
            .await?;
        if receipt.disposition == EnqueueDisposition::Enqueued {
            commit_durable(tx).await?;
        }
        Ok(receipt)
    }

    /// Queue an envelope proven by a signed `exn`, unless the `exn` was used before.
    ///
    /// The lock on the recipient's mailbox row serializes every enqueue towards it, so two
    /// envelopes carrying one `exn` never both pass the check. The `exn` is remembered in the
    /// transaction that queues its envelope, and outlives it.
    async fn enqueue_external(
        &self,
        enqueue: &EnqueueExternalEnvelope,
    ) -> Result<RelayEnqueueReceipt, PgWriteHalt<RelayEnqueueRefusal>> {
        let envelope = &enqueue.envelope;
        let recipient = envelope.recipient_node.to_qb64();
        let exn_said = enqueue.exn_said.to_qb64();
        let mut tx = begin_read_committed(&self.pool)
            .await
            .map_err(pg_refused_before_commit)?;
        let mailbox = lock_mailbox(&mut tx, &recipient)
            .await
            .map_err(pg_refused_before_commit)?;
        let remembered: Option<ReplayRow> = sqlx::query_as(
            "SELECT first_envelope_said, first_seq_be, expires_at_be \
             FROM selo.relay_external_replays WHERE recipient = $1 AND exn_said = $2",
        )
        .bind(&recipient)
        .bind(&exn_said)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        if let Some(used) = remembered {
            let expires_at_unix_s =
                parse_u64_be(&used.expires_at_be).map_err(pg_refused_before_commit)?;
            if expires_at_unix_s > enqueue.evaluated_at_unix_s {
                return if used.first_envelope_said == envelope.envelope_said.to_qb64() {
                    Ok(RelayEnqueueReceipt {
                        seq: parse_mailbox_seq(&used.first_seq_be)
                            .map_err(pg_refused_before_commit)?,
                        disposition: EnqueueDisposition::Deduplicated,
                    })
                } else {
                    Err(PgWriteHalt::Refused(
                        RelayEnqueueRefusal::ReplayedExternalExn {
                            exn_said: enqueue.exn_said.clone(),
                        },
                    ))
                };
            }
        }
        let receipt = self
            .append(
                &mut tx,
                mailbox,
                envelope,
                MailboxSenderClass::from(enqueue.sender_class),
            )
            .await?;
        if receipt.disposition == EnqueueDisposition::Deduplicated {
            return Ok(receipt);
        }
        sqlx::query(
            "INSERT INTO selo.relay_external_replays \
                 (recipient, exn_said, first_envelope_said, first_seq_be, expires_at_be) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (recipient, exn_said) DO UPDATE SET \
                 first_envelope_said = EXCLUDED.first_envelope_said, \
                 first_seq_be = EXCLUDED.first_seq_be, \
                 expires_at_be = EXCLUDED.expires_at_be",
        )
        .bind(&recipient)
        .bind(&exn_said)
        .bind(envelope.envelope_said.to_qb64())
        .bind(u64_be(receipt.seq.value()).as_slice())
        .bind(u64_be(enqueue.replay_expires_at_unix_s).as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        commit_durable(tx).await?;
        Ok(receipt)
    }

    /// Forget every `exn` that may be forgotten at `evaluated_at_unix_s`, answering how many.
    async fn evict_external_replays(
        &self,
        evict: &EvictExpiredExternalReplays,
    ) -> Result<u64, PgWriteHalt<StoreFault>> {
        let mut tx = begin_read_committed(&self.pool)
            .await
            .map_err(pg_refused_before_commit)?;
        let gone = sqlx::query("DELETE FROM selo.relay_external_replays WHERE expires_at_be <= $1")
            .bind(u64_be(evict.evaluated_at_unix_s).as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?
            .rows_affected();
        if gone > 0 {
            commit_durable(tx).await?;
        }
        Ok(gone)
    }

    /// Queue `envelope` in `tx` as sent by a sender of `class`, unless its mailbox already
    /// queues it. `mailbox` is what the locked mailbox counts. Nothing is committed.
    async fn append(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        mailbox: MailboxCounts,
        envelope: &MailboxEnqueue,
        sender_class: MailboxSenderClass,
    ) -> Result<RelayEnqueueReceipt, PgWriteHalt<RelayEnqueueRefusal>> {
        let recipient = envelope.recipient_node.to_qb64();
        let envelope_said = envelope.envelope_said.to_qb64();
        let sender_aid = envelope.sender_aid.to_qb64();
        let class_code = encode_sender_class(sender_class);

        let existing_seq: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT seq_be FROM selo.relay_envelopes \
             WHERE recipient = $1 AND envelope_said = $2",
        )
        .bind(&recipient)
        .bind(&envelope_said)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        if let Some(seq_bytes) = existing_seq {
            let seq = parse_mailbox_seq(&seq_bytes).map_err(pg_refused_before_commit)?;
            return Ok(RelayEnqueueReceipt {
                seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }

        let sender_bytes = read_sender_held(tx, &recipient, class_code, &sender_aid)
            .await
            .map_err(pg_refused_before_commit)?;
        let held = SliceUsage {
            slice_bytes: mailbox.held(sender_class),
            sender_bytes,
        };
        let sealed_len = envelope.sealed_envelope.as_bytes().len();
        let charged = self
            .policy
            .charged(sender_class, held, sealed_len)
            .map_err(|quota| PgWriteHalt::Refused(RelayEnqueueRefusal::OverQuota(quota)))?;
        let Some(seq) = mailbox.next else {
            return Err(PgWriteHalt::Refused(
                RelayEnqueueRefusal::PositionsExhausted,
            ));
        };

        let item = envelope.queued_at(seq);
        let item_cbor = Cbor
            .serialize(&item)
            .map_err(PostgresSideTableFault::Record)
            .map_err(pg_refused_before_commit)?;
        let updated_counts = MailboxCounts {
            next: seq.next(),
            ..mailbox.holding(sender_class, charged.slice_bytes)
        };
        let write = PendingEnqueueWrite {
            recipient: &recipient,
            envelope_said: &envelope_said,
            class_code,
            sender_aid: &sender_aid,
            seq,
            sealed_len,
            item_cbor: &item_cbor,
            charged_sender_bytes: charged.sender_bytes,
            updated_counts,
        };
        persist_enqueue_write(tx, &write)
            .await
            .map_err(pg_refused_before_commit)?;
        Ok(RelayEnqueueReceipt {
            seq,
            disposition: EnqueueDisposition::Enqueued,
        })
    }

    async fn fetch(&self, fetch: &FetchEnvelopes) -> Result<MailboxBatch, PostgresSideTableFault> {
        let first = match fetch.fetch.after {
            MailboxCursor::Start => Some(MailboxSeq::FIRST),
            MailboxCursor::After(received) => received.next(),
        };
        let Some(first) = first else {
            return MailboxBatch::new(Vec::new()).map_err(PostgresSideTableFault::Batch);
        };
        let recipient = fetch.recipient.to_qb64();
        let first_bytes = u64_be(first.value());
        let limit = i64::from(fetch.fetch.limit.get());
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT item_cbor FROM selo.relay_envelopes \
             WHERE recipient = $1 AND seq_be >= $2 \
             ORDER BY seq_be ASC LIMIT $3",
        )
        .bind(&recipient)
        .bind(first_bytes.as_slice())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut carried: usize = 0;
        let mut items = Vec::with_capacity(rows.len());
        for raw in rows {
            let item: RelayQueuedItem = Cbor
                .deserialize(&raw)
                .map_err(PostgresSideTableFault::Record)?;
            let Some(next_total) = carried.checked_add(item.sealed_envelope.as_bytes().len())
            else {
                break;
            };
            if next_total > MAX_FRAME_BATCH_BYTES {
                break;
            }
            carried = next_total;
            items.push(item);
        }
        MailboxBatch::new(items).map_err(PostgresSideTableFault::Batch)
    }

    async fn acknowledge(
        &self,
        ack: &AckEnvelopes,
    ) -> Result<RelayAckReceipt, PgWriteHalt<StoreFault>> {
        let recipient = ack.recipient.to_qb64();
        let through_bytes = u64_be(ack.through.value());
        let receipt = RelayAckReceipt {
            acked_through: ack.through,
        };

        let mut tx = begin_read_committed(&self.pool)
            .await
            .map_err(pg_refused_before_commit)?;
        let counts = lock_mailbox(&mut tx, &recipient)
            .await
            .map_err(pg_refused_before_commit)?;

        let acked: Vec<AckedRow> = sqlx::query_as(
            "SELECT sender_class, sender_aid, sealed_len FROM selo.relay_envelopes \
             WHERE recipient = $1 AND seq_be <= $2 \
             ORDER BY seq_be ASC",
        )
        .bind(&recipient)
        .bind(through_bytes.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        if acked.is_empty() {
            return Ok(receipt);
        }

        let updated = refund_acknowledged_balances(&mut tx, &recipient, counts, &acked)
            .await
            .map_err(pg_refused_before_commit)?;

        sqlx::query("DELETE FROM selo.relay_envelopes WHERE recipient = $1 AND seq_be <= $2")
            .bind(&recipient)
            .bind(through_bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;

        sqlx::query(
            "UPDATE selo.relay_mailboxes \
             SET owner_bytes = $2, trusted_bytes = $3, open_bytes = $4 \
             WHERE recipient = $1",
        )
        .bind(&recipient)
        .bind(i64::from(updated.owner_bytes))
        .bind(i64::from(updated.trusted_bytes))
        .bind(i64::from(updated.open_bytes))
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;

        commit_durable(tx).await?;
        Ok(receipt)
    }
}

impl Service<EnqueueEnvelope, StoreFault> for PostgresRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, enqueue: EnqueueEnvelope) -> Outcome<EnqueueEnvelope, StoreFault> {
        let result = table.enqueue(&enqueue).await;
        settle_pg_write(enqueue, result)
    }
}

impl Service<EnqueueExternalEnvelope, StoreFault> for PostgresRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        table: Self,
        enqueue: EnqueueExternalEnvelope,
    ) -> Outcome<EnqueueExternalEnvelope, StoreFault> {
        let result = table.enqueue_external(&enqueue).await;
        settle_pg_write(enqueue, result)
    }
}

impl Service<FetchEnvelopes, StoreFault> for PostgresRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, fetch: FetchEnvelopes) -> Outcome<FetchEnvelopes, StoreFault> {
        let result = table.fetch(&fetch).await;
        settle_pg_read(fetch, result)
    }
}

impl Service<AckEnvelopes, StoreFault> for PostgresRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, ack: AckEnvelopes) -> Outcome<AckEnvelopes, StoreFault> {
        let result = table.acknowledge(&ack).await;
        settle_pg_write(ack, result)
    }
}

impl Service<EvictExpiredExternalReplays, StoreFault> for PostgresRelayQueue {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        table: Self,
        evict: EvictExpiredExternalReplays,
    ) -> Outcome<EvictExpiredExternalReplays, StoreFault> {
        let result = table.evict_external_replays(&evict).await;
        settle_pg_write(evict, result)
    }
}
