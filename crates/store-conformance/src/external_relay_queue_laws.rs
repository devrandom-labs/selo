//! The external-sender (`exn`) anti-replay and eviction laws of a relay queue.
//!
//! An envelope delivered over Plane B carries a signed `exn` whose SAID is remembered per
//! recipient device independently of envelope acknowledgement until `replay_expires_at_unix_s`:
//! retrying the same `(recipient, exn_said, envelope_said)` deduplicates idempotently even
//! after the device has acknowledged the envelope, while presenting a distinct ciphertext under
//! the same `(recipient, exn_said)` is refused with zero quota charged.
//!
//! Every law runs on a queue built with [`crate::relay_law_policy`].

use std::num::NonZeroU64;

use bombay::actors::external::Service;
use selo_actors::{
    AckEnvelopes, EnqueueExternalEnvelope, EvictExpiredExternalReplays, ExternalSenderClass,
    FetchEnvelopes, RelayEnqueueRefusal, RelayQueue, StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxBatch, MailboxCursor, MailboxFetch,
    MailboxFetchLimit, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};

use crate::samples::{device, event_said, mailbox_envelope_from};
use crate::settlement::{ConformanceError, completed, rejected};

const PHONE: u8 = 1;
const FIRST_EXTERNAL_SENDER: u8 = 93;
const SECOND_EXTERNAL_SENDER: u8 = 94;
const THIRD_EXTERNAL_SENDER: u8 = 95;
const START: u64 = 1_700_000_000;

fn position(seq: u64) -> Result<MailboxSeq, ConformanceError> {
    NonZeroU64::new(seq)
        .map(MailboxSeq::new)
        .ok_or(ConformanceError::SamplePosition)
}

fn external_enqueue(
    sender_tag: u8,
    envelope_tag: u8,
    exn_tag: u8,
    evaluated_at_unix_s: u64,
    replay_expires_at_unix_s: u64,
) -> Result<EnqueueExternalEnvelope, ConformanceError> {
    Ok(EnqueueExternalEnvelope {
        envelope: mailbox_envelope_from(sender_tag, PHONE, envelope_tag)?,
        sender_class: ExternalSenderClass::OpenExternal,
        exn_said: event_said(exn_tag)?,
        evaluated_at_unix_s,
        replay_expires_at_unix_s,
    })
}

async fn fetch_all<Store: RelayQueue>(store: &mut Store) -> Result<MailboxBatch, ConformanceError> {
    completed(
        store,
        FetchEnvelopes {
            recipient: device(PHONE)?,
            fetch: MailboxFetch {
                after: MailboxCursor::Start,
                limit: MailboxFetchLimit::new(MAX_MAILBOX_FETCH_ITEMS)?,
            },
        },
    )
    .await
}

async fn ack_through<Store: RelayQueue>(
    store: &mut Store,
    seq: u64,
) -> Result<(), ConformanceError> {
    let through = position(seq)?;
    let acked = completed(
        store,
        AckEnvelopes {
            recipient: device(PHONE)?,
            through,
        },
    )
    .await?;
    assert_eq!(
        acked,
        RelayAckReceipt {
            acked_through: through,
        }
    );
    Ok(())
}

async fn refuses_replayed_exn<Store: RelayQueue>(
    store: &mut Store,
    attempt: EnqueueExternalEnvelope,
) -> Result<(), ConformanceError> {
    let expected_exn = attempt.exn_said.clone();
    let refused = rejected(store, attempt.clone()).await?;
    let RelayEnqueueRefusal::ReplayedExternalExn { exn_said } = refused.reason else {
        return Err(ConformanceError::OtherRefusal {
            reason: format!("{:?}", refused.reason),
        });
    };
    assert_eq!(exn_said, expected_exn);
    assert_eq!(refused.operation, attempt);
    Ok(())
}

/// Law 1: Retrying the exact same `(recipient, exn_said, envelope_said)` deduplicates at the
/// original `MailboxSeq` both while queued and after `AckEnvelopes` deletes the envelope,
/// re-queueing zero envelopes after acknowledgement.
///
/// # Errors
/// Returns [`ConformanceError`] if any queue operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the disposition, sequence number, or fetched mailbox batch differs.
pub async fn same_external_envelope_retry_deduplicates_before_and_after_ack<Store>(
    store: &mut Store,
) -> Result<(), ConformanceError>
where
    Store: RelayQueue + Service<EvictExpiredExternalReplays, StoreFault>,
{
    let first = external_enqueue(FIRST_EXTERNAL_SENDER, 10, 10, START, START + 120)?;
    let expected_item: RelayQueuedItem = first.envelope.queued_at(MailboxSeq::FIRST);

    let enqueued = completed(store, first.clone()).await?;
    assert_eq!(
        enqueued,
        RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Enqueued,
        }
    );

    let retried_while_queued = completed(
        store,
        EnqueueExternalEnvelope {
            evaluated_at_unix_s: START + 1,
            ..first.clone()
        },
    )
    .await?;
    assert_eq!(
        retried_while_queued,
        RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Deduplicated,
        }
    );
    assert_eq!(
        fetch_all(store).await?,
        MailboxBatch::new(vec![expected_item])?
    );

    ack_through(store, 1).await?;
    assert_eq!(fetch_all(store).await?, MailboxBatch::new(Vec::new())?);

    let retried_after_ack = completed(
        store,
        EnqueueExternalEnvelope {
            evaluated_at_unix_s: START + 10,
            ..first
        },
    )
    .await?;
    assert_eq!(
        retried_after_ack,
        RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Deduplicated,
        }
    );
    assert_eq!(fetch_all(store).await?, MailboxBatch::new(Vec::new())?);
    Ok(())
}

/// Law 2: Presenting a distinct ciphertext (`envelope_said_2 != envelope_said_1`) under an
/// unexpired `(recipient, exn_said)` is refused with
/// [`RelayEnqueueRefusal::ReplayedExternalExn`] both before and after `AckEnvelopes`, charging
/// zero `OpenExternal` quota to the sender or slice.
///
/// # Errors
/// Returns [`ConformanceError`] if any queue operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if a replayed `exn_said` is accepted or consumes sender quota.
pub async fn distinct_ciphertext_replaying_exn_said_refuses_across_ack_with_zero_quota_charge<
    Store,
>(
    store: &mut Store,
) -> Result<(), ConformanceError>
where
    Store: RelayQueue + Service<EvictExpiredExternalReplays, StoreFault>,
{
    let original = external_enqueue(FIRST_EXTERNAL_SENDER, 10, 10, START, START + 120)?;
    assert_eq!(
        completed(store, original).await?,
        RelayEnqueueReceipt {
            seq: position(1)?,
            disposition: EnqueueDisposition::Enqueued,
        }
    );

    // Before ACK: second sender (`open_per_sender_cap_bytes` holds exactly 1 sample envelope)
    // replays `exn_said = 10` with distinct `envelope = 11` -> refused with zero quota charged.
    refuses_replayed_exn(
        store,
        external_enqueue(SECOND_EXTERNAL_SENDER, 11, 10, START + 1, START + 120)?,
    )
    .await?;
    assert_eq!(
        completed(
            store,
            external_enqueue(SECOND_EXTERNAL_SENDER, 11, 11, START + 1, START + 120)?,
        )
        .await?,
        RelayEnqueueReceipt {
            seq: position(2)?,
            disposition: EnqueueDisposition::Enqueued,
        }
    );

    ack_through(store, 2).await?;

    // After ACK: `exn_said = 10` tombstone survives mailbox deletion and still refuses replay
    // with zero quota charged to `FIRST_EXTERNAL_SENDER`.
    refuses_replayed_exn(
        store,
        external_enqueue(FIRST_EXTERNAL_SENDER, 12, 10, START + 5, START + 120)?,
    )
    .await?;
    assert_eq!(
        completed(
            store,
            external_enqueue(FIRST_EXTERNAL_SENDER, 12, 12, START + 5, START + 120)?,
        )
        .await?,
        RelayEnqueueReceipt {
            seq: position(3)?,
            disposition: EnqueueDisposition::Enqueued,
        }
    );
    Ok(())
}

/// Law 3: [`EvictExpiredExternalReplays`] returns the exact count of expired tombstones swept,
/// forgets expired `exn_said` entries so their slot is freed, and preserves unexpired replay
/// tombstones.
///
/// # Errors
/// Returns [`ConformanceError`] if any queue operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the eviction count or post-sweep replay behavior differs.
pub async fn evict_expired_external_replays_returns_exact_count_and_frees_only_expired_tombstones<
    Store,
>(
    store: &mut Store,
) -> Result<(), ConformanceError>
where
    Store: RelayQueue + Service<EvictExpiredExternalReplays, StoreFault>,
{
    let short_a = external_enqueue(FIRST_EXTERNAL_SENDER, 20, 20, START, START + 30)?;
    let short_b = external_enqueue(SECOND_EXTERNAL_SENDER, 21, 21, START, START + 30)?;
    let long_c = external_enqueue(THIRD_EXTERNAL_SENDER, 22, 22, START, START + 120)?;

    for (expected_seq, item) in [(1_u64, short_a), (2_u64, short_b), (3_u64, long_c)] {
        assert_eq!(
            completed(store, item).await?,
            RelayEnqueueReceipt {
                seq: position(expected_seq)?,
                disposition: EnqueueDisposition::Enqueued,
            }
        );
    }
    ack_through(store, 3).await?;

    assert_eq!(
        completed(
            store,
            EvictExpiredExternalReplays {
                evaluated_at_unix_s: START + 29,
            },
        )
        .await?,
        0
    );
    assert_eq!(
        completed(
            store,
            EvictExpiredExternalReplays {
                evaluated_at_unix_s: START + 30,
            },
        )
        .await?,
        2
    );
    assert_eq!(
        completed(
            store,
            EvictExpiredExternalReplays {
                evaluated_at_unix_s: START + 30,
            },
        )
        .await?,
        0
    );

    // Expired `exn_said = 20` was forgotten and accepts a fresh envelope at `seq = 4`,
    // whereas unexpired `exn_said = 22` (`START + 120`) still rejects replay!
    assert_eq!(
        completed(
            store,
            external_enqueue(FIRST_EXTERNAL_SENDER, 25, 20, START + 31, START + 90)?,
        )
        .await?,
        RelayEnqueueReceipt {
            seq: position(4)?,
            disposition: EnqueueDisposition::Enqueued,
        }
    );
    refuses_replayed_exn(
        store,
        external_enqueue(THIRD_EXTERNAL_SENDER, 26, 22, START + 31, START + 150)?,
    )
    .await
}
