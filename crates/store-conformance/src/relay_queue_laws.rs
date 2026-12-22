//! The laws of a relay queue: an envelope queues once in its device's mailbox, at a
//! position that only rises, within the budget of its slice, until the device
//! acknowledges it.
//!
//! Every law runs on a queue built with [`relay_law_budgets`], which holds two sample
//! envelopes in the owner slice and four in the external slice.
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

use std::num::NonZeroU64;

use selo_actors::{
    AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxBudgets, MailboxSlice,
    RelayEnqueueRefusal, RelayQueue,
};
use selo_bombay::{
    EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxBatch, MailboxCursor, MailboxEnqueue,
    MailboxFetch, MailboxFetchLimit, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt,
    RelayQueuedItem,
};

use crate::samples::{device, mailbox_envelope};
use crate::settlement::{ConformanceError, completed, rejected};

/// The owner slice of the queue every law runs on: two sample envelopes.
const OWNER_BYTES: u64 = 120_000;
/// The external slice of the queue every law runs on: four sample envelopes.
const EXTERNAL_BYTES: u64 = 240_000;

const PHONE: u8 = 1;
const LAPTOP: u8 = 2;

/// The budgets a queue must be built with for the laws of this module to hold on it.
#[must_use]
pub const fn relay_law_budgets() -> MailboxBudgets {
    MailboxBudgets {
        owner_bytes: OWNER_BYTES,
        external_bytes: EXTERNAL_BYTES,
    }
}

fn position(seq: u64) -> Result<MailboxSeq, ConformanceError> {
    NonZeroU64::new(seq)
        .map(MailboxSeq::new)
        .ok_or(ConformanceError::SamplePosition)
}

fn other_refusal(reason: &impl std::fmt::Debug) -> ConformanceError {
    ConformanceError::OtherRefusal {
        reason: format!("{reason:?}"),
    }
}

/// Enqueue `envelope` on `slice` and require it to take the position `seq` as `disposition`.
async fn enqueues<Store: RelayQueue>(
    store: &mut Store,
    envelope: &MailboxEnqueue,
    slice: MailboxSlice,
    receipt: RelayEnqueueReceipt,
) -> Result<(), ConformanceError> {
    let asked = EnqueueEnvelope {
        envelope: envelope.clone(),
        slice,
    };
    assert_eq!(completed(store, asked).await?, receipt);
    Ok(())
}

/// Enqueue `envelope` on `slice` and require it to be newly queued at the position `seq`.
async fn queues<Store: RelayQueue>(
    store: &mut Store,
    envelope: &MailboxEnqueue,
    slice: MailboxSlice,
    seq: u64,
) -> Result<(), ConformanceError> {
    let receipt = RelayEnqueueReceipt {
        seq: position(seq)?,
        disposition: EnqueueDisposition::Enqueued,
    };
    enqueues(store, envelope, slice, receipt).await
}

/// Which part of one device's mailbox a fetch reads.
struct FetchWindow {
    recipient: u8,
    after: MailboxCursor,
    limit: u16,
}

/// Everything queued for `recipient`, as far as one reply holds.
const fn whole_mailbox(recipient: u8) -> FetchWindow {
    FetchWindow {
        recipient,
        after: MailboxCursor::Start,
        limit: MAX_MAILBOX_FETCH_ITEMS,
    }
}

/// Fetch `window` and require exactly `items`, in that order.
async fn fetches<Store: RelayQueue>(
    store: &mut Store,
    window: FetchWindow,
    items: Vec<RelayQueuedItem>,
) -> Result<(), ConformanceError> {
    let asked = FetchEnvelopes {
        recipient: device(window.recipient)?,
        fetch: MailboxFetch {
            after: window.after,
            limit: MailboxFetchLimit::new(window.limit)?,
        },
    };
    assert_eq!(completed(store, asked).await?, MailboxBatch::new(items)?);
    Ok(())
}

/// Acknowledge `recipient`'s mailbox through the position `seq`.
async fn acknowledges<Store: RelayQueue>(
    store: &mut Store,
    recipient: u8,
    seq: u64,
) -> Result<(), ConformanceError> {
    let through = position(seq)?;
    let asked = AckEnvelopes {
        recipient: device(recipient)?,
        through,
    };
    assert_eq!(
        completed(store, asked).await?,
        RelayAckReceipt {
            acked_through: through
        }
    );
    Ok(())
}

/// The envelopes numbered `saids`, sealed to `recipient`, queued on `slice` in that order
/// from the position `first` on, and the items a fetch returns for them.
async fn queue_all<Store: RelayQueue>(
    store: &mut Store,
    recipient: u8,
    slice: MailboxSlice,
    saids: std::ops::RangeInclusive<u8>,
) -> Result<Vec<RelayQueuedItem>, ConformanceError> {
    let mut items = Vec::new();
    for (said, seq) in saids.zip(1_u64..) {
        let envelope = mailbox_envelope(recipient, said)?;
        queues(store, &envelope, slice, seq).await?;
        items.push(envelope.queued_at(position(seq)?));
    }
    Ok(items)
}

/// A queued envelope is fetched whole, at the first position of its device's mailbox.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn queued_envelope_is_fetched_whole_at_the_first_position<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let envelope = mailbox_envelope(PHONE, 10)?;

    queues(store, &envelope, MailboxSlice::External, 1).await?;
    fetches(
        store,
        whole_mailbox(PHONE),
        vec![envelope.queued_at(MailboxSeq::FIRST)],
    )
    .await
}

/// Positions rise by one, and a position freed by an acknowledgement is never given again.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn positions_rise_and_are_never_given_twice<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let after_ack = mailbox_envelope(PHONE, 12)?;

    queue_all(store, PHONE, MailboxSlice::External, 10..=11).await?;
    acknowledges(store, PHONE, 2).await?;
    queues(store, &after_ack, MailboxSlice::External, 3).await?;
    fetches(
        store,
        whole_mailbox(PHONE),
        vec![after_ack.queued_at(position(3)?)],
    )
    .await
}

/// Enqueueing an envelope the mailbox already queues keeps its position, queues no second
/// copy, and spends none of the slice's budget.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_envelope_keeps_its_position_and_spends_no_budget<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let first = mailbox_envelope(PHONE, 10)?;
    let second = mailbox_envelope(PHONE, 11)?;
    let deduplicated = RelayEnqueueReceipt {
        seq: MailboxSeq::FIRST,
        disposition: EnqueueDisposition::Deduplicated,
    };

    queues(store, &first, MailboxSlice::Owner, 1).await?;
    enqueues(store, &first, MailboxSlice::Owner, deduplicated).await?;
    queues(store, &second, MailboxSlice::Owner, 2).await?;
    enqueues(store, &first, MailboxSlice::Owner, deduplicated).await?;
    fetches(
        store,
        whole_mailbox(PHONE),
        vec![
            first.queued_at(MailboxSeq::FIRST),
            second.queued_at(position(2)?),
        ],
    )
    .await
}

/// The owner slice holds exactly its budget: the envelope past it is refused and handed
/// back, and takes no position.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn owner_slice_holds_its_budget_and_no_more<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let past_budget = EnqueueEnvelope {
        envelope: mailbox_envelope(PHONE, 12)?,
        slice: MailboxSlice::Owner,
    };

    let queued = queue_all(store, PHONE, MailboxSlice::Owner, 10..=11).await?;
    let refused = rejected(store, past_budget.clone()).await?;
    let RelayEnqueueRefusal::OwnerSliceFull { budget_bytes } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(budget_bytes, OWNER_BYTES);
    assert_eq!(refused.operation, past_budget);

    queues(store, &past_budget.envelope, MailboxSlice::External, 3).await?;
    fetches(
        store,
        FetchWindow {
            limit: 2,
            ..whole_mailbox(PHONE)
        },
        queued,
    )
    .await
}

/// The external slice holds exactly its budget, and filling it leaves the owner slice
/// open.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn external_slice_holds_its_budget_and_leaves_the_owner_slice_open<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let past_budget = EnqueueEnvelope {
        envelope: mailbox_envelope(PHONE, 14)?,
        slice: MailboxSlice::External,
    };

    queue_all(store, PHONE, MailboxSlice::External, 10..=13).await?;
    let refused = rejected(store, past_budget.clone()).await?;
    let RelayEnqueueRefusal::ExternalSliceFull { budget_bytes } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(budget_bytes, EXTERNAL_BYTES);
    assert_eq!(refused.operation, past_budget);

    queues(store, &past_budget.envelope, MailboxSlice::Owner, 5).await?;
    queues(store, &mailbox_envelope(PHONE, 15)?, MailboxSlice::Owner, 6).await
}

/// Acknowledged envelopes are gone, the later ones stay, and the slice has the
/// acknowledged bytes back.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn acknowledged_envelopes_are_gone_and_return_their_budget<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let newcomer = mailbox_envelope(PHONE, 12)?;

    let queued = queue_all(store, PHONE, MailboxSlice::Owner, 10..=11).await?;
    acknowledges(store, PHONE, 1).await?;
    fetches(store, whole_mailbox(PHONE), queued[1..].to_vec()).await?;

    queues(store, &newcomer, MailboxSlice::Owner, 3).await?;
    let mut remaining = queued[1..].to_vec();
    remaining.push(newcomer.queued_at(position(3)?));
    fetches(store, whole_mailbox(PHONE), remaining).await
}

/// Acknowledging again, or acknowledging an empty mailbox, deletes nothing more.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_acknowledgement_deletes_nothing_more<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    acknowledges(store, LAPTOP, 7).await?;

    let queued = queue_all(store, PHONE, MailboxSlice::External, 10..=12).await?;
    acknowledges(store, PHONE, 2).await?;
    acknowledges(store, PHONE, 2).await?;
    acknowledges(store, PHONE, 1).await?;
    fetches(store, whole_mailbox(PHONE), queued[2..].to_vec()).await
}

/// An acknowledged envelope that is sent again queues anew, at a fresh position: the
/// mailbox remembers only what it still queues.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn acknowledged_envelope_queues_anew_when_sent_again<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let envelope = mailbox_envelope(PHONE, 10)?;

    queues(store, &envelope, MailboxSlice::External, 1).await?;
    acknowledges(store, PHONE, 1).await?;
    queues(store, &envelope, MailboxSlice::External, 2).await?;
    fetches(
        store,
        whole_mailbox(PHONE),
        vec![envelope.queued_at(position(2)?)],
    )
    .await
}

/// A fetch reads after its cursor, in ascending position order, and no more than its
/// limit.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn fetch_pages_after_its_cursor_in_ascending_position_order<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let queued = queue_all(store, PHONE, MailboxSlice::External, 10..=13).await?;
    let page = |after, limit| FetchWindow {
        recipient: PHONE,
        after,
        limit,
    };

    fetches(store, page(MailboxCursor::Start, 2), queued[..2].to_vec()).await?;
    fetches(
        store,
        page(MailboxCursor::After(position(2)?), 1),
        queued[2..3].to_vec(),
    )
    .await?;
    fetches(
        store,
        page(MailboxCursor::After(position(3)?), MAX_MAILBOX_FETCH_ITEMS),
        queued[3..].to_vec(),
    )
    .await?;
    fetches(
        store,
        page(MailboxCursor::After(position(4)?), MAX_MAILBOX_FETCH_ITEMS),
        Vec::new(),
    )
    .await
}

/// A fetch holds no more envelopes than one reply carries, and the next fetch continues
/// after the last one it held.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn fetch_holds_no_more_than_one_reply_carries<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let queued = queue_all(store, PHONE, MailboxSlice::External, 10..=13).await?;

    fetches(store, whole_mailbox(PHONE), queued[..3].to_vec()).await?;
    fetches(
        store,
        FetchWindow {
            after: MailboxCursor::After(position(3)?),
            ..whole_mailbox(PHONE)
        },
        queued[3..].to_vec(),
    )
    .await
}

/// Two devices' mailboxes share nothing: not their positions, their envelopes, their
/// budgets or their acknowledgements.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn mailboxes_of_two_devices_share_nothing<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let phones = queue_all(store, PHONE, MailboxSlice::Owner, 10..=11).await?;
    let laptops = queue_all(store, LAPTOP, MailboxSlice::Owner, 10..=11).await?;

    acknowledges(store, LAPTOP, 2).await?;
    fetches(store, whole_mailbox(LAPTOP), Vec::new()).await?;
    fetches(store, whole_mailbox(PHONE), phones).await?;
    assert_eq!(laptops.len(), 2);
    Ok(())
}
