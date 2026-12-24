//! The laws of a relay queue: an envelope queues once in its device's mailbox, at a
//! position that only rises, within the budget of its sender's slice and the cap of its
//! sender, until the device acknowledges it.
//!
//! Every law runs on a queue built with [`relay_law_policy`]. Measured in sample envelopes,
//! it holds four in the owner slice, three in the trusted slice at no more than two a
//! sender, and three in the open slice at no more than one a sender.
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

use std::num::NonZeroU64;
use std::ops::RangeInclusive;

use selo_actors::{
    AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxQuotaPolicy, MailboxQuotaRefusal,
    MailboxSenderClass, RelayEnqueueRefusal, RelayQueue,
};
use selo_bombay::{
    EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxBatch, MailboxCursor, MailboxFetch,
    MailboxFetchLimit, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};

use crate::samples::{device, mailbox_envelope_from};
use crate::settlement::{ConformanceError, completed, rejected};

/// The owner slice of the queue every law runs on: four sample envelopes.
const OWNER_BYTES: u32 = 240_000;
/// The trusted slice of the queue every law runs on: three sample envelopes.
const TRUSTED_BYTES: u32 = 180_000;
/// What one trusted sender holds of that slice: two sample envelopes.
const TRUSTED_SENDER_CAP_BYTES: u32 = 120_000;
/// The open slice of the queue every law runs on: three sample envelopes.
const OPEN_BYTES: u32 = 180_000;
/// What one open sender holds of that slice: one sample envelope.
const OPEN_SENDER_CAP_BYTES: u32 = 60_000;

const PHONE: u8 = 1;
const LAPTOP: u8 = 2;

/// Who sends a law's envelope, and what it is to the mailbox's owner.
#[derive(Clone, Copy)]
struct Sender {
    controller: u8,
    class: MailboxSenderClass,
}

const fn sender(controller: u8, class: MailboxSenderClass) -> Sender {
    Sender { controller, class }
}

const OWNER: Sender = sender(90, MailboxSenderClass::OwnerController);
const FIRST_ORG: Sender = sender(91, MailboxSenderClass::TrustedAllowlisted);
const SECOND_ORG: Sender = sender(92, MailboxSenderClass::TrustedAllowlisted);
const FIRST_STRANGER: Sender = sender(93, MailboxSenderClass::OpenExternal);
const SECOND_STRANGER: Sender = sender(94, MailboxSenderClass::OpenExternal);
const THIRD_STRANGER: Sender = sender(95, MailboxSenderClass::OpenExternal);
const FOURTH_STRANGER: Sender = sender(96, MailboxSenderClass::OpenExternal);

const OWNER_SLICE_FULL: MailboxQuotaRefusal = MailboxQuotaRefusal::OwnerSliceFull {
    budget_bytes: OWNER_BYTES,
};
const TRUSTED_SLICE_FULL: MailboxQuotaRefusal = MailboxQuotaRefusal::TrustedSliceFull {
    budget_bytes: TRUSTED_BYTES,
};
const TRUSTED_SENDER_AT_ITS_CAP: MailboxQuotaRefusal =
    MailboxQuotaRefusal::TrustedSenderCapReached {
        cap_bytes: TRUSTED_SENDER_CAP_BYTES,
    };
const OPEN_SLICE_FULL: MailboxQuotaRefusal = MailboxQuotaRefusal::OpenSliceFull {
    budget_bytes: OPEN_BYTES,
};
const OPEN_SENDER_AT_ITS_CAP: MailboxQuotaRefusal = MailboxQuotaRefusal::OpenSenderCapReached {
    cap_bytes: OPEN_SENDER_CAP_BYTES,
};

/// The policy a queue must be built with for the laws of this module to hold on it.
#[must_use]
pub const fn relay_law_policy() -> MailboxQuotaPolicy {
    MailboxQuotaPolicy {
        owner_reserved_bytes: OWNER_BYTES,
        trusted_reserved_bytes: TRUSTED_BYTES,
        trusted_per_sender_cap_bytes: TRUSTED_SENDER_CAP_BYTES,
        open_external_bytes: OPEN_BYTES,
        open_per_sender_cap_bytes: OPEN_SENDER_CAP_BYTES,
    }
}

fn position(seq: u64) -> Result<MailboxSeq, ConformanceError> {
    NonZeroU64::new(seq)
        .map(MailboxSeq::new)
        .ok_or(ConformanceError::SamplePosition)
}

/// The enqueue of the envelope numbered `said`, sent by `from` to the device `recipient`.
fn sent(from: Sender, recipient: u8, said: u8) -> Result<EnqueueEnvelope, ConformanceError> {
    Ok(EnqueueEnvelope {
        envelope: mailbox_envelope_from(from.controller, recipient, said)?,
        sender_class: from.class,
    })
}

/// The item a fetch returns for `enqueue` once it is queued at the position `seq`.
fn queued_at(enqueue: &EnqueueEnvelope, seq: u64) -> Result<RelayQueuedItem, ConformanceError> {
    Ok(enqueue.envelope.queued_at(position(seq)?))
}

/// Ask for `enqueue` and require the answer `receipt`.
async fn enqueues<Store: RelayQueue>(
    store: &mut Store,
    enqueue: &EnqueueEnvelope,
    receipt: RelayEnqueueReceipt,
) -> Result<(), ConformanceError> {
    assert_eq!(completed(store, enqueue.clone()).await?, receipt);
    Ok(())
}

/// Ask for `enqueue` and require it to be newly queued at the position `seq`.
async fn queues<Store: RelayQueue>(
    store: &mut Store,
    enqueue: &EnqueueEnvelope,
    seq: u64,
) -> Result<(), ConformanceError> {
    let receipt = RelayEnqueueReceipt {
        seq: position(seq)?,
        disposition: EnqueueDisposition::Enqueued,
    };
    enqueues(store, enqueue, receipt).await
}

/// Ask for `enqueue` and require the mailbox to refuse it for `quota`, handing it back.
async fn refuses<Store: RelayQueue>(
    store: &mut Store,
    enqueue: &EnqueueEnvelope,
    quota: MailboxQuotaRefusal,
) -> Result<(), ConformanceError> {
    let refused = rejected(store, enqueue.clone()).await?;
    let RelayEnqueueRefusal::OverQuota(reason) = refused.reason else {
        return Err(ConformanceError::OtherRefusal {
            reason: format!("{:?}", refused.reason),
        });
    };
    assert_eq!(reason, quota);
    assert_eq!(&refused.operation, enqueue);
    Ok(())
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

/// Queue the envelopes numbered `saids`, sent by `from` to `recipient`, in that order from
/// the first position of an empty mailbox on, and give the items a fetch returns for them.
async fn queue_all<Store: RelayQueue>(
    store: &mut Store,
    from: Sender,
    recipient: u8,
    saids: RangeInclusive<u8>,
) -> Result<Vec<RelayQueuedItem>, ConformanceError> {
    let mut items = Vec::new();
    for (said, seq) in saids.zip(1_u64..) {
        let enqueue = sent(from, recipient, said)?;
        queues(store, &enqueue, seq).await?;
        items.push(queued_at(&enqueue, seq)?);
    }
    Ok(items)
}

/// Fill the phone's trusted slice: two envelopes of the first organization at the positions
/// `first` and the next, and one of the second organization after them.
async fn fill_the_trusted_slice<Store: RelayQueue>(
    store: &mut Store,
    first: u64,
) -> Result<(), ConformanceError> {
    for (said, seq) in (20_u8..=21).zip(first..) {
        queues(store, &sent(FIRST_ORG, PHONE, said)?, seq).await?;
    }
    let third = first
        .checked_add(2)
        .ok_or(ConformanceError::SamplePosition)?;
    queues(store, &sent(SECOND_ORG, PHONE, 22)?, third).await
}

/// Fill the phone's open slice: one envelope of each of three strangers, from the position
/// `first` on.
async fn fill_the_open_slice<Store: RelayQueue>(
    store: &mut Store,
    first: u64,
) -> Result<(), ConformanceError> {
    let strangers = [FIRST_STRANGER, SECOND_STRANGER, THIRD_STRANGER];
    for ((stranger, said), seq) in strangers.into_iter().zip(30_u8..).zip(first..) {
        queues(store, &sent(stranger, PHONE, said)?, seq).await?;
    }
    Ok(())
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
    let enqueue = sent(FIRST_STRANGER, PHONE, 10)?;

    queues(store, &enqueue, 1).await?;
    fetches(store, whole_mailbox(PHONE), vec![queued_at(&enqueue, 1)?]).await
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
    let after_ack = sent(OWNER, PHONE, 12)?;

    queue_all(store, OWNER, PHONE, 10..=11).await?;
    acknowledges(store, PHONE, 2).await?;
    queues(store, &after_ack, 3).await?;
    fetches(store, whole_mailbox(PHONE), vec![queued_at(&after_ack, 3)?]).await
}

/// Enqueueing an envelope the mailbox already queues keeps its position, queues no second
/// copy, and spends nothing of the slice's budget or of the sender's cap.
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
    let first = sent(FIRST_ORG, PHONE, 10)?;
    let second = sent(FIRST_ORG, PHONE, 11)?;
    let deduplicated = RelayEnqueueReceipt {
        seq: MailboxSeq::FIRST,
        disposition: EnqueueDisposition::Deduplicated,
    };

    queues(store, &first, 1).await?;
    enqueues(store, &first, deduplicated).await?;
    queues(store, &second, 2).await?;
    enqueues(store, &first, deduplicated).await?;
    fetches(
        store,
        whole_mailbox(PHONE),
        vec![queued_at(&first, 1)?, queued_at(&second, 2)?],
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
    let queued = queue_all(store, OWNER, PHONE, 10..=13).await?;
    refuses(store, &sent(OWNER, PHONE, 14)?, OWNER_SLICE_FULL).await?;

    queues(store, &sent(FIRST_STRANGER, PHONE, 14)?, 5).await?;
    fetches(store, whole_mailbox(PHONE), queued[..3].to_vec()).await
}

/// A full open slice refuses the next stranger, and neither a trusted sender nor the owner.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn full_open_slice_refuses_no_trusted_sender_and_not_the_owner<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    fill_the_open_slice(store, 1).await?;
    refuses(store, &sent(FOURTH_STRANGER, PHONE, 33)?, OPEN_SLICE_FULL).await?;

    queues(store, &sent(FIRST_ORG, PHONE, 20)?, 4).await?;
    queues(store, &sent(OWNER, PHONE, 10)?, 5).await
}

/// A trusted sender at its cap is refused while a second trusted sender still queues, and
/// the second is refused only by the slice itself.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn trusted_sender_at_its_cap_is_refused_while_another_still_queues<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    queue_all(store, FIRST_ORG, PHONE, 20..=21).await?;
    refuses(
        store,
        &sent(FIRST_ORG, PHONE, 23)?,
        TRUSTED_SENDER_AT_ITS_CAP,
    )
    .await?;

    queues(store, &sent(SECOND_ORG, PHONE, 22)?, 3).await?;
    refuses(store, &sent(SECOND_ORG, PHONE, 24)?, TRUSTED_SLICE_FULL).await
}

/// An open sender at its cap is refused while a second open sender still queues.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn open_sender_at_its_cap_is_refused_while_another_still_queues<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    queues(store, &sent(FIRST_STRANGER, PHONE, 30)?, 1).await?;
    refuses(
        store,
        &sent(FIRST_STRANGER, PHONE, 31)?,
        OPEN_SENDER_AT_ITS_CAP,
    )
    .await?;

    queues(store, &sent(SECOND_STRANGER, PHONE, 31)?, 2).await
}

/// The owner fills its own slice while the trusted and the open slice are both full.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn owner_slice_stays_open_when_the_trusted_and_open_slices_are_full<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    fill_the_trusted_slice(store, 1).await?;
    fill_the_open_slice(store, 4).await?;
    refuses(store, &sent(SECOND_ORG, PHONE, 24)?, TRUSTED_SLICE_FULL).await?;
    refuses(store, &sent(FOURTH_STRANGER, PHONE, 33)?, OPEN_SLICE_FULL).await?;

    for (said, seq) in (10_u8..=13).zip(7_u64..) {
        queues(store, &sent(OWNER, PHONE, said)?, seq).await?;
    }
    refuses(store, &sent(OWNER, PHONE, 14)?, OWNER_SLICE_FULL).await
}

/// An acknowledgement gives an envelope's bytes back to its slice and to its sender, and to
/// no other sender.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn acknowledgement_returns_bytes_to_the_slice_and_to_the_sender<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    fill_the_trusted_slice(store, 1).await?;

    // The first organization's first envelope goes: the slice has room for one, and the
    // organization is one under its cap.
    acknowledges(store, PHONE, 1).await?;
    queues(store, &sent(SECOND_ORG, PHONE, 24)?, 4).await?;
    refuses(store, &sent(FIRST_ORG, PHONE, 23)?, TRUSTED_SLICE_FULL).await?;

    // Its second goes as well: it holds nothing, and the second organization still holds
    // its two.
    acknowledges(store, PHONE, 2).await?;
    queues(store, &sent(FIRST_ORG, PHONE, 23)?, 5).await?;
    refuses(
        store,
        &sent(SECOND_ORG, PHONE, 25)?,
        TRUSTED_SENDER_AT_ITS_CAP,
    )
    .await
}

/// One acknowledgement that deletes several envelopes of one sender gives the bytes of all
/// of them back to that sender.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn one_acknowledgement_gives_back_all_that_a_sender_queued<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    queue_all(store, FIRST_ORG, PHONE, 20..=21).await?;
    acknowledges(store, PHONE, 2).await?;

    queues(store, &sent(FIRST_ORG, PHONE, 23)?, 3).await?;
    queues(store, &sent(FIRST_ORG, PHONE, 24)?, 4).await?;
    refuses(
        store,
        &sent(FIRST_ORG, PHONE, 25)?,
        TRUSTED_SENDER_AT_ITS_CAP,
    )
    .await
}

/// What a sender holds is counted apart for each class it sends as, and an acknowledgement
/// gives bytes back to the class they were charged as.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn sender_is_counted_apart_in_each_class_it_sends_as<Store: RelayQueue>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let as_stranger = sender(FIRST_ORG.controller, MailboxSenderClass::OpenExternal);

    queues(store, &sent(as_stranger, PHONE, 30)?, 1).await?;
    queues(store, &sent(FIRST_ORG, PHONE, 20)?, 2).await?;
    queues(store, &sent(FIRST_ORG, PHONE, 21)?, 3).await?;
    refuses(
        store,
        &sent(as_stranger, PHONE, 31)?,
        OPEN_SENDER_AT_ITS_CAP,
    )
    .await?;
    refuses(
        store,
        &sent(FIRST_ORG, PHONE, 23)?,
        TRUSTED_SENDER_AT_ITS_CAP,
    )
    .await?;

    acknowledges(store, PHONE, 1).await?;
    queues(store, &sent(as_stranger, PHONE, 31)?, 4).await?;
    refuses(
        store,
        &sent(FIRST_ORG, PHONE, 23)?,
        TRUSTED_SENDER_AT_ITS_CAP,
    )
    .await
}

/// Acknowledged envelopes are gone, the later ones stay, and the sender has the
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
    let newcomer = sent(FIRST_ORG, PHONE, 22)?;

    let queued = queue_all(store, FIRST_ORG, PHONE, 20..=21).await?;
    acknowledges(store, PHONE, 1).await?;
    fetches(store, whole_mailbox(PHONE), queued[1..].to_vec()).await?;

    queues(store, &newcomer, 3).await?;
    let mut remaining = queued[1..].to_vec();
    remaining.push(queued_at(&newcomer, 3)?);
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

    let queued = queue_all(store, OWNER, PHONE, 10..=12).await?;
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
    let enqueue = sent(FIRST_STRANGER, PHONE, 30)?;

    queues(store, &enqueue, 1).await?;
    acknowledges(store, PHONE, 1).await?;
    queues(store, &enqueue, 2).await?;
    fetches(store, whole_mailbox(PHONE), vec![queued_at(&enqueue, 2)?]).await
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
    let queued = queue_all(store, OWNER, PHONE, 10..=13).await?;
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
    let queued = queue_all(store, OWNER, PHONE, 10..=13).await?;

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
/// budgets, what a sender holds of them, or their acknowledgements.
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
    let phones = queue_all(store, OWNER, PHONE, 10..=13).await?;
    queues(store, &sent(FIRST_STRANGER, PHONE, 30)?, 5).await?;
    refuses(store, &sent(OWNER, PHONE, 14)?, OWNER_SLICE_FULL).await?;

    queue_all(store, OWNER, LAPTOP, 10..=13).await?;
    queues(store, &sent(FIRST_STRANGER, LAPTOP, 30)?, 5).await?;

    acknowledges(store, LAPTOP, 5).await?;
    fetches(store, whole_mailbox(LAPTOP), Vec::new()).await?;
    fetches(store, whole_mailbox(PHONE), phones[..3].to_vec()).await
}
