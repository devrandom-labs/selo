//! The durable relay queue, held to the relay-queue laws on a database on disk, and what
//! only a durable backend can show: mailboxes that outlive the process that filled them, a
//! stored record that no longer reads, and enqueues that race for one mailbox.

mod on_disk;

use std::error::Error;
use std::num::NonZeroU64;
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use on_disk::{Folder, OnDisk};
use selo_actors::{
    AckEnvelopes, CborFault, EnqueueEnvelope, FetchEnvelopes, MailboxBudgets, MailboxSlice,
    RelayEnqueueRefusal, StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxCursor, MailboxFetch, MailboxFetchLimit,
    MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt,
};
use selo_node::{FjallRelayQueue, SideTableFault};
use selo_store_conformance::{
    ConformanceError, completed, device, mailbox_envelope, rejected, relay_law_budgets,
};
use tokio::sync::Barrier;

type TestOutcome = Result<(), Box<dyn Error>>;

/// The bytes of one sample sealed envelope.
const ENVELOPE_BYTES: u64 = 60_000;

const PHONE: u8 = 1;

async fn fresh_relay() -> Result<OnDisk<FjallRelayQueue>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.relay(relay_law_budgets()),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_relay;

    selo_store_conformance::relay_queue_laws!(fresh_relay());
}

/// A mailbox that holds two sample envelopes for its owner and one for everyone else.
const fn two_and_one() -> MailboxBudgets {
    MailboxBudgets {
        owner_bytes: 2 * ENVELOPE_BYTES,
        external_bytes: ENVELOPE_BYTES,
    }
}

fn position(seq: u64) -> Result<MailboxSeq, Box<dyn Error>> {
    Ok(MailboxSeq::new(
        NonZeroU64::new(seq).ok_or("zero is not a position")?,
    ))
}

fn enqueue(said: u8, slice: MailboxSlice) -> Result<EnqueueEnvelope, ConformanceError> {
    Ok(EnqueueEnvelope {
        envelope: mailbox_envelope(PHONE, said)?,
        slice,
    })
}

fn queued(seq: u64) -> Result<RelayEnqueueReceipt, Box<dyn Error>> {
    Ok(RelayEnqueueReceipt {
        seq: position(seq)?,
        disposition: EnqueueDisposition::Enqueued,
    })
}

fn whole_mailbox() -> Result<FetchEnvelopes, Box<dyn Error>> {
    Ok(FetchEnvelopes {
        recipient: device(PHONE)?,
        fetch: MailboxFetch {
            after: MailboxCursor::Start,
            limit: MailboxFetchLimit::new(MAX_MAILBOX_FETCH_ITEMS)?,
        },
    })
}

/// The side-table fault a store fault was reported for.
fn side_table_fault(fault: &StoreFault) -> Result<&SideTableFault, Box<dyn Error>> {
    fault
        .source()
        .and_then(|cause| cause.downcast_ref::<SideTableFault>())
        .ok_or_else(|| format!("the store failed with another fault: {fault:?}").into())
}

#[tokio::test]
async fn mailbox_keeps_its_envelopes_positions_and_budgets_when_the_tables_reopen() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.relay(two_and_one());
    let (first, second, third) = (
        enqueue(10, MailboxSlice::Owner)?,
        enqueue(11, MailboxSlice::Owner)?,
        enqueue(12, MailboxSlice::External)?,
    );
    completed(&mut store, first).await?;
    completed(&mut store, second.clone()).await?;
    completed(&mut store, third.clone()).await?;
    let acknowledged = completed(
        &mut store,
        AckEnvelopes {
            recipient: device(PHONE)?,
            through: position(1)?,
        },
    )
    .await?;
    drop(store);
    drop(tables);

    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_and_one());
    let held = completed(&mut store, whole_mailbox()?).await?;
    let replayed = completed(&mut store, second.clone()).await?;
    let fourth = completed(&mut store, enqueue(13, MailboxSlice::Owner)?).await?;
    let past_the_owner_slice = rejected(&mut store, enqueue(14, MailboxSlice::Owner)?).await?;
    let past_the_external_slice =
        rejected(&mut store, enqueue(15, MailboxSlice::External)?).await?;

    assert_eq!(
        acknowledged,
        RelayAckReceipt {
            acked_through: position(1)?
        }
    );
    assert_eq!(
        held.items(),
        [
            second.envelope.queued_at(position(2)?),
            third.envelope.queued_at(position(3)?)
        ]
    );
    assert_eq!(
        replayed,
        RelayEnqueueReceipt {
            seq: position(2)?,
            disposition: EnqueueDisposition::Deduplicated,
        }
    );
    assert_eq!(fourth, queued(4)?);
    assert!(
        matches!(
            &past_the_owner_slice.reason,
            RelayEnqueueRefusal::OwnerSliceFull { budget_bytes } if *budget_bytes == 120_000
        ),
        "the owner slice refused with {:?}",
        past_the_owner_slice.reason
    );
    assert!(
        matches!(
            &past_the_external_slice.reason,
            RelayEnqueueRefusal::ExternalSliceFull { budget_bytes } if *budget_bytes == 60_000
        ),
        "the external slice refused with {:?}",
        past_the_external_slice.reason
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn mailbox_past_its_255th_position_still_fetches_in_ascending_order() -> TestOutcome {
    const ALREADY_READ: u64 = 254;
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.relay(two_and_one());
    let (resent, last) = (
        enqueue(10, MailboxSlice::Owner)?,
        enqueue(11, MailboxSlice::Owner)?,
    );
    for read in 1..=ALREADY_READ {
        completed(&mut store, resent.clone()).await?;
        completed(
            &mut store,
            AckEnvelopes {
                recipient: device(PHONE)?,
                through: position(read)?,
            },
        )
        .await?;
    }

    let at_255 = completed(&mut store, resent.clone()).await?;
    let at_256 = completed(&mut store, last.clone()).await?;
    let held = completed(&mut store, whole_mailbox()?).await?;

    assert_eq!(at_255, queued(255)?);
    assert_eq!(at_256, queued(256)?);
    assert_eq!(
        held.items(),
        [
            resent.envelope.queued_at(position(255)?),
            last.envelope.queued_at(position(256)?)
        ]
    );
    drop(store);
    drop(tables);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn record_that_no_longer_reads_refuses_the_fetch_and_the_acknowledgement_over_it()
-> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    completed(
        &mut tables.relay(two_and_one()),
        enqueue(10, MailboxSlice::Owner)?,
    )
    .await?;
    drop(tables);
    folder.lengthen_the_last_record("relay")?;
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_and_one());
    let acknowledgement = AckEnvelopes {
        recipient: device(PHONE)?,
        through: position(1)?,
    };

    let fetched = rejected(&mut store, whole_mailbox()?).await?;
    let acknowledged = rejected(&mut store, acknowledgement.clone()).await?;

    assert!(
        matches!(
            side_table_fault(&fetched.reason)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the fetch failed with {:?}",
        fetched.reason
    );
    assert_eq!(acknowledged.operation, acknowledgement);
    assert!(
        matches!(
            side_table_fault(&acknowledged.reason)?,
            SideTableFault::Record(CborFault::TrailingBytes { len: 1 })
        ),
        "the acknowledgement failed with {:?}",
        acknowledged.reason
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn mailbox_that_lost_its_counts_refuses_to_acknowledge_what_it_holds() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let queued = enqueue(10, MailboxSlice::Owner)?;
    completed(&mut tables.relay(two_and_one()), queued.clone()).await?;
    drop(tables);
    folder.remove_the_first_record("relay")?;
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_and_one());
    let acknowledgement = AckEnvelopes {
        recipient: device(PHONE)?,
        through: position(1)?,
    };

    let acknowledged = rejected(&mut store, acknowledgement.clone()).await?;
    let still_held = completed(&mut store, whole_mailbox()?).await?;

    assert_eq!(acknowledged.operation, acknowledgement);
    assert!(
        matches!(
            side_table_fault(&acknowledged.reason)?,
            SideTableFault::MailboxUndercounted { held_bytes: 0 }
        ),
        "the acknowledgement failed with {:?}",
        acknowledged.reason
    );
    assert_eq!(
        still_held.items(),
        [queued.envelope.queued_at(position(1)?)]
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enqueues_racing_for_one_mailbox_take_the_first_positions_and_stay_in_budget() -> TestOutcome
{
    const RIVALS: u8 = 8;
    const FITTING: u64 = 4;
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let store = tables.relay(MailboxBudgets {
        owner_bytes: ENVELOPE_BYTES,
        external_bytes: FITTING * ENVELOPE_BYTES,
    });
    let together = Arc::new(Barrier::new(usize::from(RIVALS)));

    let racing = (0..RIVALS)
        .map(|rival| {
            let (store, together) = (store.clone(), Arc::clone(&together));
            tokio::spawn(async move {
                let enqueue = enqueue(rival, MailboxSlice::External)?;
                together.wait().await;
                let queued: Outcome<EnqueueEnvelope, StoreFault> =
                    FjallRelayQueue::run(store, enqueue).await;
                Ok::<_, ConformanceError>(queued)
            })
        })
        .collect::<Vec<_>>();
    let mut positions = Vec::new();
    let mut turned_away = 0_u64;
    for (rival, raced) in (0..RIVALS).zip(racing) {
        match raced.await?? {
            Outcome::Completed(RelayEnqueueReceipt {
                seq,
                disposition: EnqueueDisposition::Enqueued,
            }) => positions.push(seq.value()),
            Outcome::Rejected {
                reason: RelayEnqueueRefusal::ExternalSliceFull { budget_bytes },
                ..
            } if budget_bytes == FITTING * ENVELOPE_BYTES => turned_away += 1,
            Outcome::Completed(other) => {
                return Err(format!("rival {rival} completed with {other:?}").into());
            }
            Outcome::Rejected { reason, .. } => {
                return Err(format!("rival {rival} was refused with {reason:?}").into());
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(format!("rival {rival} is uncertain: {reason:?}").into());
            }
        }
    }

    positions.sort_unstable();
    assert_eq!(positions, [1, 2, 3, 4]);
    assert_eq!(turned_away, u64::from(RIVALS) - FITTING);
    drop(store);
    drop(tables);
    Ok(folder.remove()?)
}
