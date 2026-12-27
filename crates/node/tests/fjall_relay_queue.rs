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
    AckEnvelopes, CborFault, EnqueueEnvelope, FetchEnvelopes, MailboxQuotaPolicy,
    MailboxQuotaRefusal, MailboxSenderClass, MailboxUsageUndercounted, RelayEnqueueRefusal,
    StoreFault,
};
use selo_bombay::{
    EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxCursor, MailboxFetch, MailboxFetchLimit,
    MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt,
};
use selo_node::{FjallRelayQueue, SideTableFault};
use selo_store_conformance::{
    ConformanceError, completed, device, mailbox_envelope, mailbox_envelope_from, rejected,
    relay_law_policy,
};
use tokio::sync::Barrier;

type TestOutcome = Result<(), Box<dyn Error>>;

/// The bytes of one sample sealed envelope.
const ENVELOPE_BYTES: u32 = 60_000;

const PHONE: u8 = 1;

/// Two organizations on the phone owner's allowlist, and a controller that is on none.
const FIRST_ORG: u8 = 91;
const SECOND_ORG: u8 = 92;
const STRANGER: u8 = 93;

async fn fresh_relay() -> Result<OnDisk<FjallRelayQueue>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.relay(relay_law_policy()),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_relay;

    selo_store_conformance::relay_queue_laws!(fresh_relay());
}

mod external_laws {
    use super::fresh_relay;

    selo_store_conformance::external_relay_queue_laws!(fresh_relay());
}

/// A mailbox that holds two sample envelopes for its owner, three for its allowlist at no
/// more than two a sender, and one for everyone else.
const fn two_three_and_one() -> MailboxQuotaPolicy {
    MailboxQuotaPolicy {
        owner_reserved_bytes: 2 * ENVELOPE_BYTES,
        trusted_reserved_bytes: 3 * ENVELOPE_BYTES,
        trusted_per_sender_cap_bytes: 2 * ENVELOPE_BYTES,
        open_external_bytes: ENVELOPE_BYTES,
        open_per_sender_cap_bytes: ENVELOPE_BYTES,
    }
}

fn position(seq: u64) -> Result<MailboxSeq, Box<dyn Error>> {
    Ok(MailboxSeq::new(
        NonZeroU64::new(seq).ok_or("zero is not a position")?,
    ))
}

fn enqueue(
    said: u8,
    sender_class: MailboxSenderClass,
) -> Result<EnqueueEnvelope, ConformanceError> {
    Ok(EnqueueEnvelope {
        envelope: mailbox_envelope(PHONE, said)?,
        sender_class,
    })
}

/// The enqueue of the envelope numbered `said`, sent to the phone by the controller
/// numbered `sender` on its owner's allowlist.
fn trusted(sender: u8, said: u8) -> Result<EnqueueEnvelope, ConformanceError> {
    Ok(EnqueueEnvelope {
        envelope: mailbox_envelope_from(sender, PHONE, said)?,
        sender_class: MailboxSenderClass::TrustedAllowlisted,
    })
}

/// The quota a refused enqueue was refused for.
fn over_quota(refusal: &RelayEnqueueRefusal) -> Result<MailboxQuotaRefusal, Box<dyn Error>> {
    match refusal {
        RelayEnqueueRefusal::OverQuota(quota) => Ok(*quota),
        other => Err(format!("the enqueue was refused for another reason: {other:?}").into()),
    }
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
    let mut store = tables.relay(two_three_and_one());
    let (first, second, third) = (
        enqueue(10, MailboxSenderClass::OwnerController)?,
        enqueue(11, MailboxSenderClass::OwnerController)?,
        enqueue(12, MailboxSenderClass::OpenExternal)?,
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
    let mut store = reopened.relay(two_three_and_one());
    let held = completed(&mut store, whole_mailbox()?).await?;
    let replayed = completed(&mut store, second.clone()).await?;
    let fourth = completed(
        &mut store,
        enqueue(13, MailboxSenderClass::OwnerController)?,
    )
    .await?;
    let past_the_owner_slice = rejected(
        &mut store,
        enqueue(14, MailboxSenderClass::OwnerController)?,
    )
    .await?;
    let past_the_open_slice =
        rejected(&mut store, enqueue(15, MailboxSenderClass::OpenExternal)?).await?;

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
    assert_eq!(
        over_quota(&past_the_owner_slice.reason)?,
        MailboxQuotaRefusal::OwnerSliceFull {
            budget_bytes: 120_000
        }
    );
    assert_eq!(
        over_quota(&past_the_open_slice.reason)?,
        MailboxQuotaRefusal::OpenSenderCapReached { cap_bytes: 60_000 }
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn mailbox_keeps_what_each_sender_holds_and_gives_it_back_after_the_tables_reopen()
-> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.relay(two_three_and_one());
    completed(&mut store, trusted(FIRST_ORG, 20)?).await?;
    completed(&mut store, trusted(FIRST_ORG, 21)?).await?;
    completed(&mut store, trusted(SECOND_ORG, 22)?).await?;
    drop(store);
    drop(tables);

    // Reopened, the first organization is still at its cap and the slice is still full.
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_three_and_one());
    let first_org_at_its_cap = rejected(&mut store, trusted(FIRST_ORG, 23)?).await?;
    let slice_full = rejected(&mut store, trusted(SECOND_ORG, 24)?).await?;
    let open_slice_untouched = completed(
        &mut store,
        EnqueueEnvelope {
            envelope: mailbox_envelope_from(STRANGER, PHONE, 30)?,
            sender_class: MailboxSenderClass::OpenExternal,
        },
    )
    .await?;
    completed(
        &mut store,
        AckEnvelopes {
            recipient: device(PHONE)?,
            through: position(1)?,
        },
    )
    .await?;
    drop(store);
    drop(reopened);

    // Reopened again, the acknowledged bytes are back with the slice and with the first
    // organization, and with nobody else.
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_three_and_one());
    let second_org_takes_the_room = completed(&mut store, trusted(SECOND_ORG, 24)?).await?;
    let first_org_under_its_cap = rejected(&mut store, trusted(FIRST_ORG, 23)?).await?;
    let second_org_at_its_cap = rejected(&mut store, trusted(SECOND_ORG, 25)?).await?;

    assert_eq!(
        over_quota(&first_org_at_its_cap.reason)?,
        MailboxQuotaRefusal::TrustedSenderCapReached { cap_bytes: 120_000 }
    );
    assert_eq!(
        over_quota(&slice_full.reason)?,
        MailboxQuotaRefusal::TrustedSliceFull {
            budget_bytes: 180_000
        }
    );
    assert_eq!(open_slice_untouched, queued(4)?);
    assert_eq!(second_org_takes_the_room, queued(5)?);
    assert_eq!(
        over_quota(&first_org_under_its_cap.reason)?,
        MailboxQuotaRefusal::TrustedSliceFull {
            budget_bytes: 180_000
        }
    );
    assert_eq!(
        over_quota(&second_org_at_its_cap.reason)?,
        MailboxQuotaRefusal::TrustedSenderCapReached { cap_bytes: 120_000 }
    );
    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn mailbox_whose_envelopes_are_all_acknowledged_keeps_only_its_counts() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.relay(two_three_and_one());
    completed(&mut store, trusted(FIRST_ORG, 20)?).await?;
    completed(&mut store, trusted(FIRST_ORG, 21)?).await?;
    completed(&mut store, trusted(SECOND_ORG, 22)?).await?;
    completed(
        &mut store,
        enqueue(10, MailboxSenderClass::OwnerController)?,
    )
    .await?;
    drop(store);
    drop(tables);
    // Four envelopes, their four positions, what three senders hold, and the counts.
    let records_while_queued = folder.record_count("relay")?;

    let reopened = folder.open().await?;
    completed(
        &mut reopened.relay(two_three_and_one()),
        AckEnvelopes {
            recipient: device(PHONE)?,
            through: position(4)?,
        },
    )
    .await?;
    drop(reopened);

    assert_eq!(records_while_queued, 12);
    assert_eq!(folder.record_count("relay")?, 1);
    Ok(folder.remove()?)
}

#[tokio::test]
async fn mailbox_past_its_255th_position_still_fetches_in_ascending_order() -> TestOutcome {
    const ALREADY_READ: u64 = 254;
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.relay(two_three_and_one());
    let (resent, last) = (
        enqueue(10, MailboxSenderClass::OwnerController)?,
        enqueue(11, MailboxSenderClass::OwnerController)?,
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
        &mut tables.relay(two_three_and_one()),
        enqueue(10, MailboxSenderClass::OwnerController)?,
    )
    .await?;
    drop(tables);
    folder.lengthen_the_last_record("relay")?;
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_three_and_one());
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
    let queued = enqueue(10, MailboxSenderClass::OwnerController)?;
    completed(&mut tables.relay(two_three_and_one()), queued.clone()).await?;
    drop(tables);
    folder.remove_the_first_record("relay")?;
    let reopened = folder.open().await?;
    let mut store = reopened.relay(two_three_and_one());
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
            SideTableFault::MailboxUndercounted(MailboxUsageUndercounted {
                slice_bytes: 0,
                sender_bytes: 60_000
            })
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
    const FIRST_RIVAL: u8 = 50;
    const FITTING: u32 = 4;
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    // Each rival is another stranger, so none is turned away by its own cap.
    let store = tables.relay(MailboxQuotaPolicy {
        open_external_bytes: FITTING * ENVELOPE_BYTES,
        ..two_three_and_one()
    });
    let together = Arc::new(Barrier::new(usize::from(RIVALS)));

    let racing = (0..RIVALS)
        .map(|rival| {
            let (store, together) = (store.clone(), Arc::clone(&together));
            tokio::spawn(async move {
                let enqueue = EnqueueEnvelope {
                    envelope: mailbox_envelope_from(FIRST_RIVAL + rival, PHONE, rival)?,
                    sender_class: MailboxSenderClass::OpenExternal,
                };
                together.wait().await;
                let queued: Outcome<EnqueueEnvelope, StoreFault> =
                    FjallRelayQueue::run(store, enqueue).await;
                Ok::<_, ConformanceError>(queued)
            })
        })
        .collect::<Vec<_>>();
    let mut positions = Vec::new();
    let mut turned_away = 0_u32;
    for (rival, raced) in (0..RIVALS).zip(racing) {
        match raced.await?? {
            Outcome::Completed(RelayEnqueueReceipt {
                seq,
                disposition: EnqueueDisposition::Enqueued,
            }) => positions.push(seq.value()),
            Outcome::Rejected {
                reason:
                    RelayEnqueueRefusal::OverQuota(MailboxQuotaRefusal::OpenSliceFull { budget_bytes }),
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
    assert_eq!(turned_away, u32::from(RIVALS) - FITTING);
    drop(store);
    drop(tables);
    Ok(folder.remove()?)
}
