//! The in-memory relay queue backend: one actor owns the mailboxes, and the queue asks it.

use std::collections::BTreeMap;
use std::ops::Bound;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests};
use bombay::{Answer, CallReply, EndpointRef};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxSeq,
    RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use selo_core::{DeviceNodeAid, EnvelopeSaid};

use super::{
    AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxBudgets, MailboxSlice,
    RelayEnqueueRefusal,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;

/// One queued envelope, and the slice its sealed bytes are charged to.
#[derive(Clone, Debug)]
struct QueuedEnvelope {
    item: RelayQueuedItem,
    slice: MailboxSlice,
}

/// One device's mailbox.
#[derive(Debug)]
struct Mailbox {
    /// The queued envelopes, by position.
    queued: BTreeMap<MailboxSeq, QueuedEnvelope>,
    /// The position each queued envelope holds.
    positions: BTreeMap<EnvelopeSaid, MailboxSeq>,
    /// The position the next envelope takes, or `None` once the last one is given.
    next: Option<MailboxSeq>,
}

impl Mailbox {
    const fn empty() -> Self {
        Self {
            queued: BTreeMap::new(),
            positions: BTreeMap::new(),
            next: Some(MailboxSeq::FIRST),
        }
    }

    /// Whether `sealed_bytes` more bytes on `slice` stay within `budget_bytes`.
    ///
    /// A total too large to count is over every budget.
    fn has_room(&self, slice: MailboxSlice, sealed_bytes: usize, budget_bytes: u64) -> bool {
        self.queued
            .values()
            .filter(|queued| queued.slice == slice)
            .map(|queued| queued.item.sealed_envelope.as_bytes().len())
            .chain([sealed_bytes])
            .try_fold(0_u64, |held, bytes| {
                held.checked_add(u64::try_from(bytes).ok()?)
            })
            .is_some_and(|held| held <= budget_bytes)
    }

    /// Delete the envelopes queued at or before `through`.
    fn delete_through(&mut self, through: MailboxSeq) {
        let kept = through
            .next()
            .map_or_else(BTreeMap::new, |after| self.queued.split_off(&after));
        for acknowledged in self.queued.values() {
            self.positions.remove(&acknowledged.item.envelope_said);
        }
        self.queued = kept;
    }
}

/// The mailboxes of one relay, held in the memory of the actor that runs this table.
#[derive(Debug)]
pub struct InMemoryRelayTable {
    budgets: MailboxBudgets,
    mailboxes: BTreeMap<DeviceNodeAid, Mailbox>,
}

impl InMemoryRelayTable {
    /// A relay with no mailboxes, each of which will hold `budgets`.
    #[must_use]
    pub const fn new(budgets: MailboxBudgets) -> Self {
        Self {
            budgets,
            mailboxes: BTreeMap::new(),
        }
    }

    fn enqueue(&mut self, enqueue: &EnqueueEnvelope) -> TableVerdict<EnqueueEnvelope> {
        let envelope = &enqueue.envelope;
        let budget_bytes = self.budgets.of(enqueue.slice);
        let sealed_bytes = envelope.sealed_envelope.as_bytes().len();
        let existing = self.mailboxes.get(&envelope.recipient_node);
        if let Some(seq) =
            existing.and_then(|mailbox| mailbox.positions.get(&envelope.envelope_said))
        {
            return Ok(RelayEnqueueReceipt {
                seq: *seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }
        let has_room = existing.map_or_else(
            || Mailbox::empty().has_room(enqueue.slice, sealed_bytes, budget_bytes),
            |mailbox| mailbox.has_room(enqueue.slice, sealed_bytes, budget_bytes),
        );
        if !has_room {
            return Err(slice_full(enqueue.slice, budget_bytes));
        }
        let next = existing.map_or(Some(MailboxSeq::FIRST), |mailbox| mailbox.next);
        let Some(seq) = next else {
            return Err(RelayEnqueueRefusal::PositionsExhausted);
        };
        // A device gets its mailbox with its first queued envelope, so a refused envelope
        // leaves nothing behind.
        let mailbox = self
            .mailboxes
            .entry(envelope.recipient_node.clone())
            .or_insert_with(Mailbox::empty);
        mailbox.next = seq.next();
        mailbox
            .positions
            .insert(envelope.envelope_said.clone(), seq);
        mailbox.queued.insert(
            seq,
            QueuedEnvelope {
                item: envelope.queued_at(seq),
                slice: enqueue.slice,
            },
        );
        Ok(RelayEnqueueReceipt {
            seq,
            disposition: EnqueueDisposition::Enqueued,
        })
    }

    fn fetch(&self, fetch: &FetchEnvelopes) -> TableVerdict<FetchEnvelopes> {
        let after = match fetch.fetch.after {
            MailboxCursor::Start => Bound::Unbounded,
            MailboxCursor::After(seq) => Bound::Excluded(seq),
        };
        let items = self
            .mailboxes
            .get(&fetch.recipient)
            .into_iter()
            .flat_map(|mailbox| mailbox.queued.range((after, Bound::Unbounded)))
            .take(usize::from(fetch.fetch.limit.get()))
            .scan(0_usize, |carried, (_, queued)| {
                *carried = carried.checked_add(queued.item.sealed_envelope.as_bytes().len())?;
                (*carried <= MAX_FRAME_BATCH_BYTES).then(|| queued.item.clone())
            })
            .collect();
        MailboxBatch::new(items).map_err(StoreFault::new)
    }

    fn acknowledge(&mut self, ack: &AckEnvelopes) -> RelayAckReceipt {
        if let Some(mailbox) = self.mailboxes.get_mut(&ack.recipient) {
            mailbox.delete_through(ack.through);
        }
        RelayAckReceipt {
            acked_through: ack.through,
        }
    }
}

/// The refusal of an envelope that does not fit `slice`.
const fn slice_full(slice: MailboxSlice, budget_bytes: u64) -> RelayEnqueueRefusal {
    match slice {
        MailboxSlice::Owner => RelayEnqueueRefusal::OwnerSliceFull { budget_bytes },
        MailboxSlice::External => RelayEnqueueRefusal::ExternalSliceFull { budget_bytes },
    }
}

/// One operation asked of an [`InMemoryRelayTable`], and where its answer goes.
pub enum RelayTableCall {
    /// Queue an envelope.
    Enqueue {
        /// The enqueue asked for, boxed so that every call stays a small message.
        enqueue: Box<EnqueueEnvelope>,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<EnqueueEnvelope>>,
    },
    /// Read a device's queued envelopes.
    Fetch {
        /// The fetch asked for.
        fetch: FetchEnvelopes,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<FetchEnvelopes>>,
    },
    /// Delete a device's acknowledged envelopes.
    Ack {
        /// The acknowledgement asked for.
        ack: AckEnvelopes,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<AckEnvelopes>>,
    },
}

#[bombay::actor(sends = InterpreterRequests<Answer>)]
impl InMemoryRelayTable {
    fn receive(&mut self, call: RelayTableCall) -> BehaviorActed<Self> {
        let answer = match call {
            RelayTableCall::Enqueue { enqueue, reply } => reply.respond(self.enqueue(&enqueue)),
            RelayTableCall::Fetch { fetch, reply } => reply.respond(self.fetch(&fetch)),
            RelayTableCall::Ack { ack, reply } => reply.respond(Ok(self.acknowledge(&ack))),
        };
        Ok(Actions::send(InterpreterRequests::one(answer)))
    }
}

/// The relay queue whose mailboxes live in one actor's memory.
///
/// It keeps nothing across a restart: it is the reference the durable backends are held to,
/// and the queue of a node that is told to forget.
#[derive(Clone, Debug)]
pub struct InMemoryRelayQueue {
    table: EndpointRef<InMemoryRelayTable>,
}

impl InMemoryRelayQueue {
    /// The queue over the mailboxes the actor behind `table` owns.
    #[must_use]
    pub const fn new(table: EndpointRef<InMemoryRelayTable>) -> Self {
        Self { table }
    }
}

impl Service<EnqueueEnvelope, StoreFault> for InMemoryRelayQueue {
    type Runner = EndpointRef<InMemoryRelayTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: EnqueueEnvelope,
    ) -> Outcome<EnqueueEnvelope, StoreFault> {
        settle_on_table(table, operation, |enqueue, reply| RelayTableCall::Enqueue {
            enqueue: Box::new(enqueue),
            reply,
        })
        .await
    }
}

impl Service<FetchEnvelopes, StoreFault> for InMemoryRelayQueue {
    type Runner = EndpointRef<InMemoryRelayTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: FetchEnvelopes,
    ) -> Outcome<FetchEnvelopes, StoreFault> {
        settle_on_table(table, operation, |fetch, reply| RelayTableCall::Fetch {
            fetch,
            reply,
        })
        .await
    }
}

impl Service<AckEnvelopes, StoreFault> for InMemoryRelayQueue {
    type Runner = EndpointRef<InMemoryRelayTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: AckEnvelopes,
    ) -> Outcome<AckEnvelopes, StoreFault> {
        settle_on_table(table, operation, |ack, reply| RelayTableCall::Ack {
            ack,
            reply,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::num::NonZeroU64;

    use selo_bombay::{
        EnqueueDisposition, MAX_MAILBOX_FETCH_ITEMS, MailboxBatch, MailboxCursor, MailboxFetch,
        MailboxFetchLimit, MailboxSeq, RelayEnqueueReceipt,
    };
    use selo_store_conformance::{device, mailbox_envelope};

    use super::{InMemoryRelayTable, Mailbox};
    use crate::relay_queue::{
        AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxBudgets, MailboxSlice,
        RelayEnqueueRefusal,
    };

    const PHONE: u8 = 1;
    const LAST: MailboxSeq = MailboxSeq::new(NonZeroU64::MAX);
    /// Room for two sample envelopes on each slice.
    const BUDGETS: MailboxBudgets = MailboxBudgets {
        owner_bytes: 120_000,
        external_bytes: 120_000,
    };

    fn external(said: u8) -> Result<EnqueueEnvelope, Box<dyn Error>> {
        Ok(EnqueueEnvelope {
            envelope: mailbox_envelope(PHONE, said)?,
            slice: MailboxSlice::External,
        })
    }

    /// A relay whose phone mailbox has only its last position left to give.
    fn at_the_last_position() -> Result<InMemoryRelayTable, Box<dyn Error>> {
        let mut table = InMemoryRelayTable::new(BUDGETS);
        table.mailboxes.insert(
            device(PHONE)?,
            Mailbox {
                next: Some(LAST),
                ..Mailbox::empty()
            },
        );
        Ok(table)
    }

    #[test]
    fn last_position_is_given_once_and_then_the_mailbox_refuses() -> Result<(), Box<dyn Error>> {
        let mut table = at_the_last_position()?;
        let last = external(10)?;

        let queued = table.enqueue(&last)?;
        assert_eq!(
            queued,
            RelayEnqueueReceipt {
                seq: LAST,
                disposition: EnqueueDisposition::Enqueued
            }
        );

        let refused = table.enqueue(&external(11)?);
        assert!(
            matches!(refused, Err(RelayEnqueueRefusal::PositionsExhausted)),
            "a mailbox past its last position must refuse as exhausted, and answered {refused:?}"
        );

        let replayed = table.enqueue(&last)?;
        assert_eq!(
            replayed,
            RelayEnqueueReceipt {
                seq: LAST,
                disposition: EnqueueDisposition::Deduplicated
            }
        );
        Ok(())
    }

    #[test]
    fn refused_envelope_for_an_unknown_device_leaves_no_mailbox_behind()
    -> Result<(), Box<dyn Error>> {
        let mut table = InMemoryRelayTable::new(MailboxBudgets {
            owner_bytes: 120_000,
            external_bytes: 59_999,
        });

        let refused = table.enqueue(&external(10)?);

        assert!(
            matches!(
                refused,
                Err(RelayEnqueueRefusal::ExternalSliceFull {
                    budget_bytes: 59_999
                })
            ),
            "an envelope one byte over the slice must be refused, and was answered {refused:?}"
        );
        assert_eq!(table.mailboxes.len(), 0);
        Ok(())
    }

    #[test]
    fn acknowledging_through_the_last_position_empties_the_mailbox() -> Result<(), Box<dyn Error>> {
        let mut table = at_the_last_position()?;
        table.enqueue(&external(10)?)?;
        let whole_mailbox = FetchEnvelopes {
            recipient: device(PHONE)?,
            fetch: MailboxFetch {
                after: MailboxCursor::Start,
                limit: MailboxFetchLimit::new(MAX_MAILBOX_FETCH_ITEMS)?,
            },
        };

        table.acknowledge(&AckEnvelopes {
            recipient: device(PHONE)?,
            through: LAST,
        });

        assert_eq!(table.fetch(&whole_mailbox)?, MailboxBatch::new(Vec::new())?);
        let requeued = table.enqueue(&external(10)?);
        assert!(
            matches!(requeued, Err(RelayEnqueueRefusal::PositionsExhausted)),
            "an acknowledged envelope must leave no position behind, and answered {requeued:?}"
        );
        Ok(())
    }
}
