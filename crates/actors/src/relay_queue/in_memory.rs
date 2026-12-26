//! The in-memory relay queue backend: one actor owns the mailboxes, and the queue asks it.

use std::collections::BTreeMap;
use std::ops::Bound;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests};
use bombay::{Answer, CallReply, EndpointRef};
use selo_bombay::{
    EnqueueDisposition, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxCursor, MailboxEnqueue,
    MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem,
};
use selo_core::{DeviceNodeAid, EnvelopeSaid, EventSaid, SenderAid};

use super::{
    AckEnvelopes, EnqueueEnvelope, EnqueueExternalEnvelope, EvictExpiredExternalReplays,
    FetchEnvelopes, MailboxQuotaPolicy, MailboxSenderClass, MailboxUsageUndercounted,
    RelayEnqueueRefusal, SliceUsage,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;

/// One queued envelope, and the class its sealed bytes are charged as.
#[derive(Clone, Debug)]
struct QueuedEnvelope {
    item: RelayQueuedItem,
    sender_class: MailboxSenderClass,
}

/// Sealed bytes counted apart for each class of sender.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ClassBytes {
    owner: u32,
    trusted: u32,
    open: u32,
}

impl ClassBytes {
    const NONE: Self = Self {
        owner: 0,
        trusted: 0,
        open: 0,
    };

    const fn of(self, class: MailboxSenderClass) -> u32 {
        match class {
            MailboxSenderClass::OwnerController => self.owner,
            MailboxSenderClass::TrustedAllowlisted => self.trusted,
            MailboxSenderClass::OpenExternal => self.open,
        }
    }

    const fn with(self, class: MailboxSenderClass, bytes: u32) -> Self {
        match class {
            MailboxSenderClass::OwnerController => Self {
                owner: bytes,
                ..self
            },
            MailboxSenderClass::TrustedAllowlisted => Self {
                trusted: bytes,
                ..self
            },
            MailboxSenderClass::OpenExternal => Self {
                open: bytes,
                ..self
            },
        }
    }
}

/// The sealed bytes one mailbox holds: in each slice, and from each sender within it.
#[derive(Clone, Debug, Default)]
struct MailboxUsage {
    slices: ClassBytes,
    senders: BTreeMap<SenderAid, ClassBytes>,
}

impl MailboxUsage {
    /// What the slice of `class` holds, and what `sender` holds of it.
    fn of(&self, class: MailboxSenderClass, sender: &SenderAid) -> SliceUsage {
        SliceUsage {
            slice_bytes: self.slices.of(class),
            sender_bytes: self.senders.get(sender).map_or(0, |held| held.of(class)),
        }
    }

    /// Count `usage` for the slice of `class` and for `sender` within it. A sender that
    /// holds nothing is forgotten.
    fn count(&mut self, class: MailboxSenderClass, sender: &SenderAid, usage: SliceUsage) {
        self.slices = self.slices.with(class, usage.slice_bytes);
        let held = self
            .senders
            .get(sender)
            .copied()
            .unwrap_or(ClassBytes::NONE)
            .with(class, usage.sender_bytes);
        if held == ClassBytes::NONE {
            self.senders.remove(sender);
        } else {
            self.senders.insert(sender.clone(), held);
        }
    }

    /// Give back the bytes of the queued envelope `gone`.
    fn release(&mut self, gone: &QueuedEnvelope) -> Result<(), MailboxUsageUndercounted> {
        let sender = &gone.item.sender_aid;
        let lighter = self
            .of(gone.sender_class, sender)
            .released(gone.item.sealed_envelope.as_bytes().len())?;
        self.count(gone.sender_class, sender, lighter);
        Ok(())
    }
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
    /// The sealed bytes the queued envelopes are charged as.
    usage: MailboxUsage,
}

impl Mailbox {
    fn empty() -> Self {
        Self {
            queued: BTreeMap::new(),
            positions: BTreeMap::new(),
            next: Some(MailboxSeq::FIRST),
            usage: MailboxUsage::default(),
        }
    }

    /// Delete the envelopes queued at or before `through`, and give their bytes back.
    ///
    /// A mailbox that cannot give the bytes of one of them back deletes none.
    fn delete_through(&mut self, through: MailboxSeq) -> Result<(), MailboxUsageUndercounted> {
        let mut lighter = self.usage.clone();
        self.queued
            .range(..=through)
            .try_for_each(|(_, gone)| lighter.release(gone))?;
        let kept = through
            .next()
            .map_or_else(BTreeMap::new, |after| self.queued.split_off(&after));
        for acknowledged in self.queued.values() {
            self.positions.remove(&acknowledged.item.envelope_said);
        }
        self.queued = kept;
        self.usage = lighter;
        Ok(())
    }
}

/// One signed `exn`, as used by its sender towards one device.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ExternalExnKey {
    recipient: DeviceNodeAid,
    exn_said: EventSaid,
}

/// What a relay remembers of the envelope an `exn` delivered, once the envelope is gone.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ExternalReplayTombstone {
    first_envelope_said: EnvelopeSaid,
    first_seq: MailboxSeq,
    /// When the `exn` may be forgotten, in seconds since the Unix epoch.
    expires_at_unix_s: u64,
}

impl ExternalReplayTombstone {
    const fn is_live(&self, evaluated_at_unix_s: u64) -> bool {
        self.expires_at_unix_s > evaluated_at_unix_s
    }
}

/// The mailboxes of one relay, held in the memory of the actor that runs this table.
#[derive(Debug)]
pub struct InMemoryRelayTable {
    policy: MailboxQuotaPolicy,
    mailboxes: BTreeMap<DeviceNodeAid, Mailbox>,
    /// What each `exn` delivered. It is kept apart from the mailboxes, so acknowledging an
    /// envelope does not forget the `exn` that delivered it.
    external_replays: BTreeMap<ExternalExnKey, ExternalReplayTombstone>,
}

impl InMemoryRelayTable {
    /// A relay with no mailboxes, each of which will hold what `policy` allows.
    #[must_use]
    pub const fn new(policy: MailboxQuotaPolicy) -> Self {
        Self {
            policy,
            mailboxes: BTreeMap::new(),
            external_replays: BTreeMap::new(),
        }
    }

    fn enqueue(&mut self, enqueue: &EnqueueEnvelope) -> TableVerdict<EnqueueEnvelope> {
        self.already_queued(&enqueue.envelope)
            .map_or_else(|| self.append(&enqueue.envelope, enqueue.sender_class), Ok)
    }

    /// Queue an envelope proven by a signed `exn`, unless the `exn` was used before.
    ///
    /// A sender that lost the answer to a delivery repeats it, and is answered as before even
    /// once the device has acknowledged the envelope. The same `exn` with any other envelope is
    /// a replay.
    fn enqueue_external(
        &mut self,
        enqueue: &EnqueueExternalEnvelope,
    ) -> TableVerdict<EnqueueExternalEnvelope> {
        self.forget_expired_replays(enqueue.evaluated_at_unix_s);
        let used = ExternalExnKey {
            recipient: enqueue.envelope.recipient_node.clone(),
            exn_said: enqueue.exn_said.clone(),
        };
        if let Some(tombstone) = self.external_replays.get(&used) {
            return if tombstone.first_envelope_said == enqueue.envelope.envelope_said {
                Ok(RelayEnqueueReceipt {
                    seq: tombstone.first_seq,
                    disposition: EnqueueDisposition::Deduplicated,
                })
            } else {
                Err(RelayEnqueueRefusal::ReplayedExternalExn {
                    exn_said: used.exn_said,
                })
            };
        }
        if let Some(receipt) = self.already_queued(&enqueue.envelope) {
            return Ok(receipt);
        }
        let receipt = self.append(
            &enqueue.envelope,
            MailboxSenderClass::from(enqueue.sender_class),
        )?;
        let tombstone = ExternalReplayTombstone {
            first_envelope_said: enqueue.envelope.envelope_said.clone(),
            first_seq: receipt.seq,
            expires_at_unix_s: enqueue.replay_expires_at_unix_s,
        };
        self.external_replays.insert(used, tombstone);
        Ok(receipt)
    }

    /// Forget every `exn` whose time to be remembered has passed at `evaluated_at_unix_s`,
    /// answering how many.
    fn forget_expired_replays(&mut self, evaluated_at_unix_s: u64) -> usize {
        self.external_replays
            .extract_if(.., |_, tombstone| !tombstone.is_live(evaluated_at_unix_s))
            .count()
    }

    fn evict_external_replays(
        &mut self,
        evict: EvictExpiredExternalReplays,
    ) -> TableVerdict<EvictExpiredExternalReplays> {
        u64::try_from(self.forget_expired_replays(evict.evaluated_at_unix_s))
            .map_err(StoreFault::new)
    }

    /// The receipt of `envelope` if its mailbox already queues it.
    fn already_queued(&self, envelope: &MailboxEnqueue) -> Option<RelayEnqueueReceipt> {
        self.mailboxes
            .get(&envelope.recipient_node)
            .and_then(|mailbox| mailbox.positions.get(&envelope.envelope_said))
            .map(|seq| RelayEnqueueReceipt {
                seq: *seq,
                disposition: EnqueueDisposition::Deduplicated,
            })
    }

    /// Queue `envelope` at its mailbox's next position, charged to the slice of `sender_class`.
    fn append(
        &mut self,
        envelope: &MailboxEnqueue,
        sender_class: MailboxSenderClass,
    ) -> Result<RelayEnqueueReceipt, RelayEnqueueRefusal> {
        let existing = self.mailboxes.get(&envelope.recipient_node);
        let held = existing.map_or_else(SliceUsage::default, |mailbox| {
            mailbox.usage.of(sender_class, &envelope.sender_aid)
        });
        let charged = self.policy.charged(
            sender_class,
            held,
            envelope.sealed_envelope.as_bytes().len(),
        )?;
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
        mailbox
            .usage
            .count(sender_class, &envelope.sender_aid, charged);
        mailbox.queued.insert(
            seq,
            QueuedEnvelope {
                item: envelope.queued_at(seq),
                sender_class,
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

    fn acknowledge(&mut self, ack: &AckEnvelopes) -> TableVerdict<AckEnvelopes> {
        if let Some(mailbox) = self.mailboxes.get_mut(&ack.recipient) {
            mailbox
                .delete_through(ack.through)
                .map_err(StoreFault::new)?;
        }
        Ok(RelayAckReceipt {
            acked_through: ack.through,
        })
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
    /// Queue an envelope whose sender is proven by a signed `exn`.
    EnqueueExternal {
        /// The enqueue asked for, boxed so that every call stays a small message.
        enqueue: Box<EnqueueExternalEnvelope>,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<EnqueueExternalEnvelope>>,
    },
    /// Forget the signed messages whose time to be remembered has passed.
    EvictExternalReplays {
        /// The eviction asked for.
        evict: EvictExpiredExternalReplays,
        /// Where the answer goes.
        reply: CallReply<TableVerdict<EvictExpiredExternalReplays>>,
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
            RelayTableCall::EnqueueExternal { enqueue, reply } => {
                reply.respond(self.enqueue_external(&enqueue))
            }
            RelayTableCall::EvictExternalReplays { evict, reply } => {
                reply.respond(self.evict_external_replays(evict))
            }
            RelayTableCall::Fetch { fetch, reply } => reply.respond(self.fetch(&fetch)),
            RelayTableCall::Ack { ack, reply } => reply.respond(self.acknowledge(&ack)),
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

impl Service<EnqueueExternalEnvelope, StoreFault> for InMemoryRelayQueue {
    type Runner = EndpointRef<InMemoryRelayTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: EnqueueExternalEnvelope,
    ) -> Outcome<EnqueueExternalEnvelope, StoreFault> {
        settle_on_table(table, operation, |enqueue, reply| {
            RelayTableCall::EnqueueExternal {
                enqueue: Box::new(enqueue),
                reply,
            }
        })
        .await
    }
}

impl Service<EvictExpiredExternalReplays, StoreFault> for InMemoryRelayQueue {
    type Runner = EndpointRef<InMemoryRelayTable>;

    fn prepare(&mut self) -> Self::Runner {
        self.table.clone()
    }

    async fn run(
        table: Self::Runner,
        operation: EvictExpiredExternalReplays,
    ) -> Outcome<EvictExpiredExternalReplays, StoreFault> {
        settle_on_table(table, operation, |evict, reply| {
            RelayTableCall::EvictExternalReplays { evict, reply }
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

    use super::{InMemoryRelayTable, Mailbox, MailboxUsage};
    use crate::relay_queue::{
        AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, MailboxQuotaPolicy, MailboxQuotaRefusal,
        MailboxSenderClass, MailboxUsageUndercounted, RelayEnqueueRefusal,
    };

    const PHONE: u8 = 1;
    const LAST: MailboxSeq = MailboxSeq::new(NonZeroU64::MAX);
    /// Room for two sample envelopes on each slice, from one sender.
    const POLICY: MailboxQuotaPolicy = MailboxQuotaPolicy {
        owner_reserved_bytes: 120_000,
        trusted_reserved_bytes: 120_000,
        trusted_per_sender_cap_bytes: 120_000,
        open_external_bytes: 120_000,
        open_per_sender_cap_bytes: 120_000,
    };

    fn external(said: u8) -> Result<EnqueueEnvelope, Box<dyn Error>> {
        Ok(EnqueueEnvelope {
            envelope: mailbox_envelope(PHONE, said)?,
            sender_class: MailboxSenderClass::OpenExternal,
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

    /// A relay whose phone mailbox has only its last position left to give.
    fn at_the_last_position() -> Result<InMemoryRelayTable, Box<dyn Error>> {
        let mut table = InMemoryRelayTable::new(POLICY);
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
        let mut table = InMemoryRelayTable::new(MailboxQuotaPolicy {
            open_external_bytes: 59_999,
            ..POLICY
        });

        let refused = table.enqueue(&external(10)?);

        assert!(
            matches!(
                refused,
                Err(RelayEnqueueRefusal::OverQuota(
                    MailboxQuotaRefusal::OpenSliceFull {
                        budget_bytes: 59_999
                    }
                ))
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

        table.acknowledge(&AckEnvelopes {
            recipient: device(PHONE)?,
            through: LAST,
        })?;

        assert_eq!(
            table.fetch(&whole_mailbox()?)?,
            MailboxBatch::new(Vec::new())?
        );
        let requeued = table.enqueue(&external(10)?);
        assert!(
            matches!(requeued, Err(RelayEnqueueRefusal::PositionsExhausted)),
            "an acknowledged envelope must leave no position behind, and answered {requeued:?}"
        );
        Ok(())
    }

    #[test]
    fn sender_whose_envelopes_are_all_acknowledged_is_forgotten() -> Result<(), Box<dyn Error>> {
        let mut table = InMemoryRelayTable::new(POLICY);
        table.enqueue(&external(10)?)?;
        table.enqueue(&external(11)?)?;
        let senders_counted = |table: &InMemoryRelayTable| {
            table
                .mailboxes
                .values()
                .map(|mailbox| mailbox.usage.senders.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(senders_counted(&table), [1]);

        table.acknowledge(&AckEnvelopes {
            recipient: device(PHONE)?,
            through: MailboxSeq::FIRST,
        })?;
        assert_eq!(senders_counted(&table), [1]);

        table.acknowledge(&AckEnvelopes {
            recipient: device(PHONE)?,
            through: LAST,
        })?;
        assert_eq!(senders_counted(&table), [0]);
        Ok(())
    }

    #[test]
    fn mailbox_that_undercounts_what_it_queues_refuses_the_acknowledgement_and_deletes_nothing()
    -> Result<(), Box<dyn Error>> {
        let mut table = InMemoryRelayTable::new(POLICY);
        let queued = external(10)?;
        table.enqueue(&queued)?;
        for mailbox in table.mailboxes.values_mut() {
            mailbox.usage = MailboxUsage::default();
        }

        let refused = table.acknowledge(&AckEnvelopes {
            recipient: device(PHONE)?,
            through: MailboxSeq::FIRST,
        });

        let fault = refused.err().ok_or("the acknowledgement completed")?;
        assert_eq!(
            fault
                .source()
                .and_then(|cause| cause.downcast_ref::<MailboxUsageUndercounted>()),
            Some(&MailboxUsageUndercounted {
                slice_bytes: 0,
                sender_bytes: 0
            })
        );
        assert_eq!(
            table.fetch(&whole_mailbox()?)?,
            MailboxBatch::new(vec![queued.envelope.queued_at(MailboxSeq::FIRST)])?
        );
        assert_eq!(
            table.enqueue(&queued)?,
            RelayEnqueueReceipt {
                seq: MailboxSeq::FIRST,
                disposition: EnqueueDisposition::Deduplicated
            }
        );
        Ok(())
    }
}
