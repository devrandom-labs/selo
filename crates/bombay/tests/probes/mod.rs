//! Probe actors: the least state that carries the Selo contract values through a running
//! `App`. The witness, registrar, mailbox, and watcher actors themselves are not part of
//! this crate.

use std::collections::BTreeMap;

use bombay::ports::identity::NodeAid;
use bombay::prelude::*;
use selo_bombay::{
    DuplicityStanding, EnqueueDisposition, FrameBatch, HandleClaim, HandleClaimReceipt,
    HandleResolution, KelRange, KelRangeQuery, MAX_FRAME_BATCH_BYTES, MailboxBatch, MailboxEnqueue,
    MailboxFetch, MailboxSeq, NormalizedHandle, RangeCompleteness, RegistrarRefusal,
    RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem, RelayRefusal, VerifiedHandleRecord,
    WatcherRefusal, WitnessAck, WitnessRefusal, caller_device_node,
};
use selo_core::{CesrFrame, ControllerAid, DeviceNodeAid, SequenceNo};
use serde::{Deserialize, Serialize};

/// Who a probe saw make a call, and the gateway that relayed it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ObservedCall {
    caller: String,
    relayed_by: Option<String>,
}

impl ObservedCall {
    fn of(ctx: &CallContext) -> Self {
        Self {
            caller: ctx.caller().principal.to_qb64(),
            relayed_by: ctx
                .forwarding()
                .and_then(|provenance| provenance.hops().first())
                .map(|hop| hop.gateway.to_qb64()),
        }
    }

    pub(crate) fn direct(caller: &NodeAid) -> Self {
        Self {
            caller: caller.to_qb64(),
            relayed_by: None,
        }
    }

    pub(crate) fn relayed(caller: &NodeAid, gateway: &NodeAid) -> Self {
        Self {
            caller: caller.to_qb64(),
            relayed_by: Some(gateway.to_qb64()),
        }
    }
}

/// The longest run of `frames` one reply carries.
fn one_reply_of<'a>(frames: impl Iterator<Item = &'a CesrFrame>) -> Vec<CesrFrame> {
    frames
        .scan(0_usize, |carried, frame| {
            *carried = carried.checked_add(frame.as_bytes().len())?;
            (*carried <= MAX_FRAME_BATCH_BYTES).then(|| frame.clone())
        })
        .collect()
}

#[derive(Default)]
pub(crate) struct WitnessProbe {
    log: Vec<CesrFrame>,
    submitters: Vec<ObservedCall>,
}

#[bombay::actor(remote = "selo.witness", wire = "binary")]
impl WitnessProbe {
    pub(crate) fn submit_event(
        &mut self,
        ctx: CallContext,
        frame: CesrFrame,
        reply: ReplyHandle<Result<WitnessAck, WitnessRefusal>>,
    ) -> Answer {
        self.submitters.push(ObservedCall::of(&ctx));
        let outcome = if self.log.contains(&frame) {
            Err(WitnessRefusal::InvalidEvent)
        } else {
            self.log.push(frame.clone());
            Ok(WitnessAck::Receipted { receipt: frame })
        };
        reply.respond_async(async move { outcome })
    }

    pub(crate) fn query_kel_range(&self, query: KelRangeQuery) -> Result<KelRange, WitnessRefusal> {
        let from = usize::try_from(query.from_sn.value())
            .map_err(|_overflow| WitnessRefusal::UnknownSubject)?;
        let frames = one_reply_of(
            self.log
                .iter()
                .skip(from)
                .take(usize::from(query.limit.get())),
        );
        let next = from
            .checked_add(frames.len())
            .ok_or(WitnessRefusal::Unavailable)?;
        let completeness = if next < self.log.len() {
            RangeCompleteness::More {
                resume_from: SequenceNo::new(next as u128),
            }
        } else {
            RangeCompleteness::Complete
        };
        FrameBatch::new(frames)
            .ok()
            .and_then(|frames| KelRange::new(frames, completeness).ok())
            .ok_or(WitnessRefusal::Unavailable)
    }

    /// Every `submit_event` call this probe served, in order. Not a Selo operation: the
    /// deployment delegates it to nobody, so only its own node reads it.
    pub(crate) fn submitters(&self) -> Vec<ObservedCall> {
        self.submitters.clone()
    }
}

#[derive(Default)]
pub(crate) struct RegistrarProbe {
    claims: BTreeMap<NormalizedHandle, VerifiedHandleRecord>,
}

#[bombay::actor(remote = "selo.registrar", wire = "binary")]
impl RegistrarProbe {
    pub(crate) fn claim_handle(
        &mut self,
        claim: HandleClaim,
    ) -> Result<HandleClaimReceipt, RegistrarRefusal> {
        if let Some(existing) = self.claims.get(&claim.handle) {
            return Err(RegistrarRefusal::HandleTaken {
                holder: existing.controller.clone(),
            });
        }
        let receipt = HandleClaimReceipt {
            handle: claim.handle.clone(),
            controller: claim.controller.clone(),
        };
        self.claims.insert(
            claim.handle.clone(),
            VerifiedHandleRecord {
                handle: claim.handle,
                controller: claim.controller,
                root_signed_reply: claim.root_signed_reply,
            },
        );
        Ok(receipt)
    }

    pub(crate) fn resolve_handle(&self, handle: NormalizedHandle) -> HandleResolution {
        self.claims
            .get(&handle)
            .map_or(HandleResolution::Unclaimed, |record| {
                HandleResolution::Claimed {
                    record: Box::new(record.clone()),
                }
            })
    }
}

#[derive(Clone, Default)]
struct DeviceQueue {
    items: Vec<RelayQueuedItem>,
    newest: Option<MailboxSeq>,
}

/// Whether the verified caller is the device whose mailbox the call was routed to.
fn calls_its_own_mailbox(ctx: &CallContext, recipient_node: &DeviceNodeAid) -> bool {
    caller_device_node(ctx).is_ok_and(|caller| caller == *recipient_node)
}

/// One clone of this state serves every device whose key hashes onto the same worker, so
/// the queues are told apart by the routed `DeviceNodeAid` itself.
#[derive(Clone, Default)]
pub(crate) struct MailboxProbe {
    queues: BTreeMap<DeviceNodeAid, DeviceQueue>,
}

#[bombay::actor(remote = "selo.relay", wire = "binary")]
impl MailboxProbe {
    pub(crate) fn enqueue(
        &mut self,
        #[bombay(route_key)] recipient_node: DeviceNodeAid,
        envelope: MailboxEnqueue,
    ) -> Result<RelayEnqueueReceipt, RelayRefusal> {
        if envelope.recipient_node != recipient_node {
            return Err(RelayRefusal::MisroutedEnvelope);
        }
        let queue = self.queues.entry(recipient_node).or_default();
        if let Some(held) = queue
            .items
            .iter()
            .find(|item| item.envelope_said == envelope.envelope_said)
        {
            return Ok(RelayEnqueueReceipt {
                seq: held.seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }
        let seq = queue
            .newest
            .map_or(Some(MailboxSeq::FIRST), MailboxSeq::next)
            .ok_or(RelayRefusal::Unavailable)?;
        queue.newest = Some(seq);
        queue.items.push(envelope.queued_at(seq));
        Ok(RelayEnqueueReceipt {
            seq,
            disposition: EnqueueDisposition::Enqueued,
        })
    }

    pub(crate) fn fetch_batch(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient_node: DeviceNodeAid,
        fetch: MailboxFetch,
    ) -> Result<MailboxBatch, RelayRefusal> {
        if !calls_its_own_mailbox(&ctx, &recipient_node) {
            return Err(RelayRefusal::UnauthorizedCaller);
        }
        let queue = self
            .queues
            .get(&recipient_node)
            .ok_or(RelayRefusal::UnknownRecipient)?;
        MailboxBatch::new(
            queue
                .items
                .iter()
                .filter(|item| fetch.after.precedes(item.seq))
                .take(usize::from(fetch.limit.get()))
                .cloned()
                .collect(),
        )
        .map_err(|_bound| RelayRefusal::Unavailable)
    }

    pub(crate) fn ack_up_to(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient_node: DeviceNodeAid,
        acked_seq: MailboxSeq,
    ) -> Result<RelayAckReceipt, RelayRefusal> {
        if !calls_its_own_mailbox(&ctx, &recipient_node) {
            return Err(RelayRefusal::UnauthorizedCaller);
        }
        let queue = self
            .queues
            .get_mut(&recipient_node)
            .ok_or(RelayRefusal::UnknownRecipient)?;
        queue.items.retain(|item| item.seq > acked_seq);
        Ok(RelayAckReceipt {
            acked_through: acked_seq,
        })
    }
}

#[derive(Default)]
pub(crate) struct WatcherProbe {
    observed: BTreeMap<ControllerAid, SequenceNo>,
}

#[bombay::actor(remote = "selo.watcher", wire = "binary")]
impl WatcherProbe {
    pub(crate) fn observe(&mut self, subject: ControllerAid, through: SequenceNo) {
        self.observed.insert(subject, through);
    }

    pub(crate) fn duplicity_standing(
        &self,
        subject: ControllerAid,
    ) -> Result<DuplicityStanding, WatcherRefusal> {
        if self.observed.is_empty() {
            return Err(WatcherRefusal::Unavailable);
        }
        Ok(self
            .observed
            .get(&subject)
            .map_or(DuplicityStanding::Unobserved, |through| {
                DuplicityStanding::Consistent {
                    observed_through: *through,
                }
            }))
    }
}
