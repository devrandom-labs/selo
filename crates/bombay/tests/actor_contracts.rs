//! The Selo contracts under the `#[bombay::actor(remote = "..", wire = "binary")]` surface of
//! `bombay-rs 0.20`: protocol names, per-method mutability derived from the receiver, verified
//! `CallContext`, `ReplyHandle` continuations, and `#[bombay(route_key)]` key routing.
//!
//! The probe actors hold only enough state to carry contract values through a running `App`;
//! the witness, registrar, mailbox, and watcher actors themselves are not part of this crate.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use bombay::ports::identity::{CallerSession, OperationPermission, RuntimeSessionId};
use bombay::prelude::*;
use bombay::remote::OperationMutability;
use bytes::Bytes;
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, DuplicityStanding, EnqueueDisposition, FrameBatch, HandleClaim,
    HandleClaimReceipt, HandleResolution, KelRange, KelRangeLimit, KelRangeQuery, MailboxBatch,
    MailboxEnqueue, MailboxFetch, MailboxFetchLimit, MailboxSeq, NormalizedHandle,
    REGISTRAR_PROTOCOL, RangeCompleteness, RegistrarRefusal, RelayAckReceipt, RelayEnqueueReceipt,
    RelayQueuedItem, RelayRefusal, VerifiedHandleRecord, WATCHER_PROTOCOL, WITNESS_PROTOCOL,
    WatcherRefusal, WitnessAck, WitnessRefusal, controller_mesh_principal,
};
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeSaid, SequenceNo, WakeClass,
};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const CONTROLLER: &str = "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_CONTROLLER: &str = "EHJvdXRlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PHONE: &str = "EG5vYm9keQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LAPTOP: &str = "EGxhcHRvcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TABLET: &str = "EHRhYmxldAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const STRANGER: &str = "EHN0cmFuZ2VyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SAID_ONE: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
const SAID_TWO: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC";

fn frame(len: usize, fill: u8) -> Result<CesrFrame, Box<dyn std::error::Error>> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; len]))?)
}

fn context(principal: &ControllerAid) -> Result<CallContext, Box<dyn std::error::Error>> {
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("probe-runtime"))
        .map_err(|err| format!("invalid runtime session id: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession {
            principal: controller_mesh_principal(principal)?,
            runtime,
        },
        None,
        OperationPermission::Send,
    ))
}

#[derive(Default)]
struct WitnessProbe {
    log: Vec<CesrFrame>,
}

#[bombay::actor(remote = "selo.witness", wire = "binary")]
impl WitnessProbe {
    pub(crate) fn submit_event(
        &mut self,
        ctx: CallContext,
        frame: CesrFrame,
        reply: ReplyHandle<Result<WitnessAck, WitnessRefusal>>,
    ) -> Answer {
        drop(ctx);
        let outcome = if self.log.contains(&frame) {
            Err(WitnessRefusal::InvalidEvent)
        } else {
            self.log.push(frame.clone());
            Ok(WitnessAck::Receipted { receipt: frame })
        };
        reply.respond_async(async move { outcome })
    }

    pub(crate) fn query_kel_range(
        &self,
        ctx: CallContext,
        query: KelRangeQuery,
    ) -> Result<KelRange, WitnessRefusal> {
        drop(ctx);
        let from = usize::try_from(query.from_sn.value())
            .map_err(|_overflow| WitnessRefusal::UnknownSubject)?;
        let frames: Vec<CesrFrame> = self
            .log
            .iter()
            .skip(from)
            .take(usize::from(query.limit.get()))
            .cloned()
            .collect();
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
        Ok(KelRange {
            frames: FrameBatch::new(frames).map_err(|_bound| WitnessRefusal::Unavailable)?,
            completeness,
        })
    }
}

#[derive(Default)]
struct RegistrarProbe {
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

#[derive(Clone)]
struct DeviceQueue {
    items: Vec<RelayQueuedItem>,
    head: MailboxSeq,
}

/// One clone of this state serves every device whose key hashes onto the same worker, so
/// the queues are told apart by the routed `DeviceNodeAid` itself.
#[derive(Clone, Default)]
struct MailboxProbe {
    queues: BTreeMap<DeviceNodeAid, DeviceQueue>,
}

#[bombay::actor(remote = "selo.relay", wire = "binary")]
impl MailboxProbe {
    pub(crate) fn enqueue(
        &mut self,
        ctx: CallContext,
        #[bombay(route_key)] recipient_node: DeviceNodeAid,
        envelope: MailboxEnqueue,
    ) -> Result<RelayEnqueueReceipt, RelayRefusal> {
        drop(ctx);
        let queue = self
            .queues
            .entry(recipient_node)
            .or_insert_with(|| DeviceQueue {
                items: Vec::new(),
                head: MailboxSeq::START,
            });
        if let Some(existing) = queue
            .items
            .iter()
            .find(|item| item.envelope_said == envelope.envelope_said)
        {
            return Ok(RelayEnqueueReceipt {
                seq: existing.seq,
                disposition: EnqueueDisposition::Deduplicated,
            });
        }
        let seq = queue
            .head
            .value()
            .checked_add(1)
            .map(MailboxSeq::new)
            .ok_or(RelayRefusal::Unavailable)?;
        queue.head = seq;
        queue.items.push(RelayQueuedItem {
            seq,
            envelope_said: envelope.envelope_said,
            sealed_envelope: envelope.sealed_envelope,
        });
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
        drop(ctx);
        let queue = self
            .queues
            .get(&recipient_node)
            .ok_or(RelayRefusal::UnknownRecipient)?;
        MailboxBatch::new(
            queue
                .items
                .iter()
                .filter(|item| item.seq > fetch.after_seq)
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
        drop(ctx);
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
struct WatcherProbe {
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

#[test]
fn probes_answer_on_the_selo_protocol_names() {
    assert_eq!(WITNESS_PROTOCOL, "selo.witness");
    assert_eq!(REGISTRAR_PROTOCOL, "selo.registrar");
    assert_eq!(DEVICE_MAILBOX_PROTOCOL, "selo.relay");
    assert_eq!(WATCHER_PROTOCOL, "selo.watcher");
    assert_eq!(<WitnessProbe as RemoteActor>::PROTOCOL, WITNESS_PROTOCOL);
    assert_eq!(
        <RegistrarProbe as RemoteActor>::PROTOCOL,
        REGISTRAR_PROTOCOL
    );
    assert_eq!(
        <MailboxProbe as RemoteActor>::PROTOCOL,
        DEVICE_MAILBOX_PROTOCOL
    );
    assert_eq!(<WatcherProbe as RemoteActor>::PROTOCOL, WATCHER_PROTOCOL);
}

#[test]
fn mutability_follows_the_receiver_of_each_method() {
    assert_eq!(
        WitnessProbe::operation_mutability("submit_event"),
        Some(OperationMutability::Mutating)
    );
    assert_eq!(
        WitnessProbe::operation_mutability("query_kel_range"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        RegistrarProbe::operation_mutability("claim_handle"),
        Some(OperationMutability::Mutating)
    );
    assert_eq!(
        RegistrarProbe::operation_mutability("resolve_handle"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        WatcherProbe::operation_mutability("duplicity_standing"),
        Some(OperationMutability::ReadOnly)
    );
    for method in ["enqueue", "fetch_batch", "ack_up_to"] {
        assert_eq!(
            MailboxProbe::operation_mutability(method),
            Some(OperationMutability::Mutating)
        );
        assert_eq!(
            MailboxProbe::operation_permission(method),
            Some(OperationPermission::Send)
        );
    }
    assert_eq!(WitnessProbe::operation_mutability("delete_kel"), None);
    assert_eq!(WitnessProbe::operation_permission("delete_kel"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn witness_contract_runs_through_reply_handle_and_read_only_query() -> TestOutcome {
    let app = App::new().actor(WitnessProbe::default()).start().await?;
    let witness: ActorRef<WitnessProbe> = app.actor();
    let caller = ControllerAid::parse(CONTROLLER)?;

    for fill in 1..=3_u8 {
        let event = frame(usize::from(fill) * 100, fill)?;
        assert_eq!(
            witness
                .submit_event(context(&caller)?, event.clone())
                .await?,
            Ok(WitnessAck::Receipted { receipt: event })
        );
    }
    assert_eq!(
        witness
            .submit_event(context(&caller)?, frame(100, 1)?)
            .await?,
        Err(WitnessRefusal::InvalidEvent)
    );

    let first_two = witness
        .query_kel_range(
            context(&caller)?,
            KelRangeQuery {
                subject: caller.clone(),
                from_sn: SequenceNo::ZERO,
                limit: KelRangeLimit::new(2)?,
            },
        )
        .await?;
    assert_eq!(
        first_two,
        Ok(KelRange {
            frames: FrameBatch::new(vec![frame(100, 1)?, frame(200, 2)?])?,
            completeness: RangeCompleteness::More {
                resume_from: SequenceNo::new(2),
            },
        })
    );
    let rest = witness
        .query_kel_range(
            context(&caller)?,
            KelRangeQuery {
                subject: caller,
                from_sn: SequenceNo::new(2),
                limit: KelRangeLimit::new(64)?,
            },
        )
        .await?;
    assert_eq!(
        rest,
        Ok(KelRange {
            frames: FrameBatch::new(vec![frame(300, 3)?])?,
            completeness: RangeCompleteness::Complete,
        })
    );
    app.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registrar_contract_refuses_a_second_holder() -> TestOutcome {
    let app = App::new().actor(RegistrarProbe::default()).start().await?;
    let registrar: ActorRef<RegistrarProbe> = app.actor();
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let alice = ControllerAid::parse(CONTROLLER)?;
    let mallory = ControllerAid::parse(OTHER_CONTROLLER)?;

    assert_eq!(
        registrar.resolve_handle(handle.clone()).await?,
        HandleResolution::Unclaimed
    );
    assert_eq!(
        registrar
            .claim_handle(HandleClaim {
                handle: handle.clone(),
                controller: alice.clone(),
                root_signed_reply: frame(256, 0x0A)?,
            })
            .await?,
        Ok(HandleClaimReceipt {
            handle: handle.clone(),
            controller: alice.clone(),
        })
    );
    assert_eq!(
        registrar
            .claim_handle(HandleClaim {
                handle: handle.clone(),
                controller: mallory,
                root_signed_reply: frame(256, 0x0B)?,
            })
            .await?,
        Err(RegistrarRefusal::HandleTaken {
            holder: alice.clone()
        })
    );
    assert_eq!(
        registrar.resolve_handle(handle.clone()).await?,
        HandleResolution::Claimed {
            record: Box::new(VerifiedHandleRecord {
                handle,
                controller: alice,
                root_signed_reply: frame(256, 0x0A)?,
            }),
        }
    );
    app.shutdown().await?;
    Ok(())
}

fn envelope(said: &str, fill: u8) -> Result<MailboxEnqueue, Box<dyn std::error::Error>> {
    Ok(MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(said)?,
        command_id: CommandSaid::parse(SAID_TWO)?,
        sealed_envelope: frame(1_024, fill)?,
        sealed_push_teaser: None,
        wake_class: WakeClass::UserActionRequired,
    })
}

/// Three devices on two workers: at least two devices share one worker's state, so every
/// assertion below holds only if the queues are told apart by the routed device identifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_contract_keeps_devices_apart_on_a_shared_worker() -> TestOutcome {
    let app = App::new()
        .actor(
            MailboxProbe::default()
                .keyed_workers::<DeviceNodeAid>(2)
                .bindings(NonZeroUsize::new(4).ok_or("bindings")?)
                .retention(KeyRetentionPolicy::EvictIdleLru)
                .supervise(),
        )
        .start()
        .await?;
    let mailboxes: KeyedPoolRef<MailboxProbe, DeviceNodeAid> = app.keyed_pool();
    let phone = DeviceNodeAid::parse(PHONE)?;
    let laptop = DeviceNodeAid::parse(LAPTOP)?;
    let tablet = DeviceNodeAid::parse(TABLET)?;
    let sender = ControllerAid::parse(CONTROLLER)?;
    let all = MailboxFetch {
        after_seq: MailboxSeq::START,
        limit: MailboxFetchLimit::new(64)?,
    };

    for device in [&phone, &laptop, &tablet] {
        assert_eq!(
            mailboxes
                .for_key(device.clone())
                .enqueue(context(&sender)?, device.clone(), envelope(SAID_ONE, 0x01)?)
                .await?,
            Ok(RelayEnqueueReceipt {
                seq: MailboxSeq::new(1),
                disposition: EnqueueDisposition::Enqueued,
            })
        );
    }
    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .enqueue(context(&sender)?, phone.clone(), envelope(SAID_ONE, 0x01)?)
            .await?,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::new(1),
            disposition: EnqueueDisposition::Deduplicated,
        })
    );
    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .enqueue(context(&sender)?, phone.clone(), envelope(SAID_TWO, 0x02)?)
            .await?,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::new(2),
            disposition: EnqueueDisposition::Enqueued,
        })
    );

    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .ack_up_to(context(&sender)?, phone.clone(), MailboxSeq::new(1))
            .await?,
        Ok(RelayAckReceipt {
            acked_through: MailboxSeq::new(1),
        })
    );
    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .fetch_batch(context(&sender)?, phone.clone(), all)
            .await?,
        Ok(MailboxBatch::new(vec![RelayQueuedItem {
            seq: MailboxSeq::new(2),
            envelope_said: EnvelopeSaid::parse(SAID_TWO)?,
            sealed_envelope: frame(1_024, 0x02)?,
        }])?)
    );
    for device in [laptop, tablet] {
        assert_eq!(
            mailboxes
                .for_key(device.clone())
                .fetch_batch(context(&sender)?, device, all)
                .await?,
            Ok(MailboxBatch::new(vec![RelayQueuedItem {
                seq: MailboxSeq::new(1),
                envelope_said: EnvelopeSaid::parse(SAID_ONE)?,
                sealed_envelope: frame(1_024, 0x01)?,
            }])?)
        );
    }
    app.shutdown().await?;
    Ok(())
}

/// One worker serves both devices, so the refusals below are about the stranger's own
/// queue and not about an idle worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_contract_refuses_a_recipient_with_no_queue() -> TestOutcome {
    let app = App::new()
        .actor(
            MailboxProbe::default()
                .keyed_workers::<DeviceNodeAid>(1)
                .supervise(),
        )
        .start()
        .await?;
    let mailboxes: KeyedPoolRef<MailboxProbe, DeviceNodeAid> = app.keyed_pool();
    let phone = DeviceNodeAid::parse(PHONE)?;
    let stranger = DeviceNodeAid::parse(STRANGER)?;
    let sender = ControllerAid::parse(CONTROLLER)?;

    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .enqueue(context(&sender)?, phone, envelope(SAID_ONE, 0x01)?)
            .await?,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::new(1),
            disposition: EnqueueDisposition::Enqueued,
        })
    );
    assert_eq!(
        mailboxes
            .for_key(stranger.clone())
            .ack_up_to(context(&sender)?, stranger.clone(), MailboxSeq::new(1))
            .await?,
        Err(RelayRefusal::UnknownRecipient)
    );
    assert_eq!(
        mailboxes
            .for_key(stranger.clone())
            .fetch_batch(
                context(&sender)?,
                stranger,
                MailboxFetch {
                    after_seq: MailboxSeq::START,
                    limit: MailboxFetchLimit::new(64)?,
                },
            )
            .await?,
        Err(RelayRefusal::UnknownRecipient)
    );
    app.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_contract_reports_standing_per_controller() -> TestOutcome {
    let app = App::new().actor(WatcherProbe::default()).start().await?;
    let watcher: ActorRef<WatcherProbe> = app.actor();
    let seen = ControllerAid::parse(CONTROLLER)?;
    let unseen = ControllerAid::parse(OTHER_CONTROLLER)?;

    assert_eq!(
        watcher.duplicity_standing(seen.clone()).await?,
        Err(WatcherRefusal::Unavailable)
    );
    watcher.observe(seen.clone(), SequenceNo::new(9)).await?;
    assert_eq!(
        watcher.duplicity_standing(seen).await?,
        Ok(DuplicityStanding::Consistent {
            observed_through: SequenceNo::new(9),
        })
    );
    assert_eq!(
        watcher.duplicity_standing(unseen).await?,
        Ok(DuplicityStanding::Unobserved)
    );
    app.shutdown().await?;
    Ok(())
}
