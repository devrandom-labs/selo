//! The Selo contracts under the `#[bombay::actor(remote = "..", wire = "binary")]` surface of
//! `bombay-rs 0.20`, first on one node and then across a loopback mTLS mesh of
//! `SeloMeshIdentity` nodes: `.expose()` and `.expose_keyed()` dispatch, the verified
//! `CallContext` and its forwarding gateway, read-only fan-out, largest-size frames and
//! full batches on the binary wire, delegation enforced on live requests, and topic
//! admission.

mod loopback;
mod probes;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::num::{NonZeroU64, NonZeroUsize};
use std::time::Duration;

use bombay::ports::identity::{
    AuthorizationDenial, CallerSession, OperationPermission, PrincipalAid, RuntimeSessionId,
    TopicName,
};
use bombay::prelude::*;
use bombay::remote::{
    CollectionCompleteness, FanOutReadOptions, OperationMutability, TopicPublisherConfig,
    TopicReplayCompleteness, TopicSubscriberGate, TopicSubscriptionAdmission,
};
use bytes::Bytes;
use loopback::sealing::SealedCommand;
use loopback::{
    CALL_TIMEOUT, Deployment, DeviceMesh, Fallible, GATEWAY_SEED, GrantedOperation, HOST_SEED,
    InfraMesh, LAPTOP_SEED, PHONE_SEED, PUSH_SEED, Placement, TestOutcome, UNGRANTED_SEED,
    WATCHER_SEED, infra_node,
};
use probes::{MailboxProbe, ObservedCall, RegistrarProbe, WatcherProbe, WitnessProbe};
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, DuplicityStanding, EnqueueDisposition, FrameBatch, HandleClaim,
    HandleClaimReceipt, HandleResolution, KelRange, KelRangeLimit, KelRangeQuery,
    MAX_FRAME_BATCH_BYTES, MAX_FRAME_BATCH_ITEMS, MailboxBatch, MailboxCursor, MailboxEnqueue,
    MailboxFetch, MailboxFetchLimit, MailboxSeq, NormalizedHandle, REGISTRAR_PROTOCOL,
    RELAY_WAKE_SIGNAL_TOPIC, RangeCompleteness, RegistrarRefusal, RelayAckReceipt,
    RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal, SeloIdentityError, SeloTopic,
    VerifiedHandleRecord, WATCHER_PROTOCOL, WITNESS_PROTOCOL, WatcherRefusal, WitnessAck,
    WitnessReceipted, WitnessRefusal, controller_mesh_principal, device_principal,
};
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeSaid,
    HIGH_ASSURANCE_MAX_FRAME_BYTES, SealedRelayEnvelope, SenderAid, SequenceNo, WakeClass,
};
use tokio::time::{Instant, sleep};

const CONTROLLER: &str = "EGhvc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_CONTROLLER: &str = "EHJvdXRlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PHONE: &str = "EG5vYm9keQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LAPTOP: &str = "EGxhcHRvcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TABLET: &str = "EHRhYmxldAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const STRANGER: &str = "EHN0cmFuZ2VyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SAID_ONE: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
const SAID_TWO: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC";
const SECOND: MailboxSeq = MailboxSeq::new(match NonZeroU64::new(2) {
    Some(position) => position,
    None => unreachable!(),
});
/// How long a caller keeps asking while the mesh is still discovering its target.
const DISCOVERY_DEADLINE: Duration = Duration::from_secs(30);
const DISCOVERY_PAUSE: Duration = Duration::from_millis(50);
/// A reply this fast waited out no timeout on its path: the shortest is the five seconds a
/// gateway allows a forwarded call.
const PROMPT_REPLY: Duration = Duration::from_secs(2);

fn frame(len: usize, fill: u8) -> Fallible<CesrFrame> {
    Ok(CesrFrame::new(Bytes::from(vec![fill; len]))?)
}

/// A frame of the largest size the mesh carries.
fn largest_frame(fill: u8) -> Fallible<CesrFrame> {
    frame(HIGH_ASSURANCE_MAX_FRAME_BYTES, fill)
}

fn call_from(principal: PrincipalAid) -> Fallible<CallContext> {
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("probe-runtime"))
        .map_err(|err| format!("invalid runtime session id: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
}

fn controller_call(controller: &ControllerAid) -> Fallible<CallContext> {
    call_from(controller_mesh_principal(controller)?)
}

fn device_call(device: &DeviceNodeAid) -> Fallible<CallContext> {
    call_from(device_principal(device)?)
}

#[test]
fn probes_answer_on_the_selo_protocol_names() {
    assert_eq!(WITNESS_PROTOCOL, "selo.witness");
    assert_eq!(REGISTRAR_PROTOCOL, "selo.registrar");
    assert_eq!(DEVICE_MAILBOX_PROTOCOL, "selo.relay");
    assert_eq!(WATCHER_PROTOCOL, "selo.watcher");
    assert_eq!(<WitnessProbe as RemoteProtocol>::PROTOCOL, WITNESS_PROTOCOL);
    assert_eq!(
        <RegistrarProbe as RemoteProtocol>::PROTOCOL,
        REGISTRAR_PROTOCOL
    );
    assert_eq!(
        <MailboxProbe as RemoteProtocol>::PROTOCOL,
        DEVICE_MAILBOX_PROTOCOL
    );
    assert_eq!(<WatcherProbe as RemoteProtocol>::PROTOCOL, WATCHER_PROTOCOL);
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

fn range_from(subject: &ControllerAid, from_sn: SequenceNo, limit: u16) -> Fallible<KelRangeQuery> {
    Ok(KelRangeQuery {
        subject: subject.clone(),
        from_sn,
        limit: KelRangeLimit::new(limit)?,
    })
}

fn range_of(frames: Vec<CesrFrame>, completeness: RangeCompleteness) -> Fallible<KelRange> {
    Ok(KelRange::new(FrameBatch::new(frames)?, completeness)?)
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
                .submit_event(controller_call(&caller)?, event.clone())
                .await?,
            Ok(WitnessAck::Receipted { receipt: event })
        );
    }
    assert_eq!(
        witness
            .submit_event(controller_call(&caller)?, frame(100, 1)?)
            .await?,
        Err(WitnessRefusal::InvalidEvent)
    );

    assert_eq!(
        witness
            .query_kel_range(range_from(&caller, SequenceNo::ZERO, 2)?)
            .await?,
        Ok(range_of(
            vec![frame(100, 1)?, frame(200, 2)?],
            RangeCompleteness::More {
                resume_from: SequenceNo::new(2),
            },
        )?)
    );
    assert_eq!(
        witness
            .query_kel_range(range_from(&caller, SequenceNo::new(2), 64)?)
            .await?,
        Ok(range_of(vec![frame(300, 3)?], RangeCompleteness::Complete)?)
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

/// `len` bytes that carry a sealed relay frame's outer header and filler after it.
fn sealed_envelope(len: usize, fill: u8) -> Fallible<SealedRelayEnvelope> {
    let mut wire = vec![fill; len];
    if let Some(header) = wire.get_mut(..2) {
        header.copy_from_slice(&[0x01, 0x01]);
    }
    Ok(SealedRelayEnvelope::from_bytes(Bytes::from(wire))?)
}

fn envelope_of(
    recipient_node: &DeviceNodeAid,
    said: &str,
    sealed_envelope: SealedRelayEnvelope,
) -> Fallible<MailboxEnqueue> {
    Ok(MailboxEnqueue {
        envelope_said: EnvelopeSaid::parse(said)?,
        recipient_node: recipient_node.clone(),
        sender_aid: SenderAid::from(ControllerAid::parse(CONTROLLER)?),
        command_said: CommandSaid::parse(SAID_TWO)?,
        wake_class: WakeClass::UserActionRequired,
        sealed_envelope,
        collapse_key: None,
        push_teaser: None,
    })
}

fn envelope(recipient_node: &DeviceNodeAid, said: &str, fill: u8) -> Fallible<MailboxEnqueue> {
    envelope_of(recipient_node, said, sealed_envelope(2_048, fill)?)
}

fn everything_queued() -> Fallible<MailboxFetch> {
    Ok(MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(64)?,
    })
}

const fn stored_at(seq: MailboxSeq) -> RelayEnqueueReceipt {
    RelayEnqueueReceipt {
        seq,
        disposition: EnqueueDisposition::Enqueued,
    }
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

    for device in [&phone, &laptop, &tablet] {
        assert_eq!(
            mailboxes
                .for_key(device.clone())
                .enqueue(device.clone(), envelope(device, SAID_ONE, 0x01)?)
                .await?,
            Ok(stored_at(MailboxSeq::FIRST))
        );
    }
    let phone_mailbox = mailboxes.for_key(phone.clone());
    assert_eq!(
        phone_mailbox
            .enqueue(phone.clone(), envelope(&phone, SAID_ONE, 0x01)?)
            .await?,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Deduplicated,
        })
    );
    assert_eq!(
        phone_mailbox
            .enqueue(phone.clone(), envelope(&phone, SAID_TWO, 0x02)?)
            .await?,
        Ok(stored_at(SECOND))
    );
    assert_eq!(
        phone_mailbox
            .ack_up_to(device_call(&phone)?, phone.clone(), MailboxSeq::FIRST)
            .await?,
        Ok(RelayAckReceipt {
            acked_through: MailboxSeq::FIRST,
        })
    );
    assert_eq!(
        phone_mailbox
            .fetch_batch(device_call(&phone)?, phone.clone(), everything_queued()?)
            .await?,
        Ok(MailboxBatch::new(vec![
            envelope(&phone, SAID_TWO, 0x02)?.queued_at(SECOND)
        ])?)
    );
    for device in [laptop, tablet] {
        assert_eq!(
            mailboxes
                .for_key(device.clone())
                .fetch_batch(device_call(&device)?, device.clone(), everything_queued()?)
                .await?,
            Ok(MailboxBatch::new(vec![
                envelope(&device, SAID_ONE, 0x01)?.queued_at(MailboxSeq::FIRST)
            ])?)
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

    assert_eq!(
        mailboxes
            .for_key(phone.clone())
            .enqueue(phone.clone(), envelope(&phone, SAID_ONE, 0x01)?)
            .await?,
        Ok(stored_at(MailboxSeq::FIRST))
    );
    assert_eq!(
        mailboxes
            .for_key(stranger.clone())
            .ack_up_to(device_call(&stranger)?, stranger.clone(), MailboxSeq::FIRST)
            .await?,
        Err(RelayRefusal::UnknownRecipient)
    );
    assert_eq!(
        mailboxes
            .for_key(stranger.clone())
            .fetch_batch(device_call(&stranger)?, stranger, everything_queued()?)
            .await?,
        Err(RelayRefusal::UnknownRecipient)
    );
    app.shutdown().await?;
    Ok(())
}

/// Every caller that is not the mailbox's own device: another device, a controller, and an
/// infrastructure node.
fn callers_that_do_not_own(mailbox: &DeviceNodeAid) -> Fallible<Vec<CallContext>> {
    let other_device = DeviceNodeAid::parse(LAPTOP)?;
    assert_ne!(&other_device, mailbox);
    Ok(vec![
        device_call(&other_device)?,
        controller_call(&ControllerAid::parse(CONTROLLER)?)?,
        call_from(PrincipalAid::from(infra_node(WATCHER_SEED)?))?,
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_contract_admits_only_its_own_device_to_fetch_or_acknowledge() -> TestOutcome {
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
    let phone_mailbox = mailboxes.for_key(phone.clone());
    let queued = envelope(&phone, SAID_ONE, 0x01)?;
    assert_eq!(
        phone_mailbox.enqueue(phone.clone(), queued.clone()).await?,
        Ok(stored_at(MailboxSeq::FIRST))
    );

    for snooper in callers_that_do_not_own(&phone)? {
        assert_eq!(
            phone_mailbox
                .fetch_batch(snooper, phone.clone(), everything_queued()?)
                .await?,
            Err(RelayRefusal::UnauthorizedCaller)
        );
    }
    for snooper in callers_that_do_not_own(&phone)? {
        assert_eq!(
            phone_mailbox
                .ack_up_to(snooper, phone.clone(), MailboxSeq::FIRST)
                .await?,
            Err(RelayRefusal::UnauthorizedCaller)
        );
    }
    assert_eq!(
        phone_mailbox
            .fetch_batch(device_call(&phone)?, phone.clone(), everything_queued()?)
            .await?,
        Ok(MailboxBatch::new(vec![
            queued.queued_at(MailboxSeq::FIRST)
        ])?)
    );
    app.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_contract_refuses_an_envelope_sealed_to_another_device() -> TestOutcome {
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
    let laptop = DeviceNodeAid::parse(LAPTOP)?;

    assert_eq!(
        mailboxes
            .for_key(laptop.clone())
            .enqueue(laptop.clone(), envelope(&phone, SAID_ONE, 0x01)?)
            .await?,
        Err(RelayRefusal::MisroutedEnvelope)
    );
    // The refused envelope opened no mailbox for the device it was offered to.
    assert_eq!(
        mailboxes
            .for_key(laptop.clone())
            .fetch_batch(device_call(&laptop)?, laptop, everything_queued()?)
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

type MeshCallError = RemoteCallError<SeloIdentityError>;
type InfraWitness = RemoteRef<WitnessProbe, InfraMesh>;
type DeviceRelay = RemoteRef<MailboxProbe, DeviceMesh>;

/// Ask again while the mesh has not answered, then settle on the first value or signed
/// denial it returns.
///
/// Only read-only or caller-private calls go through here, so a repeat changes nothing.
async fn once_answered<Output, Call, Pending>(call: Call) -> Result<Output, Box<MeshCallError>>
where
    Call: Fn() -> Pending,
    Pending: Future<Output = Result<Output, MeshCallError>>,
{
    let deadline = Instant::now() + DISCOVERY_DEADLINE;
    loop {
        match call().await {
            Err(RemoteCallError::Refused(_) | RemoteCallError::Uncertain(_))
                if Instant::now() < deadline =>
            {
                sleep(DISCOVERY_PAUSE).await;
            }
            settled => return settled.map_err(Box::new),
        }
    }
}

/// The denial the responder signed for a call it did not admit.
fn denial_of<Output: Debug>(
    outcome: Result<Output, Box<MeshCallError>>,
) -> Fallible<AuthorizationDenial> {
    match outcome.map_err(|unanswered| *unanswered) {
        Err(RemoteCallError::Denied(denial)) => Ok(denial),
        other => Err(format!("expected a signed denial, got {other:?}").into()),
    }
}

/// Mesh identity of an infrastructure node that presents a grant for whatever it calls.
fn node_of(deployment: &Deployment, seed_byte: u8, placement: Placement) -> Fallible<InfraMesh> {
    deployment.infra_mesh(seed_byte, placement, GrantedOperation::Requested)
}

fn whole_log(subject: &ControllerAid) -> Fallible<KelRangeQuery> {
    range_from(subject, SequenceNo::ZERO, 64)
}

fn receipted(event: &CesrFrame) -> WitnessAck {
    WitnessAck::Receipted {
        receipt: event.clone(),
    }
}

fn frame_bytes(range: &KelRange) -> usize {
    range
        .frames()
        .frames()
        .iter()
        .map(|frame| frame.as_bytes().len())
        .sum()
}

/// Every reply a witness gives to `asked` and to the queries that continue it.
async fn paged_log(witness: &InfraWitness, asked: KelRangeQuery) -> Fallible<Vec<KelRange>> {
    let mut replies = Vec::new();
    let mut next = Some(asked);
    while let Some(query) = next {
        let reply = witness.query_kel_range(query.clone()).await??;
        next = reply.next_query(&query)?;
        replies.push(reply);
    }
    Ok(replies)
}

/// A caller one hop from the witness: 128 KiB events in, the log back in two replies because
/// the first is filled to its byte bound, each reply prompt, and the actor sees the caller
/// the mesh verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_pages_largest_events_to_the_caller_the_mesh_verified() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(WitnessProbe::default().expose())
        .start()
        .await?;
    let watcher = App::new()
        .identity(node_of(&deployment, WATCHER_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let witness = watcher
        .remote::<WitnessProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let everything = whole_log(deployment.controller())?;

    assert_eq!(
        once_answered(|| witness.query_kel_range(everything.clone())).await?,
        Ok(range_of(Vec::new(), RangeCompleteness::Complete)?)
    );
    let half = HIGH_ASSURANCE_MAX_FRAME_BYTES / 2;
    let [first, second, third] = [largest_frame(1)?, frame(half, 2)?, largest_frame(3)?];
    for event in [&first, &second, &third] {
        assert_eq!(
            witness.submit_event(event.clone()).await?,
            Ok(receipted(event))
        );
    }
    assert_eq!(
        witness.submit_event(first.clone()).await?,
        Err(WitnessRefusal::InvalidEvent)
    );
    let filled = range_of(
        vec![first, second],
        RangeCompleteness::More {
            resume_from: SequenceNo::new(2),
        },
    )?;
    assert_eq!(frame_bytes(&filled), MAX_FRAME_BATCH_BYTES);
    let asked = Instant::now();
    assert_eq!(
        paged_log(&witness, everything).await?,
        vec![filled, range_of(vec![third], RangeCompleteness::Complete)?]
    );
    assert!(asked.elapsed() < PROMPT_REPLY);

    let served: ActorRef<WitnessProbe> = host.actor();
    assert_eq!(
        served.submitters().await?,
        vec![ObservedCall::direct(&infra_node(WATCHER_SEED)?); 4]
    );
    watcher.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

/// A caller two hops from the witness: the gateway relays a 128 KiB event in and a
/// three-frame range filled to its byte bound out, and the actor is told both who called
/// and which gateway relayed the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_relays_largest_events_and_the_witness_sees_who_called_through_it() -> TestOutcome
{
    let deployment = Deployment::establish()?;
    let gateway = App::new()
        .identity(node_of(&deployment, GATEWAY_SEED, Placement::Listening)?)
        .enable_forwarding()
        .start()
        .await?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Connecting)?)
        .actor(WitnessProbe::default().expose())
        .start()
        .await?;
    let watcher = App::new()
        .identity(node_of(&deployment, WATCHER_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let direct = watcher
        .remote::<WitnessProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let relayed = watcher
        .remote::<WitnessProbe>(infra_node(HOST_SEED)?)
        .via(infra_node(GATEWAY_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let everything = whole_log(deployment.controller())?;
    let nothing = range_of(Vec::new(), RangeCompleteness::Complete)?;

    assert_eq!(
        once_answered(|| relayed.query_kel_range(everything.clone())).await?,
        Ok(nothing.clone())
    );
    assert_eq!(
        once_answered(|| direct.query_kel_range(everything.clone())).await?,
        Ok(nothing)
    );
    let quarter = HIGH_ASSURANCE_MAX_FRAME_BYTES / 4;
    let [first, second, third] = [largest_frame(1)?, frame(quarter, 2)?, frame(quarter, 3)?];
    assert_eq!(
        relayed.submit_event(first.clone()).await?,
        Ok(receipted(&first))
    );
    assert_eq!(
        direct.submit_event(second.clone()).await?,
        Ok(receipted(&second))
    );
    assert_eq!(
        relayed.submit_event(third.clone()).await?,
        Ok(receipted(&third))
    );
    let whole = range_of(vec![first, second, third], RangeCompleteness::Complete)?;
    assert_eq!(frame_bytes(&whole), MAX_FRAME_BATCH_BYTES);
    let asked = Instant::now();
    assert_eq!(relayed.query_kel_range(everything).await?, Ok(whole));
    assert!(asked.elapsed() < PROMPT_REPLY);

    let (caller, relay) = (infra_node(WATCHER_SEED)?, infra_node(GATEWAY_SEED)?);
    let served: ActorRef<WitnessProbe> = host.actor();
    assert_eq!(
        served.submitters().await?,
        vec![
            ObservedCall::relayed(&caller, &relay),
            ObservedCall::direct(&caller),
            ObservedCall::relayed(&caller, &relay),
        ]
    );
    watcher.shutdown().await?;
    host.shutdown().await?;
    gateway.shutdown().await?;
    Ok(())
}

/// One read-only query fanned out to two witnesses: each answers from its own log, bound to
/// the node that answered, and the collection reports that both settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fanned_out_query_collects_the_log_each_witness_holds() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let gateway = App::new()
        .identity(node_of(&deployment, GATEWAY_SEED, Placement::Listening)?)
        .actor(WitnessProbe::default().expose())
        .start()
        .await?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Connecting)?)
        .actor(WitnessProbe::default().expose())
        .start()
        .await?;
    let watcher = App::new()
        .identity(node_of(&deployment, WATCHER_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let everything = whole_log(deployment.controller())?;
    let witnesses = [
        (infra_node(GATEWAY_SEED)?, largest_frame(1)?),
        (infra_node(HOST_SEED)?, largest_frame(2)?),
    ];
    for (node, event) in &witnesses {
        let witness = watcher
            .remote::<WitnessProbe>(node.clone())
            .with_timeout(CALL_TIMEOUT);
        assert_eq!(
            once_answered(|| witness.query_kel_range(everything.clone())).await?,
            Ok(range_of(Vec::new(), RangeCompleteness::Complete)?)
        );
        assert_eq!(
            witness.submit_event(event.clone()).await?,
            Ok(receipted(event))
        );
    }

    let collected = watcher
        .remote_fan_out::<WitnessProbe>(
            witnesses
                .iter()
                .map(|(node, _event)| node.clone())
                .collect(),
        )?
        .with_options(FanOutReadOptions::standard().with_timeout(CALL_TIMEOUT)?)
        .query_kel_range(everything)
        .await?;
    let held = witnesses
        .iter()
        .map(|(node, event)| {
            let log = range_of(vec![event.clone()], RangeCompleteness::Complete)?;
            Ok((node.to_qb64(), Ok(log)))
        })
        .collect::<Fallible<BTreeMap<String, Result<KelRange, WitnessRefusal>>>>()?;
    assert_eq!(collected.replies.len(), 2);
    assert_eq!(
        collected
            .replies
            .into_iter()
            .map(|reply| (reply.responder.host.node.to_qb64(), reply.output))
            .collect::<BTreeMap<String, Result<KelRange, WitnessRefusal>>>(),
        held
    );
    assert_eq!(collected.denials, Vec::new());
    assert_eq!(
        collected
            .failures
            .iter()
            .map(|failure| failure.peer.to_qb64())
            .collect::<Vec<String>>(),
        Vec::<String>::new()
    );
    assert_eq!(collected.completeness, CollectionCompleteness::Complete);
    watcher.shutdown().await?;
    host.shutdown().await?;
    gateway.shutdown().await?;
    Ok(())
}

/// Before any envelope is queued a device's own mailbox does not exist; the answer also
/// shows the relay is reachable.
async fn mailbox_is_unopened(relay: &DeviceRelay, device: &DeviceNodeAid) -> TestOutcome {
    let everything = everything_queued()?;
    assert_eq!(
        once_answered(|| relay.fetch_batch(device.clone(), everything)).await?,
        Err(RelayRefusal::UnknownRecipient)
    );
    Ok(())
}

/// The laptop offers the phone's command first to its own mailbox, then to the phone's.
async fn laptop_delivers_to_the_phone_alone(
    as_laptop: &DeviceRelay,
    deployment: &Deployment,
    command: &SealedCommand,
) -> TestOutcome {
    assert_eq!(
        as_laptop
            .enqueue(deployment.laptop().clone(), command.enqueue.clone())
            .await?,
        Err(RelayRefusal::MisroutedEnvelope)
    );
    assert_eq!(
        as_laptop
            .enqueue(deployment.phone().clone(), command.enqueue.clone())
            .await?,
        Ok(stored_at(MailboxSeq::FIRST))
    );
    Ok(())
}

/// The laptop is a verified device of the same controller, and still neither reads nor
/// acknowledges the phone's mailbox.
async fn laptop_is_refused_the_phone_mailbox(
    as_laptop: &DeviceRelay,
    phone: &DeviceNodeAid,
) -> TestOutcome {
    assert_eq!(
        as_laptop
            .fetch_batch(phone.clone(), everything_queued()?)
            .await?,
        Err(RelayRefusal::UnauthorizedCaller)
    );
    assert_eq!(
        as_laptop
            .ack_up_to(phone.clone(), MailboxSeq::FIRST)
            .await?,
        Err(RelayRefusal::UnauthorizedCaller)
    );
    Ok(())
}

/// The phone fetches the command the laptop's refused acknowledgement left in place, opens
/// it with its own keys, and acknowledges it away.
async fn phone_opens_and_acknowledges(
    as_phone: &DeviceRelay,
    deployment: &Deployment,
    command: &SealedCommand,
) -> TestOutcome {
    let phone = deployment.phone();
    let queued = command.enqueue.queued_at(MailboxSeq::FIRST);
    assert_eq!(
        as_phone
            .fetch_batch(phone.clone(), everything_queued()?)
            .await?,
        Ok(MailboxBatch::new(vec![queued.clone()])?)
    );
    assert_eq!(
        command.opened_by_the_phone(deployment, &queued)?,
        command.plaintext
    );
    assert_eq!(
        as_phone.ack_up_to(phone.clone(), MailboxSeq::FIRST).await?,
        Ok(RelayAckReceipt {
            acked_through: MailboxSeq::FIRST,
        })
    );
    assert_eq!(
        as_phone
            .fetch_batch(phone.clone(), everything_queued()?)
            .await?,
        Ok(MailboxBatch::new(Vec::new())?)
    );
    Ok(())
}

/// Two devices of one controller on a key-routed relay: a largest-size sealed command
/// reaches only the mailbox it is addressed to, only that device reads or acknowledges it,
/// and what the device opens is what the controller sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_serves_a_sealed_command_only_to_the_device_it_is_addressed_to() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(
            MailboxProbe::default()
                .keyed_workers::<DeviceNodeAid>(2)
                .supervise()
                .expose_keyed(),
        )
        .start()
        .await?;
    let phone_app = App::new()
        .identity(deployment.device_mesh(deployment.phone(), PHONE_SEED)?)
        .start()
        .await?;
    let laptop_app = App::new()
        .identity(deployment.device_mesh(deployment.laptop(), LAPTOP_SEED)?)
        .start()
        .await?;
    let as_phone = phone_app
        .remote::<MailboxProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let as_laptop = laptop_app
        .remote::<MailboxProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let command = SealedCommand::seal(&deployment)?;
    assert_eq!(
        command.enqueue.sealed_envelope.as_bytes().len(),
        HIGH_ASSURANCE_MAX_FRAME_BYTES
    );

    mailbox_is_unopened(&as_phone, deployment.phone()).await?;
    mailbox_is_unopened(&as_laptop, deployment.laptop()).await?;
    laptop_delivers_to_the_phone_alone(&as_laptop, &deployment, &command).await?;
    laptop_is_refused_the_phone_mailbox(&as_laptop, deployment.phone()).await?;
    phone_opens_and_acknowledges(&as_phone, &deployment, &command).await?;

    laptop_app.shutdown().await?;
    phone_app.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

/// As many 3 KiB envelopes as one batch holds, which is also as many sealed bytes as it
/// holds, each under its own identifier.
fn full_batch_of_envelopes(recipient_node: &DeviceNodeAid) -> Fallible<Vec<MailboxEnqueue>> {
    let sealed_len = MAX_FRAME_BATCH_BYTES / MAX_FRAME_BATCH_ITEMS;
    (0..MAX_FRAME_BATCH_ITEMS)
        .map(|index| {
            envelope_of(
                recipient_node,
                &format!("E{index:A>43}"),
                sealed_envelope(sealed_len, 0x5E)?,
            )
        })
        .collect()
}

/// A mailbox holding a batch that is full by count and by bytes at once returns all of it
/// in one reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_returns_a_batch_full_by_count_and_by_bytes_in_one_reply() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(
            MailboxProbe::default()
                .keyed_workers::<DeviceNodeAid>(2)
                .supervise()
                .expose_keyed(),
        )
        .start()
        .await?;
    let phone_app = App::new()
        .identity(deployment.device_mesh(deployment.phone(), PHONE_SEED)?)
        .start()
        .await?;
    let as_phone = phone_app
        .remote::<MailboxProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let phone = deployment.phone();
    mailbox_is_unopened(&as_phone, phone).await?;

    let envelopes = full_batch_of_envelopes(phone)?;
    assert_eq!(envelopes.len(), 64);
    assert_eq!(
        envelopes
            .iter()
            .map(|envelope| envelope.sealed_envelope.as_bytes().len())
            .sum::<usize>(),
        196_608
    );
    let mut queued = Vec::new();
    let mut next = Some(MailboxSeq::FIRST);
    for envelope in envelopes {
        let seq = next.ok_or("the mailbox ran out of positions")?;
        assert_eq!(
            as_phone.enqueue(phone.clone(), envelope.clone()).await?,
            Ok(stored_at(seq))
        );
        queued.push(envelope.queued_at(seq));
        next = seq.next();
    }
    assert_eq!(
        as_phone
            .fetch_batch(phone.clone(), everything_queued()?)
            .await?,
        Ok(MailboxBatch::new(queued)?)
    );

    phone_app.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

fn alice_claims(handle: &NormalizedHandle, controller: &ControllerAid) -> Fallible<HandleClaim> {
    Ok(HandleClaim {
        handle: handle.clone(),
        controller: controller.clone(),
        root_signed_reply: frame(256, 0x0A)?,
    })
}

/// A caller whose grant covers `resolve_handle` alone resolves, and the host denies its
/// `claim_handle` before the registrar runs; a caller granted the operation then claims the
/// same handle, which the denied call left unclaimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_denies_the_operation_a_presented_grant_does_not_cover() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(RegistrarProbe::default().expose())
        .start()
        .await?;
    let resolver = App::new()
        .identity(deployment.infra_mesh(
            WATCHER_SEED,
            Placement::Connecting,
            GrantedOperation::Only("resolve_handle"),
        )?)
        .start()
        .await?;
    let claimant = App::new()
        .identity(node_of(&deployment, PUSH_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let resolving = resolver
        .remote::<RegistrarProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let claiming = claimant
        .remote::<RegistrarProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let claim = alice_claims(&handle, deployment.controller())?;

    assert_eq!(
        once_answered(|| resolving.resolve_handle(handle.clone())).await?,
        HandleResolution::Unclaimed
    );
    assert_eq!(
        denial_of(
            resolving
                .claim_handle(claim.clone())
                .await
                .map_err(Box::new)
        )?,
        AuthorizationDenial::Forbidden
    );
    assert_eq!(
        once_answered(|| claiming.resolve_handle(handle.clone())).await?,
        HandleResolution::Unclaimed
    );
    assert_eq!(
        claiming.claim_handle(claim.clone()).await?,
        Ok(HandleClaimReceipt {
            handle: handle.clone(),
            controller: deployment.controller().clone(),
        })
    );
    assert_eq!(
        claiming
            .claim_handle(HandleClaim {
                controller: ControllerAid::parse(OTHER_CONTROLLER)?,
                ..claim.clone()
            })
            .await?,
        Err(RegistrarRefusal::HandleTaken {
            holder: deployment.controller().clone(),
        })
    );
    assert_eq!(
        resolving.resolve_handle(handle.clone()).await?,
        HandleResolution::Claimed {
            record: Box::new(VerifiedHandleRecord {
                handle,
                controller: claim.controller,
                root_signed_reply: claim.root_signed_reply,
            }),
        }
    );

    claimant.shutdown().await?;
    resolver.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

/// A watcher reached over the mesh reports standing per controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watcher_reports_standing_per_controller_over_the_mesh() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(WatcherProbe::default().expose())
        .start()
        .await?;
    let caller = App::new()
        .identity(node_of(&deployment, WATCHER_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let watcher = caller
        .remote::<WatcherProbe>(infra_node(HOST_SEED)?)
        .with_timeout(CALL_TIMEOUT);
    let seen = deployment.controller().clone();
    let unseen = ControllerAid::parse(OTHER_CONTROLLER)?;

    assert_eq!(
        once_answered(|| watcher.duplicity_standing(seen.clone())).await?,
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

    caller.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

/// What a publisher answers a subscriber it admits to `topic` while nothing is buffered.
fn admitted_to(topic: SeloTopic) -> TopicSubscriptionAdmission {
    TopicSubscriptionAdmission {
        topic: topic.path().to_owned(),
        replayed: Vec::new(),
        completeness: TopicReplayCompleteness::Complete,
    }
}

/// The publisher gates both Selo topics. Only the infrastructure node the directory granted
/// the wake topic is admitted to it; that node on the topic it was not granted, a trusted
/// node with no grant, and a verified device are each denied by the publisher.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publisher_admits_only_the_granted_node_to_a_selo_topic() -> TestOutcome {
    let deployment = Deployment::establish()?;
    let host = App::new()
        .identity(node_of(&deployment, HOST_SEED, Placement::Listening)?)
        .actor(WatcherProbe::default().expose())
        .start()
        .await?;
    let gated = TopicPublisherConfig::standard()
        .with_subscriber_gate(TopicSubscriberGate::verified_no_replay());
    let wake = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let receipted = TopicName::try_from(SeloTopic::WitnessReceipted)?;
    let _wake_publisher = host
        .topic_publisher::<WatcherProbe, RelayWakeSignal, _>(wake.clone(), gated.clone())
        .await?;
    let _receipted_publisher = host
        .topic_publisher::<WatcherProbe, WitnessReceipted, _>(receipted.clone(), gated)
        .await?;
    let push = App::new()
        .identity(node_of(&deployment, PUSH_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let ungranted = App::new()
        .identity(node_of(&deployment, UNGRANTED_SEED, Placement::Connecting)?)
        .start()
        .await?;
    let phone = App::new()
        .identity(deployment.device_mesh(deployment.phone(), PHONE_SEED)?)
        .start()
        .await?;
    let publisher = infra_node(HOST_SEED)?;

    assert_eq!(
        once_answered(|| {
            push.request_topic_subscription_admission(&publisher, &wake, None, CALL_TIMEOUT)
        })
        .await?,
        admitted_to(SeloTopic::RelayWakeSignal)
    );
    assert_eq!(RELAY_WAKE_SIGNAL_TOPIC, "selo/relay/wake");
    assert_eq!(
        denial_of(
            once_answered(|| {
                push.request_topic_subscription_admission(
                    &publisher,
                    &receipted,
                    None,
                    CALL_TIMEOUT,
                )
            })
            .await
        )?,
        AuthorizationDenial::Forbidden
    );
    assert_eq!(
        denial_of(
            once_answered(|| {
                ungranted.request_topic_subscription_admission(
                    &publisher,
                    &wake,
                    None,
                    CALL_TIMEOUT,
                )
            })
            .await
        )?,
        AuthorizationDenial::Forbidden
    );
    assert_eq!(
        denial_of(
            once_answered(|| {
                phone.request_topic_subscription_admission(&publisher, &wake, None, CALL_TIMEOUT)
            })
            .await
        )?,
        AuthorizationDenial::Forbidden
    );

    phone.shutdown().await?;
    ungranted.shutdown().await?;
    push.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}
