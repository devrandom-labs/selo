//! Layer 4 `selo-node` integration & real mTLS mesh campaigns:
//! 1. Full `Durability::SyncAll` Fjall hub restart persistence across all 4 roles
//!    (KEL snapshots + receipts + truncated-KEL replay defense + handle ownership +
//!    BADA allowlists + E2EE mailboxes + live `Periodic` `EscrowSweepActor` TTL GC);
//! 2. Real mTLS Zenoh multi-node mesh (`MeshedHubNode` with `.expose()` + `.expose_keyed()` +
//!    live `selo/relay/wake` topic + `RemoteFanOutRef<WitnessIngress>` read-only fan-out +
//!    cross-device `UnauthorizedCaller` defect inversion).

mod mesh_support;

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::ports::identity::{
    ActorName, CallContext, CallerSession, NodeAid, OperationPermission, PrincipalAid,
    RuntimeSessionId, TopicName,
};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{App, AppLifecycle};
use bombay::remote::{ConfiguredIdentity, TopicRecv, TopicSubscriber};
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use mesh_support::{
    CALL_TIMEOUT, Fallible, GATEWAY_SEED, HUB_SEED, InfraMesh, LAPTOP_SEED, LoopbackDeployment,
    MeshHousehold, MeshPlacement, PHONE_SEED, PUSH_SEED, TestOutcome, custody, infra_aid,
    infra_key, infra_node,
};
use selo_actors::{
    ClockFault, EscrowLimits, MailboxOwnerRefusal, ReadReceipt, ReceiptCoordinate, ReceiptLookup,
    ResolveDeviceController, SoftwareWitnessSigner, StoreFault, StoreInstant,
    WitnessAdmissionPolicy, canonical_handle_claim_payload,
};
use selo_bombay::{
    DEVICE_DIRECTORY_ROLE, DeviceDirectoryPublication, DuplicityStanding, EnqueueDisposition,
    HandleClaim, HandleResolution, KelRangeLimit, KelRangeQuery, MailboxCursor, MailboxEnqueue,
    MailboxFetch, MailboxFetchLimit, MailboxSeq, NormalizedHandle, RangeCompleteness,
    RegistrarCutNotice, RegistrarRefusal, RelayRefusal, RelayWakeSignal, SeloTopic,
    TRUSTED_MAILBOX_SENDER_ROLE, VerifiedRegistrarCutNotice, WitnessAck, device_principal,
};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EnvelopeSaid, EventSaid, InceptionConfig,
    InfraNodeAid, KeyAlgorithm, RotationCommandId, RotationPlan, SenderAid, SequenceNo, Signer,
    SoftwareCustody, delegate_incept, finalize_rotation, incept, interact, prepare_rotation,
};
use selo_node::{
    HubNodeConfig, MeshDirectorySnapshot, NodeStorageLayout, RoleDirectoryWiring, RoutingMode,
    SideTables, WitnessRoleConfig, start_local_hub, start_meshed_hub,
    start_meshed_hub_with_directory,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::time::timeout;

static TEST_CLOCK_MS: AtomicU64 = AtomicU64::new(1_700_000_000_000);

fn controlled_clock() -> Result<StoreInstant, ClockFault> {
    let millis = TEST_CLOCK_MS.load(Ordering::Acquire);
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(millis))
}

async fn within<Work: Future>(work: Work) -> Fallible<Work::Output> {
    Ok(timeout(CALL_TIMEOUT, work).await?)
}

async fn within_step<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(CALL_TIMEOUT, work)
        .await
        .map_err(|_elapsed| format!("timed out after {CALL_TIMEOUT:?} in {label}").into())
}

#[derive(Default)]
struct PushSubscriberAnchor;

#[bombay::actor]
impl PushSubscriberAnchor {
    fn active(&self) -> bool {
        true
    }
}

#[derive(Clone)]
struct StaticDeviceControllers {
    owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for StaticDeviceControllers {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        known: Self,
        operation: ResolveDeviceController,
    ) -> impl Future<Output = Outcome<ResolveDeviceController, StoreFault>> + Send + 'static {
        ready(match known.owners.get(&operation.device) {
            Some(owner) => Outcome::Completed(owner.clone()),
            None => Outcome::Rejected {
                operation,
                reason: MailboxOwnerRefusal::UnknownDevice,
            },
        })
    }
}

fn call_context_for(principal_qb64: &str) -> Fallible<CallContext> {
    let principal: PrincipalAid = principal_qb64.parse()?;
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("selo-node-test"))
        .map_err(|err| format!("runtime id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
}

fn said_reply(route: &str, payload: &str, second: u8) -> Fallible<Vec<u8>> {
    let render = |size: usize, said: &str| {
        format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"2026-10-01T00:00:{second:02}.000000+00:00","r":"{route}","a":{payload}}}"#
        )
    };
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder).len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder).as_bytes(),
    )?
    .to_qb64();
    Ok(render(size, &said).into_bytes())
}

struct ReplySigner<'a> {
    controller: &'a ControllerAid,
    establishment_sn: u16,
    establishment_said: &'a EventSaid,
    custody: &'a SoftwareCustody,
}

fn sign_reply(signer: &ReplySigner<'_>, body: &[u8]) -> Fallible<CesrFrame> {
    let signature = signer.custody.sign_indexed(body, 0, None)?;
    let sequence = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(u128::from(signer.establishment_sn).to_be_bytes().to_vec())?
        .build()?;
    let group = TransIdxSigGroups::from_groups(&[(
        MatterBuilder::new().from_qualified_base64(signer.controller.to_qb64().as_bytes())?,
        MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
        signer.establishment_said.as_said().as_matter().clone(),
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
    )])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body.to_vec();
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(CesrFrame::new(Bytes::from(wire))?)
}

fn handle_claim(
    signer: &ReplySigner<'_>,
    handle: &NormalizedHandle,
    second: u8,
) -> Fallible<HandleClaim> {
    let payload = canonical_handle_claim_payload(signer.controller, handle);
    let body = said_reply(selo_actors::HANDLE_CLAIM_ROUTE, &payload, second)?;
    Ok(HandleClaim {
        handle: handle.clone(),
        controller: signer.controller.clone(),
        root_signed_reply: sign_reply(signer, &body)?,
    })
}

fn allowlist_publication(
    signer: &ReplySigner<'_>,
    trusted_sender: &SenderAid,
    second: u8,
) -> Fallible<DeviceDirectoryPublication> {
    let payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        signer.controller.to_qb64(),
        TRUSTED_MAILBOX_SENDER_ROLE,
        trusted_sender.to_qb64(),
    );
    let body = said_reply("/end/role/add", &payload, second)?;
    Ok(DeviceDirectoryPublication {
        controller: signer.controller.clone(),
        root_signed_reply: sign_reply(signer, &body)?,
    })
}

fn build_envelope(
    recipient: &DeviceNodeAid,
    sender_aid: &SenderAid,
    tag: u8,
) -> Fallible<MailboxEnqueue> {
    let mut envelope = mailbox_envelope_from(1, 1, tag)?;
    envelope.recipient_node = recipient.clone();
    envelope.sender_aid = sender_aid.clone();
    envelope.envelope_said = EnvelopeSaid::derive(&envelope.sealed_envelope)?;
    Ok(envelope)
}

fn hub_config_for_restart_test(witness_aid: selo_core::InfraNodeAid) -> Fallible<HubNodeConfig> {
    let mut config = HubNodeConfig::standard(witness_aid);
    config.witness = WitnessRoleConfig {
        admission: WitnessAdmissionPolicy::AcceptAnyValidEvent,
        snapshot_cadence: NonZeroU64::new(2).ok_or("nonzero cadence")?,
        clock: controlled_clock,
        escrow_sweep_interval: Duration::from_secs(60),
        escrow_limits: EscrowLimits {
            per_controller: NonZeroU32::new(8).ok_or("nonzero per_controller")?,
            total: NonZeroU32::new(32).ok_or("nonzero total")?,
            time_to_live: Duration::from_millis(50),
        },
        ..config.witness
    };
    Ok(config)
}

struct RotatedControllerFixture {
    aid: ControllerAid,
    pre_rotation_custody: SoftwareCustody,
    post_rotation_custody: SoftwareCustody,
    icp_kel: VerifiedKel,
    icp_said: EventSaid,
    rot_said: EventSaid,
    committed_frames: [CesrFrame; 3],
    out_of_order_sn4: CesrFrame,
    conflicting_sn1: CesrFrame,
}

fn build_rotated_controller_fixture() -> Fallible<RotatedControllerFixture> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let pre_rotation_custody = custody(0x31)?;
    let mut active_custody = custody(0x31)?;
    let mut incepted = incept(
        &active_custody,
        &InceptionConfig::from_custody(&active_custody)?,
    )?;
    let icp_kel = verifier.verify_kel_stream(incepted.inception_frame.as_bytes())?;
    let icp_said = EventSaid::new(
        icp_kel
            .event_at(0)
            .ok_or("missing inception event")?
            .coordinate()
            .said()
            .clone(),
    );

    let mut fork_controller = incepted.controller.clone();
    let ixn_sn1 = interact(&mut incepted.controller, &active_custody, &icp_kel, vec![])?;
    let conflicting_sn1 = interact(
        &mut fork_controller,
        &pre_rotation_custody,
        &icp_kel,
        vec![keri_events::Seal::Digest {
            d: keri_events::Said::from_matter(digest(DigestCode::Blake3_256, b"conflicting-seal")?),
        }],
    )?
    .interaction_frame;
    let stream_01 = [
        incepted.inception_frame.as_bytes(),
        ixn_sn1.interaction_frame.as_bytes(),
    ]
    .concat();
    let kel_01 = verifier.verify_kel_stream(&stream_01)?;
    incepted.controller.observe_kel(&kel_01)?;

    let command_id = RotationCommandId::new([0x55; 16])?;
    let plan = RotationPlan::new(command_id, KeyAlgorithm::Ed25519);
    let pending = prepare_rotation(
        &mut incepted.controller,
        &mut active_custody,
        &kel_01,
        &plan,
    )?;
    let rot_frame = pending.rotation_frame().clone();
    let stream_02 = [stream_01.as_slice(), rot_frame.as_bytes()].concat();
    let kel_02 = verifier.verify_kel_stream(&stream_02)?;
    let rot_said = EventSaid::new(
        kel_02
            .event_at(2)
            .ok_or("missing rotation event")?
            .coordinate()
            .said()
            .clone(),
    );
    let _finalized = finalize_rotation(
        &mut incepted.controller,
        &mut active_custody,
        &kel_02,
        command_id,
    )?;

    let ixn_sn3 = interact(&mut incepted.controller, &active_custody, &kel_02, vec![])?;
    let stream_03 = [stream_02.as_slice(), ixn_sn3.interaction_frame.as_bytes()].concat();
    let kel_03 = verifier.verify_kel_stream(&stream_03)?;
    incepted.controller.observe_kel(&kel_03)?;
    let ixn_sn4 = interact(&mut incepted.controller, &active_custody, &kel_03, vec![])?;

    Ok(RotatedControllerFixture {
        aid: incepted.aid,
        pre_rotation_custody,
        post_rotation_custody: active_custody,
        icp_kel,
        icp_said,
        rot_said,
        committed_frames: [
            incepted.inception_frame,
            ixn_sn1.interaction_frame,
            rot_frame,
        ],
        out_of_order_sn4: ixn_sn4.interaction_frame,
        conflicting_sn1,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end persistence and restart lifecycle verification across all four hub roles"
)]
async fn fjall_sync_all_hub_restart_preserves_kel_receipts_handles_allowlists_and_mailboxes()
-> TestOutcome {
    TEST_CLOCK_MS.store(1_700_000_000_000, Ordering::Release);
    let data_dir = TempDir::new()?;
    let witness_key = infra_key(HUB_SEED)?;
    let witness_aid = infra_aid(HUB_SEED)?;
    let signer = SoftwareWitnessSigner::new(witness_key)?;
    let fixture = build_rotated_controller_fixture()?;
    let alice = fixture.aid.clone();
    let _ = &fixture.icp_kel;

    let alice_phone = device(1)?;
    let bob_custody = custody(0x32)?;
    let bob_incepted = incept(&bob_custody, &InceptionConfig::from_custody(&bob_custody)?)?;
    let bob_sender = SenderAid::from(bob_incepted.aid);
    let controllers = StaticDeviceControllers {
        owners: BTreeMap::from([(alice_phone.clone(), alice.clone())]),
    };
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let envelope = build_envelope(&alice_phone, &bob_sender, 0x42)?;

    // First boot: commit 3 KEL events (crossing snapshot_cadence = 2), test escrow sweep +
    // truncated-KEL defense + handle claim + allowlist + mailbox enqueue.
    let hub = Box::pin(within(start_local_hub(
        data_dir.path(),
        hub_config_for_restart_test(witness_aid.clone())?,
        signer.clone(),
        controllers.clone(),
    )))
    .await??;

    for frame in fixture.committed_frames.clone() {
        let ack = within(hub.witness_ingress().submit(frame)).await???;
        assert!(matches!(ack, WitnessAck::Receipted { .. }));
    }

    // Sharp Edge #3: park out-of-order sn = 4, advance clock past TTL, sweep via EscrowSweepActor.
    let parked = within(hub.witness_ingress().submit(fixture.out_of_order_sn4)).await???;
    assert!(matches!(parked, WitnessAck::Escrowed { .. }));
    TEST_CLOCK_MS.fetch_add(1_000, Ordering::AcqRel);
    let sweep = within(hub.escrow_sweeper().sweep_now()).await??;
    assert!(sweep.completed_sweeps >= 1);
    assert_eq!(sweep.evicted_events, 1);

    // Sharp Edge #4: pre-rotation key is rejected after rotation!
    let stale_signer = ReplySigner {
        controller: &alice,
        establishment_sn: 0,
        establishment_said: &fixture.icp_said,
        custody: &fixture.pre_rotation_custody,
    };
    let stale_claim = handle_claim(&stale_signer, &handle, 1)?;
    let stale_outcome = within(hub.registrar_ingress().claim_handle(stale_claim)).await??;
    assert_eq!(stale_outcome, Err(RegistrarRefusal::UnauthorizedController));

    // Current rotated key claims the handle and publishes bob's allowlist grant.
    let fresh_signer = ReplySigner {
        controller: &alice,
        establishment_sn: 2,
        establishment_said: &fixture.rot_said,
        custody: &fixture.post_rotation_custody,
    };
    let fresh_claim = handle_claim(&fresh_signer, &handle, 2)?;
    let claim_receipt = within(hub.registrar_ingress().claim_handle(fresh_claim)).await???;
    assert_eq!(claim_receipt.controller, alice);

    let grant = allowlist_publication(&fresh_signer, &bob_sender, 3)?;
    let _bada = within(hub.registrar_ingress().publish_directory(grant)).await???;

    let bob_ctx = call_context_for(&bob_sender.to_qb64())?;
    let enqueued = within(hub.mailboxes().for_key(&alice_phone).enqueue(
        bob_ctx,
        alice_phone.clone(),
        envelope.clone(),
    ))
    .await???;
    assert_eq!(enqueued.disposition, EnqueueDisposition::Enqueued);
    assert_eq!(enqueued.seq, MailboxSeq::new(NonZeroU64::MIN));

    Box::pin(within(hub.shutdown())).await??;

    // Second boot on the SAME directory: verify every piece of state survives intact.
    let reopened = Box::pin(within(start_local_hub(
        data_dir.path(),
        hub_config_for_restart_test(witness_aid)?,
        signer,
        controllers,
    )))
    .await??;

    let page = within(reopened.witness_ingress().query_kel_range(KelRangeQuery {
        subject: alice.clone(),
        from_sn: SequenceNo::new(0),
        limit: KelRangeLimit::new(16)?,
    }))
    .await???;
    assert_eq!(page.frames().frames().len(), 3);
    assert_eq!(page.completeness(), RangeCompleteness::Complete);

    let mut receipts = reopened.side_tables().receipts();
    let receipt_lookup = selo_store_conformance::completed(
        &mut receipts,
        ReadReceipt {
            coordinate: ReceiptCoordinate {
                subject: alice.clone(),
                sn: SequenceNo::new(0),
                event_said: fixture.icp_said,
            },
        },
    )
    .await?;
    assert!(matches!(receipt_lookup, ReceiptLookup::Present { .. }));

    let resolved = within(reopened.registrar_ingress().resolve_handle(handle)).await???;
    let HandleResolution::Claimed { record } = resolved else {
        return Err("expected claimed handle after restart".into());
    };
    assert_eq!(record.controller, alice);

    let trusted = within(
        reopened
            .registrar_ingress()
            .resolve_trusted_senders(alice.clone()),
    )
    .await???;
    assert!(trusted.contains(&bob_sender));

    let phone_ctx = call_context_for(&alice_phone.to_qb64())?;
    let batch = within(reopened.mailboxes().for_key(&alice_phone).fetch_batch(
        phone_ctx.clone(),
        alice_phone.clone(),
        MailboxFetch {
            after: MailboxCursor::Start,
            limit: MailboxFetchLimit::new(10)?,
        },
    ))
    .await???;
    assert_eq!(batch.items().len(), 1);
    assert_eq!(batch.items()[0].envelope_said, envelope.envelope_said);

    let ack = within(reopened.mailboxes().for_key(&alice_phone).ack_up_to(
        phone_ctx,
        alice_phone.clone(),
        MailboxSeq::new(NonZeroU64::MIN),
    ))
    .await???;
    assert_eq!(ack.acked_through, MailboxSeq::new(NonZeroU64::MIN));

    // Equivocation at sn = 1 with old key is still rejected after restart.
    let conflict_answer =
        within(reopened.witness_ingress().submit(fixture.conflicting_sn1)).await??;
    assert!(conflict_answer.is_err());

    Box::pin(within(reopened.shutdown())).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end real mTLS mesh verification across all four exposed protocols and live wake topic"
)]
async fn live_mtls_mesh_hub_end_to_end_witness_registrar_keyed_relay_watcher_and_topics()
-> TestOutcome {
    let data_dir = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let hub_aid = infra_aid(HUB_SEED)?;
    let hub_node = infra_node(HUB_SEED)?;
    let household = deployment.household();
    let controller = household.controller.clone();
    let phone = household.phone.clone();
    let laptop = household.laptop.clone();

    let mut config = HubNodeConfig::standard(hub_aid);
    config.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    config.routing = RoutingMode::ForwardingEnabled;

    let controllers = StaticDeviceControllers {
        owners: BTreeMap::from([
            (phone.clone(), controller.clone()),
            (laptop.clone(), controller.clone()),
        ]),
    };

    let hub = Box::pin(within_step(
        "start_meshed_hub",
        start_meshed_hub(
            data_dir.path(),
            config,
            deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
            SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
            controllers,
        ),
    ))
    .await??;

    // Push subscriber connects over real mTLS and subscribes to `selo/relay/wake`.
    let push_app = within_step(
        "start_push_app",
        App::new()
            .identity(deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?)
            .actor(PushSubscriberAnchor)
            .start(),
    )
    .await??;
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let push_actor = ActorName::try_from(Box::<str>::from("selo-push-wake-subscriber"))
        .map_err(|err| format!("actor name refused: {err:?}"))?;
    let mut wake_sub = within_step(
        "topic_subscriber",
        push_app.topic_subscriber::<PushSubscriberAnchor, RelayWakeSignal, _>(
            wake_topic,
            TopicSubscriberConfig::standard().with_actor_name(push_actor),
        ),
    )
    .await??;
    let _admitted = within_step(
        "request_topic_subscription_admission",
        wake_sub.request_replay(&hub_node, None, CALL_TIMEOUT),
    )
    .await??;
    let matched = within_step(
        "wait_for_wake_subscriber",
        hub.wake_publisher().wait_for_subscribers(CALL_TIMEOUT),
    )
    .await??;
    assert_eq!(matched, bombay::remote::TopicSubscriberMatch::Matched);

    // Gateway, Phone, and Laptop join the mTLS mesh.
    let gateway = within_step(
        "start_gateway",
        App::new()
            .identity(deployment.infra_mesh(GATEWAY_SEED, MeshPlacement::Connecting)?)
            .start(),
    )
    .await??;
    let phone_app = Box::pin(within_step(
        "start_phone",
        App::new()
            .identity(deployment.device_mesh(&phone, PHONE_SEED)?)
            .start(),
    ))
    .await??;
    let laptop_app = Box::pin(within_step(
        "start_laptop",
        App::new()
            .identity(deployment.device_mesh(&laptop, LAPTOP_SEED)?)
            .start(),
    ))
    .await??;

    // 1. WitnessIngress::submit + RemoteFanOutRef<WitnessIngress>::query_kel_range over mTLS!
    let witness_ref = gateway.remote::<selo_actors::WitnessIngress>(hub_node.clone());
    let icp_ack = within_step(
        "witness_submit_icp",
        witness_ref.submit(household.controller_inception.clone()),
    )
    .await???;
    assert!(matches!(icp_ack, WitnessAck::Receipted { .. }));
    let anchor_ack = within_step(
        "witness_submit_anchor",
        witness_ref.submit(household.controller_anchor.clone()),
    )
    .await???;
    assert!(matches!(anchor_ack, WitnessAck::Receipted { .. }));

    let witness_fanout =
        gateway.remote_fan_out::<selo_actors::WitnessIngress>(vec![hub_node.clone()])?;
    let fanout_outcome = within_step(
        "witness_fanout_query_kel_range",
        witness_fanout.query_kel_range(KelRangeQuery {
            subject: controller.clone(),
            from_sn: SequenceNo::new(0),
            limit: KelRangeLimit::new(8)?,
        }),
    )
    .await??;
    let first_reply = fanout_outcome
        .replies
        .first()
        .ok_or("expected fan-out witness reply")?;
    let range = first_reply
        .output
        .as_ref()
        .map_err(|err| format!("{err:?}"))?;
    assert_eq!(range.frames().frames().len(), 2);

    // 2. RegistrarIngress::claim_handle + resolve_handle over mTLS!
    let controller_custody = LoopbackDeployment::controller_custody()?;
    let controller_icp_said = EventSaid::new(
        household
            .controller_kel
            .event_at(0)
            .ok_or("missing household controller inception")?
            .coordinate()
            .said()
            .clone(),
    );
    let handle = NormalizedHandle::parse("hub-mtls@selo.id")?;
    let claim_signer = ReplySigner {
        controller: &controller,
        establishment_sn: 0,
        establishment_said: &controller_icp_said,
        custody: &controller_custody,
    };
    let claim = handle_claim(&claim_signer, &handle, 5)?;
    let registrar_ref = gateway.remote::<selo_actors::RegistrarIngress>(hub_node.clone());
    let claimed =
        within_step("registrar_claim_handle", registrar_ref.claim_handle(claim)).await???;
    assert_eq!(claimed.controller, controller);
    let resolved = within_step(
        "registrar_resolve_handle",
        registrar_ref.resolve_handle(handle),
    )
    .await???;
    assert!(matches!(resolved, HandleResolution::Claimed { record: _ }));

    // 3. WatcherIngress::query_standing stays local-only until V0.3 wires a live witness feed!
    let standing = within_step(
        "watcher_query_standing",
        hub.watcher_ingress().query_standing(controller.clone()),
    )
    .await???;
    assert_eq!(standing, DuplicityStanding::Unobserved);

    // 4. Direct `.expose_keyed()` DeviceMailboxActor over mTLS + live `selo/relay/wake` topic!
    let sender_aid = SenderAid::from(phone.clone());
    let envelope = build_envelope(&phone, &sender_aid, 0x99)?;
    let phone_mailbox = phone_app.remote::<selo_actors::DeviceMailboxActor>(hub_node.clone());
    let queued = within_step(
        "mailbox_enqueue",
        phone_mailbox.enqueue(phone.clone(), envelope.clone()),
    )
    .await???;
    assert_eq!(queued.disposition, EnqueueDisposition::Enqueued);

    let wake_delivery = within_step("wake_sub_recv", wake_sub.recv()).await?;
    let TopicRecv::Delivered(delivery) = wake_delivery else {
        return Err(
            format!("expected live RelayWakeSignal delivery, got {wake_delivery:?}").into(),
        );
    };
    assert_eq!(delivery.payload().recipient_node_aid, phone);
    assert_eq!(delivery.payload().envelope_said, envelope.envelope_said);

    // 5. Defect inversion over real mTLS: Laptop (different device of same controller) CANNOT
    //    fetch Phone's keyed mailbox!
    let laptop_snooping = laptop_app.remote::<selo_actors::DeviceMailboxActor>(hub_node);
    let snooped = within(laptop_snooping.fetch_batch(
        phone.clone(),
        MailboxFetch {
            after: MailboxCursor::Start,
            limit: MailboxFetchLimit::new(10)?,
        },
    ))
    .await??;
    assert_eq!(snooped, Err(RelayRefusal::UnauthorizedCaller));

    // Phone fetches and acks its own envelope over real mTLS.
    let fetched = within(phone_mailbox.fetch_batch(
        phone.clone(),
        MailboxFetch {
            after: MailboxCursor::Start,
            limit: MailboxFetchLimit::new(10)?,
        },
    ))
    .await???;
    assert_eq!(fetched.items().len(), 1);
    assert_eq!(fetched.items()[0].envelope_said, envelope.envelope_said);
    let acked =
        within(phone_mailbox.ack_up_to(phone, MailboxSeq::new(NonZeroU64::MIN))).await???;
    assert_eq!(acked.acked_through, MailboxSeq::new(NonZeroU64::MIN));

    // Clean shutdown of every node.
    drop(wake_sub);
    within(laptop_app.shutdown()).await??;
    within(phone_app.shutdown()).await??;
    within(gateway.shutdown()).await??;
    within(push_app.shutdown()).await??;
    Box::pin(within(hub.shutdown())).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_hub_wait_stopped_is_cancel_safe_in_select() -> TestOutcome {
    let data_dir = TempDir::new()?;
    let witness_key = infra_key(HUB_SEED)?;
    let witness_aid = infra_aid(HUB_SEED)?;
    let controllers = StaticDeviceControllers {
        owners: BTreeMap::new(),
    };
    let hub = Box::pin(within(start_local_hub(
        data_dir.path(),
        HubNodeConfig::standard(witness_aid),
        SoftwareWitnessSigner::new(witness_key)?,
        controllers,
    )))
    .await??;

    // Cancel wait_stopped() mid-flight in tokio::select!; the hub must keep running cleanly.
    let cancelled = tokio::select! {
        () = hub.wait_stopped() => false,
        () = tokio::time::sleep(Duration::from_millis(20)) => true,
    };
    assert!(cancelled, "hub should still be running after select cancel");

    // Request graceful stop and confirm a subsequent wait_stopped() still observes it.
    let stop_handle = hub.stop_handle();
    stop_handle.stop();
    within(hub.wait_stopped()).await?;

    Box::pin(within(hub.shutdown())).await??;
    Ok(())
}

async fn seed_withdrawn_device_without_directory_side_table(
    data_dir: &std::path::Path,
    cfg: HubNodeConfig,
    signer: SoftwareWitnessSigner,
) -> Fallible<(ControllerAid, DeviceNodeAid)> {
    let alice_custody = custody(0x71)?;
    let mut alice = incept(
        &alice_custody,
        &InceptionConfig::from_custody(&alice_custody)?,
    )?;
    let phone_custody = custody(0x72)?;
    let phone = delegate_incept(
        alice.aid.clone(),
        &phone_custody,
        &InceptionConfig::from_custody(&phone_custody)?,
    )?;
    let alice_kel_0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(alice.inception_frame.as_bytes())?;
    let anchor = interact(
        &mut alice.controller,
        &alice_custody,
        &alice_kel_0,
        vec![phone.anchor_seal.clone()],
    )?;
    let local = Box::pin(within(start_local_hub(
        data_dir,
        cfg,
        signer,
        StaticDeviceControllers {
            owners: BTreeMap::from([(phone.aid.clone(), alice.aid.clone())]),
        },
    )))
    .await??;
    let _ = within(
        local
            .witness_ingress()
            .submit(alice.inception_frame.clone()),
    )
    .await???;
    let _ = within(
        local
            .witness_ingress()
            .submit(anchor.interaction_frame.clone()),
    )
    .await???;
    let _ = within(
        local
            .witness_ingress()
            .submit(phone.inception_frame.clone()),
    )
    .await???;
    let cut_payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        alice.aid.to_qb64(),
        DEVICE_DIRECTORY_ROLE,
        phone.aid.to_qb64(),
    );
    let cut_body = said_reply("/end/role/cut", &cut_payload, 9)?;
    let cut_pub = DeviceDirectoryPublication {
        controller: alice.aid.clone(),
        root_signed_reply: sign_reply(
            &ReplySigner {
                controller: &alice.aid,
                establishment_sn: 0,
                establishment_said: &alice.inception_said,
                custody: &alice_custody,
            },
            &cut_body,
        )?,
    };
    let _ = within(local.registrar_ingress().publish_directory(cut_pub)).await???;
    Box::pin(within(local.shutdown())).await??;
    Ok((alice.aid, phone.aid))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_bada_reconciliation_recovers_withdrawal_with_empty_mesh_directory_store()
-> TestOutcome {
    let data_dir = TempDir::new()?;
    let witness_aid = infra_aid(HUB_SEED)?;
    let witness_node = infra_node(HUB_SEED)?;
    let signer = SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?;
    let mut cfg = HubNodeConfig::standard(witness_aid);
    cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;

    let (alice_aid, phone_aid) = seed_withdrawn_device_without_directory_side_table(
        data_dir.path(),
        cfg.clone(),
        signer.clone(),
    )
    .await?;

    // Prove FjallMeshDirectoryStore is genuinely empty before restart (`F7`)!
    let layout = NodeStorageLayout::under(data_dir.path());
    let loaded = {
        let side = SideTables::open(layout.side_tables_dir()).await?;
        side.mesh_directory().load_all().await?
    };
    assert!(loaded.kels.is_empty());
    assert!(loaded.revoked_devices.is_empty());
    assert!(loaded.pending_tombstones.is_empty());

    // Restart with empty initial `MeshDirectorySnapshot` (`known_controllers = []`):
    // `reconcile_bada_withdrawals_on_startup` must discover `alice` via `raw_store.read_all()`.
    let deployment = LoopbackDeployment::establish()?;
    let (snapshot_tx, snapshot_rx) = watch::channel(Arc::new(MeshDirectorySnapshot::default()));
    let hint_slot = Arc::new(std::sync::OnceLock::new());
    let wiring = RoleDirectoryWiring {
        snapshot_tx,
        hint_sender_slot: hint_slot,
        witness_peers: vec![witness_node],
        min_quorum: None,
        refresh_interval: Duration::from_secs(300),
    };
    let mut meshed_cfg = cfg;
    meshed_cfg.routing = RoutingMode::ForwardingEnabled;
    let meshed = Box::pin(within(start_meshed_hub_with_directory(
        data_dir.path(),
        meshed_cfg,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        signer,
        wiring,
    )))
    .await??;

    let phone_principal = device_principal(&phone_aid)?;
    let snap = snapshot_rx.borrow().clone();
    let recovered = snap.is_device_revoked(&phone_principal)
        || snap
            .pending_tombstones
            .iter()
            .any(|t| t.controller == alice_aid && t.device == phone_aid);
    assert!(
        recovered,
        "startup reconciliation must recover /end/role/cut from raw_store.read_all() even when MeshDirectoryStore is empty"
    );

    Box::pin(within(meshed.shutdown())).await??;
    Ok(())
}

/// The only cut announced on `selo/registrar/cut` is `controller`'s withdrawal of `device`:
/// a refused cut never reaches subscribers, and the hub signs the one notice it publishes.
async fn expect_sole_cut_notice(
    cut_sub: &mut TopicSubscriber<RegistrarCutNotice, InfraMesh>,
    controller: &ControllerAid,
    device: &DeviceNodeAid,
    hub_aid: &InfraNodeAid,
) -> TestOutcome {
    let announced = within(cut_sub.recv()).await?;
    let TopicRecv::Delivered(delivery) = announced else {
        return Err(format!("expected a RegistrarCutNotice delivery, got {announced:?}").into());
    };
    assert_eq!(
        delivery.payload(),
        &RegistrarCutNotice::new(controller.clone(), device.clone(), SequenceNo::ZERO)
    );
    let verified = VerifiedRegistrarCutNotice::admit(
        &delivery.binding().publisher,
        delivery.payload().clone(),
        &BTreeSet::from([hub_aid.clone()]),
    )?;
    assert_eq!(verified.controller(), controller);
    assert_eq!(verified.device(), device);
    assert_eq!(verified.kel_sn(), SequenceNo::ZERO);
    Ok(())
}

/// The household controller's root-signed `/end/role/cut` naming `device`.
fn owner_cut_publication(
    household: &MeshHousehold,
    device: &DeviceNodeAid,
    second: u8,
) -> Fallible<DeviceDirectoryPublication> {
    let custody = LoopbackDeployment::controller_custody()?;
    let inception_said = EventSaid::new(
        household
            .controller_kel
            .event_at(0)
            .ok_or("missing household controller inception")?
            .coordinate()
            .said()
            .clone(),
    );
    build_device_cut_publication(
        &ReplySigner {
            controller: &household.controller,
            establishment_sn: 0,
            establishment_said: &inception_said,
            custody: &custody,
        },
        device,
        second,
    )
}

async fn subscribe_registrar_cuts(
    deployment: &LoopbackDeployment,
    hub_node: &NodeAid,
) -> Fallible<(
    AppLifecycle<ConfiguredIdentity<InfraMesh>>,
    TopicSubscriber<RegistrarCutNotice, InfraMesh>,
)> {
    let push_app = within(
        App::new()
            .identity(deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?)
            .actor(PushSubscriberAnchor)
            .start(),
    )
    .await??;
    let cut_actor = ActorName::try_from(Box::<str>::from("selo-push-cut-subscriber"))
        .map_err(|err| format!("actor name refused: {err:?}"))?;
    let cut_sub = within(
        push_app.topic_subscriber::<PushSubscriberAnchor, RegistrarCutNotice, _>(
            TopicName::try_from(SeloTopic::RegistrarCut)?,
            TopicSubscriberConfig::standard().with_actor_name(cut_actor),
        ),
    )
    .await??;
    let _admitted = within(cut_sub.request_replay(hub_node, None, CALL_TIMEOUT)).await??;
    Ok((push_app.into_lifecycle(), cut_sub))
}

fn build_device_cut_publication(
    signer: &ReplySigner<'_>,
    device: &DeviceNodeAid,
    second: u8,
) -> Result<DeviceDirectoryPublication, Box<dyn std::error::Error>> {
    let payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        signer.controller.to_qb64(),
        DEVICE_DIRECTORY_ROLE,
        device.to_qb64(),
    );
    let body = said_reply("/end/role/cut", &payload, second)?;
    Ok(DeviceDirectoryPublication {
        controller: signer.controller.clone(),
        root_signed_reply: sign_reply(signer, &body)?,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_controller_cut_never_evicts_another_controllers_device_on_meshed_hub() -> TestOutcome
{
    let data_dir = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let hub_aid = infra_aid(HUB_SEED)?;
    let hub_node = infra_node(HUB_SEED)?;
    let hub_key = infra_key(HUB_SEED)?;
    let household = deployment.household();
    let alice = household.controller.clone();
    let phone = household.phone.clone();

    let mallory_custody = custody(163)?;
    let mallory = incept(
        &mallory_custody,
        &InceptionConfig::from_custody(&mallory_custody)?,
    )?;

    let controllers = StaticDeviceControllers {
        owners: BTreeMap::from([(phone.clone(), alice.clone())]),
    };
    let mut cfg = HubNodeConfig::standard(hub_aid.clone());
    cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    cfg.routing = RoutingMode::ForwardingEnabled;

    let hub = Box::pin(within(start_meshed_hub(
        data_dir.path(),
        cfg,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        SoftwareWitnessSigner::new(hub_key)?,
        controllers,
    )))
    .await??;

    let phone_app = Box::pin(within(
        App::new()
            .identity(deployment.device_mesh(&phone, PHONE_SEED)?)
            .start(),
    ))
    .await??;
    let (push_app, mut cut_sub) = subscribe_registrar_cuts(&deployment, &hub_node).await?;

    for frame in [
        household.controller_inception.clone(),
        household.controller_anchor.clone(),
        mallory.inception_frame.clone(),
    ] {
        let _ = within(hub.witness_ingress().submit(frame)).await???;
    }

    let phone_mailbox = phone_app.remote::<selo_actors::DeviceMailboxActor>(hub_node);
    let fetch = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(4)?,
    };
    let baseline = within(phone_mailbox.fetch_batch(phone.clone(), fetch)).await???;
    assert_eq!(baseline.items(), []);

    // Defect inversion (B1): Mallory publishes a valid root-signed `/end/role/cut` naming
    // Alice's Phone. VerifiedDeviceEvictor MUST NOT evict Phone!
    let mallory_cut = build_device_cut_publication(
        &ReplySigner {
            controller: &mallory.aid,
            establishment_sn: 0,
            establishment_said: &mallory.inception_said,
            custody: &mallory_custody,
        },
        &phone,
        10,
    )?;
    let _ = within(hub.registrar_ingress().publish_directory(mallory_cut)).await???;
    let after_mallory = within(phone_mailbox.fetch_batch(phone.clone(), fetch)).await???;
    assert_eq!(after_mallory.items(), []);

    // Now Alice (true owner) publishes `/end/role/cut` naming Phone -> Phone MUST be evicted!
    let alice_cut = owner_cut_publication(household, &phone, 11)?;
    let _ = within(hub.registrar_ingress().publish_directory(alice_cut)).await???;

    let mut evicted = false;
    for _ in 0..30 {
        if matches!(
            within(phone_mailbox.fetch_batch(phone.clone(), fetch)).await?,
            Err(bombay::remote::RemoteCallError::Denied(_))
        ) {
            evicted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        evicted,
        "true owner's /end/role/cut must permanently evict Phone on start_meshed_hub"
    );

    expect_sole_cut_notice(&mut cut_sub, &alice, &phone, &hub_aid).await?;
    drop(cut_sub);
    within(push_app.shutdown()).await??;
    within(phone_app.shutdown()).await??;
    Box::pin(within(hub.shutdown())).await??;
    Ok(())
}
