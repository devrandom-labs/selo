//! Unit, actor pacing, and real mTLS Zenoh end-to-end tests for `selo-push`:
//! 1. Pure `DevicePacingWindow` & `DevicePushPacer` `WakeClass` laws (`<= 2 BackgroundSync/hr`,
//!    `UserActionRequired` immediate bypass, bounded `command_said` dedup, rolling window reset);
//! 2. Full live mTLS Zenoh E2E: Phone enqueues E2EE `SealedRelayEnvelope` + cross-bound
//!    `SealedPushTeaser` to `MeshedHubNode` -> Hub publishes `selo/relay/wake` -> `selo-push`
//!    enforces `WakeClass` policy and dispatches to `PushTransport` -> offline `selo-core` NSE
//!    decrypts teaser AND rejects tampered `envelope_said` (AAD binding defect inversion!).

#[allow(
    dead_code,
    reason = "reuses shared mTLS loopback mesh fixture across node, push, and gateway tests"
)]
#[path = "../../node/tests/mesh_support/mod.rs"]
mod mesh_support;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::{Future, ready};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::App;
use bytes::Bytes;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use mesh_support::{
    CALL_TIMEOUT, Fallible, HUB_SEED, LoopbackDeployment, MeshPlacement, PHONE_SEED, PUSH_SEED,
    TestOutcome, custody, infra_aid, infra_key, infra_node,
};
use selo_actors::{
    ClockFault, MailboxOwnerRefusal, ResolveDeviceController, SoftwareWitnessSigner, StoreFault,
    StoreInstant, WitnessAdmissionPolicy,
};
use selo_bombay::{EnqueueDisposition, MailboxEnqueue, RelayWakeSignal};
use selo_core::{
    CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeContext, EnvelopeSaid, InceptionConfig,
    PushTeaserContext, SenderAid, SenderAuthority, SenderSigningSlot, TryCryptoRng, TryRng,
    UnwrapErr, WakeClass, XWingEncryptionKeyring, XWingKeyPair, XWingKeyPurpose, delegate_incept,
    open_push_teaser, seal_push_teaser, seal_relay,
};
use selo_node::{HubNodeConfig, RoutingMode, start_meshed_hub};
use selo_push::{
    DevicePacingWindow, DispatchPushWake, PacingVerdict, PushDeliveryReceipt, PushDispatchOrder,
    PushDisposition, PushPacerPolicy, PushPriorityProfile, PushTransportFault, PushWorkerConfig,
    start_push_worker,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{VerificationPolicy, Verifier};
use tempfile::TempDir;
use tokio::time::timeout;

static PUSH_TEST_CLOCK_MS: AtomicU64 = AtomicU64::new(1_700_000_000_000);

struct DeterministicPushRng {
    counter: u64,
}

impl DeterministicPushRng {
    const fn new() -> Self {
        Self { counter: 1 }
    }

    fn fill_chunk(&mut self, dst: &mut [u8]) {
        let mut written = 0_usize;
        while written < dst.len() {
            let mut input = [0_u8; 16];
            input[..8].copy_from_slice(b"selo-psh");
            input[8..].copy_from_slice(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = digest(DigestCode::Blake3_512, &input)
                .map_or_else(|_| vec![0xA5_u8; 64], |d| d.raw().to_vec());
            let take = (dst.len() - written).min(block.len());
            dst[written..written + take].copy_from_slice(&block[..take]);
            written += take;
        }
    }
}

impl TryRng for DeterministicPushRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0_u8; 4];
        self.fill_chunk(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0_u8; 8];
        self.fill_chunk(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_chunk(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicPushRng {}

fn controlled_push_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(PUSH_TEST_CLOCK_MS.load(Ordering::Acquire)))
}

async fn within_step<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(CALL_TIMEOUT, work)
        .await
        .map_err(|_elapsed| format!("timed out after {CALL_TIMEOUT:?} in {label}").into())
}

#[derive(Clone, Default)]
struct RecordingPushTransport {
    dispatched: Arc<Mutex<Vec<PushDispatchOrder>>>,
}

impl RecordingPushTransport {
    fn snapshot(&self) -> Vec<PushDispatchOrder> {
        self.dispatched
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Service<DispatchPushWake, PushTransportFault> for RecordingPushTransport {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        service: Self,
        operation: DispatchPushWake,
    ) -> impl Future<Output = Outcome<DispatchPushWake, PushTransportFault>> + Send + 'static {
        if let Ok(mut guard) = service.dispatched.lock() {
            guard.push(operation.order);
        }
        ready(Outcome::Completed(PushDeliveryReceipt {
            ticket: operation.ticket,
            provider_message_id: format!("apns-test-{}", operation.ticket.number()),
        }))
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

fn synthetic_wake(tag: u8, wake_class: WakeClass) -> Fallible<RelayWakeSignal> {
    let mut enqueue = mailbox_envelope_from(1, 1, tag)?;
    enqueue.wake_class = wake_class;
    Ok(RelayWakeSignal::for_enqueue(&enqueue))
}

fn assert_dispatched(verdict: PacingVerdict, expected: PushPriorityProfile) {
    assert!(matches!(
        verdict,
        PacingVerdict::Dispatch(order) if order.priority == expected
    ));
}

#[test]
fn background_sync_caps_at_two_per_hour_while_user_action_required_always_bypasses() -> TestOutcome
{
    let policy = PushPacerPolicy {
        background_cap_per_window: NonZeroU32::new(2).ok_or("nz")?,
        background_window: Duration::from_secs(3_600),
        dedup_ring_capacity: NonZeroUsize::new(8).ok_or("nz")?,
    };
    let mut window = DevicePacingWindow::new();
    let t0 = StoreInstant::from_unix_millis(1_700_000_000_000);
    let at = |offset_ms| StoreInstant::from_unix_millis(t0.unix_millis() + offset_ms);

    let bg1 = synthetic_wake(1, WakeClass::BackgroundSync)?;
    let bg2 = synthetic_wake(2, WakeClass::BackgroundSync)?;
    let bg3 = synthetic_wake(3, WakeClass::BackgroundSync)?;
    let alert = synthetic_wake(4, WakeClass::UserActionRequired)?;

    assert_dispatched(
        window.evaluate(&bg1, t0, &policy),
        PushPriorityProfile::BackgroundSync,
    );
    assert_eq!(
        window.evaluate(&bg1, t0, &policy),
        PacingVerdict::DuplicateSuppressed
    );
    assert_dispatched(
        window.evaluate(&bg2, at(1_000), &policy),
        PushPriorityProfile::BackgroundSync,
    );
    assert_eq!(
        window.evaluate(&bg3, at(2_000), &policy),
        PacingVerdict::RateLimitedBackgroundSync
    );
    assert_eq!(window.collapsed_background_key(), Some(&bg3.collapse_key));
    assert_dispatched(
        window.evaluate(&alert, at(3_000), &policy),
        PushPriorityProfile::UserAlert,
    );
    assert_dispatched(
        window.evaluate(&bg3, at(3_600_001), &policy),
        PushPriorityProfile::BackgroundSync,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live mTLS relay-to-push wake pipeline with offline X-Wing teaser decryption"
)]
async fn live_mtls_relay_to_push_worker_enforces_wake_class_and_binds_offline_teaser() -> TestOutcome
{
    PUSH_TEST_CLOCK_MS.store(1_700_000_000_000, Ordering::Release);
    let data_dir = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let hub_aid = infra_aid(HUB_SEED)?;
    let hub_node = infra_node(HUB_SEED)?;
    let household = deployment.household();
    let controller = household.controller.clone();
    let phone = household.phone.clone();

    let mut hub_cfg = HubNodeConfig::standard(hub_aid);
    hub_cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    hub_cfg.routing = RoutingMode::ForwardingEnabled;

    let controllers = StaticDeviceControllers {
        owners: BTreeMap::from([(phone.clone(), controller.clone())]),
    };
    let hub = Box::pin(within_step(
        "start_meshed_hub",
        start_meshed_hub(
            data_dir.path(),
            hub_cfg,
            deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
            SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
            controllers,
        ),
    ))
    .await??;

    // Start stateless `selo-push` subscribed to `selo/relay/wake` over real mTLS Zenoh!
    let recorder = RecordingPushTransport::default();
    let mut push_cfg = PushWorkerConfig::standard();
    push_cfg.clock = controlled_push_clock;
    let mut push_worker = Box::pin(within_step(
        "start_push_worker",
        start_push_worker(
            push_cfg,
            deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?,
            &hub_node,
            recorder.clone(),
        ),
    ))
    .await??;
    assert_eq!(
        within_step(
            "wait_for_subscribers",
            hub.wake_publisher().wait_for_subscribers(CALL_TIMEOUT),
        )
        .await??,
        bombay::remote::TopicSubscriberMatch::Matched
    );

    let phone_app = Box::pin(within_step(
        "start_phone_app",
        App::new()
            .identity(deployment.device_mesh(&phone, PHONE_SEED)?)
            .start(),
    ))
    .await??;
    let phone_mailbox = phone_app.remote::<selo_actors::DeviceMailboxActor>(hub_node);

    // Build real X-Wing mailbox keypair + dedicated X-Wing Push-Decrypt subkey (HLD §5.2).
    let mut rng = UnwrapErr(DeterministicPushRng::new());
    let mailbox_kp = XWingKeyPair::generate(XWingKeyPurpose::RelayEnvelope, &mut rng)?;
    let teaser_kp = XWingKeyPair::generate(XWingKeyPurpose::PushTeaser, &mut rng)?;
    let teaser_public = teaser_kp.public_key().clone();
    let teaser_keyring = XWingEncryptionKeyring::new(teaser_kp);
    let sender_custody = custody(PHONE_SEED)?;
    let phone_delegated = delegate_incept(
        controller.clone(),
        &sender_custody,
        &InceptionConfig::from_custody(&sender_custody)?,
    )?;
    let phone_kel = Verifier::new(VerificationPolicy::standard()).verify_delegated_kel_stream(
        phone_delegated.inception_frame.as_bytes(),
        &household.controller_kel,
    )?;
    let sender_aid = SenderAid::from(phone.clone());
    let sender_slot = SenderSigningSlot::from_verified_kel(&sender_custody, &phone_kel)?;

    // Send 3 BackgroundSync wakes + 1 UserActionRequired wake carrying a real E2EE push teaser!
    for idx in 1_u8..=3 {
        let cmd = format!("bg-sync-{idx}");
        let command_said = CommandSaid::derive(&sender_aid, &phone, cmd.as_bytes())?;
        let ctx = EnvelopeContext::new(
            sender_aid.clone(),
            phone.clone(),
            command_said.clone(),
            WakeClass::BackgroundSync,
        );
        let sealed_envelope = seal_relay(
            &ctx,
            mailbox_kp.public_key(),
            &sender_slot,
            cmd.as_bytes(),
            &mut rng,
        )?;
        let envelope_said = EnvelopeSaid::derive(&sealed_envelope)?;
        let enqueue = MailboxEnqueue {
            recipient_node: phone.clone(),
            sender_aid: sender_aid.clone(),
            command_said: command_said.clone(),
            envelope_said,
            wake_class: WakeClass::BackgroundSync,
            collapse_key: Some(command_said),
            sealed_envelope,
            push_teaser: None,
        };
        assert_eq!(
            within_step(
                "phone_enqueue_bg",
                phone_mailbox.enqueue(phone.clone(), enqueue)
            )
            .await???
            .disposition,
            EnqueueDisposition::Enqueued
        );
        let disp = within_step("next_wake_bg", push_worker.next_wake_disposition()).await??;
        if idx <= 2 {
            assert!(matches!(disp, Some(PushDisposition::Dispatched { .. })));
        } else {
            assert_eq!(disp, Some(PushDisposition::RateLimitedBackgroundSync));
        }
    }

    // Now send an urgent UserActionRequired approval card with inline E2EE SealedPushTeaser!
    let urgent_cmd = b"approve-pr-merge-42";
    let preview_text = b"Research agent finished - approve PR merge?";
    let urgent_said = CommandSaid::derive(&sender_aid, &phone, urgent_cmd)?;
    let urgent_ctx = EnvelopeContext::new(
        sender_aid.clone(),
        phone.clone(),
        urgent_said.clone(),
        WakeClass::UserActionRequired,
    );
    let urgent_envelope = seal_relay(
        &urgent_ctx,
        mailbox_kp.public_key(),
        &sender_slot,
        urgent_cmd,
        &mut rng,
    )?;
    let urgent_envelope_said = EnvelopeSaid::derive(&urgent_envelope)?;
    let teaser_ctx = PushTeaserContext::new(urgent_ctx, urgent_envelope_said.clone());
    let push_teaser = seal_push_teaser(
        &teaser_ctx,
        &teaser_public,
        &sender_slot,
        preview_text,
        &mut rng,
    )?;
    let urgent_enqueue = MailboxEnqueue {
        recipient_node: phone.clone(),
        sender_aid: sender_aid.clone(),
        command_said: urgent_said.clone(),
        envelope_said: urgent_envelope_said,
        wake_class: WakeClass::UserActionRequired,
        collapse_key: Some(urgent_said),
        sealed_envelope: urgent_envelope,
        push_teaser: Some(push_teaser),
    };
    assert_eq!(
        within_step(
            "phone_enqueue_urgent",
            phone_mailbox.enqueue(phone.clone(), urgent_enqueue),
        )
        .await???
        .disposition,
        EnqueueDisposition::Enqueued
    );
    let urgent_disp =
        within_step("next_wake_urgent", push_worker.next_wake_disposition()).await??;
    assert!(matches!(
        urgent_disp,
        Some(PushDisposition::Dispatched { .. })
    ));

    // Verify 3 dispatches total (2 BackgroundSync + 1 UserAlert; 3rd BackgroundSync dropped).
    let dispatched_orders = recorder.snapshot();
    assert_eq!(dispatched_orders.len(), 3);
    let alert_order = dispatched_orders.last().ok_or("missing alert order")?;
    assert_eq!(alert_order.priority, PushPriorityProfile::UserAlert);
    let delivered_teaser = alert_order
        .push_teaser
        .as_ref()
        .ok_or("missing inline teaser")?;

    // Offline iOS NSE / Android FCM simulation: pure `selo_core::open_push_teaser` decrypts!
    let opened = open_push_teaser(
        &alert_order.teaser_context,
        &teaser_keyring,
        SenderAuthority::VerifiedKel(&phone_kel),
        delivered_teaser,
    )?;
    assert_eq!(opened.plaintext(), preview_text);

    // Defect inversion: swapping envelope_said breaks HPKE AAD binding cleanly!
    let other_device = device(9)?;
    let swapped_said = EnvelopeSaid::derive(&mailbox_envelope_from(9, 1, 0xEE)?.sealed_envelope)?;
    let tampered_ctx = PushTeaserContext::new(
        EnvelopeContext::new(
            sender_aid,
            other_device,
            alert_order.collapse_key.clone(),
            WakeClass::UserActionRequired,
        ),
        swapped_said,
    );
    assert!(
        open_push_teaser(
            &tampered_ctx,
            &teaser_keyring,
            SenderAuthority::VerifiedKel(&phone_kel),
            delivered_teaser,
        )
        .is_err()
    );
    let _ = Bytes::new();

    within_step("shutdown_phone", phone_app.shutdown()).await??;
    Box::pin(within_step("shutdown_push", push_worker.shutdown())).await??;
    Box::pin(within_step("shutdown_hub", hub.shutdown())).await??;
    Ok(())
}
