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

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::{Future, ready};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::prelude::App;
use bombay::remote::TopicSequenceProvenance;
use bytes::Bytes;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use mesh_support::{
    CALL_TIMEOUT, Fallible, HUB_SEED, LAPTOP_SEED, LoopbackDeployment, MeshPlacement, PHONE_SEED,
    PUSH_SEED, TestOutcome, custody, infra_aid, infra_key, infra_node,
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
    DEFAULT_PACER_CAPACITY, DEFAULT_PACER_IDLE_PASSIVATION, DevicePacingWindow, DispatchPushWake,
    PacingVerdict, PushDeliveryReceipt, PushDispatchOrder, PushDisposition, PushPacerPolicy,
    PushPriorityProfile, PushReservationId, PushTransportFault, PushWorkerConfig, SettledPushWake,
    should_admit_provenance, start_push_worker,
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

fn assert_reserved(
    verdict: PacingVerdict,
    expected: PushPriorityProfile,
) -> Fallible<PushReservationId> {
    match verdict {
        PacingVerdict::Reserved { reservation, order } if order.priority == expected => {
            Ok(reservation)
        }
        other => Err(format!("expected Reserved({expected:?}), got {other:?}").into()),
    }
}

#[test]
fn background_sync_two_phase_reserve_release_and_urgent_upgrade_hold() -> TestOutcome {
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

    // M2: Reserve bg1, fail/release it (simulating 503); retry MUST succeed without burning budget!
    let failed_res = assert_reserved(
        window.reserve(&bg1, t0, &policy),
        PushPriorityProfile::BackgroundSync,
    )?;
    assert_eq!(window.active_background_count(), 0);
    assert_eq!(window.in_flight_count(), 1);
    window.release_reservation(failed_res);
    assert_eq!(window.in_flight_count(), 0);

    let r1 = assert_reserved(
        window.reserve(&bg1, t0, &policy),
        PushPriorityProfile::BackgroundSync,
    )?;
    window.commit_delivery(r1, &policy);
    assert_eq!(
        window.reserve(&bg1, t0, &policy),
        PacingVerdict::DuplicateSuppressed
    );

    // M2: BackgroundSync for bg1 MUST NOT suppress a UserActionRequired upgrade for the SAME command_said!
    let mut upgraded_bg1 = bg1.clone();
    upgraded_bg1.wake_class = WakeClass::UserActionRequired;
    let r_upgrade = assert_reserved(
        window.reserve(&upgraded_bg1, at(500), &policy),
        PushPriorityProfile::UserAlert,
    )?;
    window.commit_delivery(r_upgrade, &policy);
    assert_eq!(
        window.reserve(&upgraded_bg1, at(600), &policy),
        PacingVerdict::DuplicateSuppressed
    );

    let r2 = assert_reserved(
        window.reserve(&bg2, at(1_000), &policy),
        PushPriorityProfile::BackgroundSync,
    )?;
    window.commit_delivery(r2, &policy);
    assert_eq!(
        window.reserve(&bg3, at(2_000), &policy),
        PacingVerdict::RateLimitedBackgroundSync
    );
    assert_eq!(window.collapsed_background_key(), Some(&bg3.collapse_key));
    let r_alert = assert_reserved(
        window.reserve(&alert, at(3_000), &policy),
        PushPriorityProfile::UserAlert,
    )?;
    window.commit_delivery(r_alert, &policy);
    let r3 = assert_reserved(
        window.reserve(&bg3, at(3_600_001), &policy),
        PushPriorityProfile::BackgroundSync,
    )?;
    window.commit_delivery(r3, &policy);
    Ok(())
}

#[test]
fn provenance_admits_relay_session_reset_and_out_of_order_and_skips_duplicates() -> TestOutcome {
    assert!(should_admit_provenance(&TopicSequenceProvenance::Initial {
        sequence: 0,
    }));
    assert!(should_admit_provenance(&TopicSequenceProvenance::InOrder));
    assert!(should_admit_provenance(
        &TopicSequenceProvenance::OutOfOrder {
            sequence: 2,
            highest: 5,
        }
    ));
    assert!(should_admit_provenance(&TopicSequenceProvenance::Gap {
        expected: 1,
        observed: 3,
        missed: 2,
    }));
    assert!(should_admit_provenance(
        &TopicSequenceProvenance::SessionReset {
            previous_runtime: bombay::ports::identity::RuntimeSessionId::try_from(
                Box::<str>::from("relay-old",)
            )
            .map_err(|err| format!("{err:?}"))?,
            current_runtime: bombay::ports::identity::RuntimeSessionId::try_from(Box::<str>::from(
                "relay-new",
            ))
            .map_err(|err| format!("{err:?}"))?,
            sequence: 0,
        }
    ));
    assert!(!should_admit_provenance(
        &TopicSequenceProvenance::Duplicate { sequence: 1 }
    ));
    assert!(!should_admit_provenance(
        &TopicSequenceProvenance::StaleOrDuplicate {
            sequence: 0,
            highest: 100,
        }
    ));
    let standard_cfg = PushWorkerConfig::standard();
    assert_eq!(DEFAULT_PACER_CAPACITY.get(), 16_384);
    assert!(DEFAULT_PACER_IDLE_PASSIVATION >= standard_cfg.policy.background_window);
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
    hub_cfg.relay.quota_policy.open_per_sender_cap_bytes = 2 * 1024 * 1024;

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
        let settled = within_step("next_wake_bg", push_worker.next_wake_disposition())
            .await??
            .ok_or("missing bg settlement")?;
        assert_eq!(settled.recipient, phone);
        if idx <= 2 {
            assert!(matches!(
                settled.disposition,
                PushDisposition::Dispatched { .. }
            ));
        } else {
            assert_eq!(
                settled.disposition,
                PushDisposition::RateLimitedBackgroundSync
            );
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
    let urgent_settled = within_step("next_wake_urgent", push_worker.next_wake_disposition())
        .await??
        .ok_or("missing urgent settlement")?;
    assert_eq!(urgent_settled.recipient, phone);
    assert!(matches!(
        urgent_settled.disposition,
        PushDisposition::Dispatched { .. }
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

    // Defect inversion 1 (L8): tampering ONLY recipient breaks HPKE AAD binding cleanly!
    let other_device = device(9)?;
    let tampered_recipient_ctx = PushTeaserContext::new(
        EnvelopeContext::new(
            sender_aid.clone(),
            other_device,
            alert_order.collapse_key.clone(),
            WakeClass::UserActionRequired,
        ),
        alert_order.teaser_context.envelope_said().clone(),
    );
    assert!(
        open_push_teaser(
            &tampered_recipient_ctx,
            &teaser_keyring,
            SenderAuthority::VerifiedKel(&phone_kel),
            delivered_teaser,
        )
        .is_err()
    );

    // Defect inversion 2 (L8): tampering ONLY envelope_said (same recipient!) breaks AAD binding!
    let swapped_said = EnvelopeSaid::derive(&mailbox_envelope_from(9, 1, 0xEE)?.sealed_envelope)?;
    let tampered_said_ctx = PushTeaserContext::new(
        EnvelopeContext::new(
            sender_aid,
            phone.clone(),
            alert_order.collapse_key.clone(),
            WakeClass::UserActionRequired,
        ),
        swapped_said,
    );
    assert!(
        open_push_teaser(
            &tampered_said_ctx,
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

#[derive(Clone)]
struct SlowOneDeviceTransport {
    slow_device: DeviceNodeAid,
    slow_delay: Duration,
}

impl Service<DispatchPushWake, PushTransportFault> for SlowOneDeviceTransport {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: DispatchPushWake,
    ) -> Outcome<DispatchPushWake, PushTransportFault> {
        if operation.order.recipient_node_aid == service.slow_device {
            tokio::time::sleep(service.slow_delay).await;
        }
        Outcome::Completed(PushDeliveryReceipt {
            ticket: operation.ticket,
            provider_message_id: format!("ok:{}", operation.order.recipient_node_aid.to_qb64()),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "verifies startup replay catch-up (M3), non-blocking concurrency across devices (M1), and timeout release (M2)"
)]
async fn replay_catch_up_and_non_blocking_concurrent_dispatch_with_timeout() -> TestOutcome {
    PUSH_TEST_CLOCK_MS.store(1_700_000_000_000, Ordering::Release);
    let data_dir = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let hub_aid = infra_aid(HUB_SEED)?;
    let hub_node = infra_node(HUB_SEED)?;
    let household = deployment.household();
    let controller = household.controller.clone();
    let phone = household.phone.clone();
    let laptop = household.laptop.clone();

    let mut hub_cfg = HubNodeConfig::standard(hub_aid);
    hub_cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    hub_cfg.routing = RoutingMode::ForwardingEnabled;
    hub_cfg.relay.quota_policy.open_per_sender_cap_bytes = 2 * 1024 * 1024;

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
            hub_cfg,
            deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
            SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
            controllers,
        ),
    ))
    .await??;

    // M3: Enqueue a wake BEFORE selo-push connects so it sits in the hub's bounded replay buffer!
    let phone_app = Box::pin(within_step(
        "start_phone_app",
        App::new()
            .identity(deployment.device_mesh(&phone, PHONE_SEED)?)
            .start(),
    ))
    .await??;
    let laptop_app = Box::pin(within_step(
        "start_laptop_app",
        App::new()
            .identity(deployment.device_mesh(&laptop, LAPTOP_SEED)?)
            .start(),
    ))
    .await??;
    let phone_mailbox = phone_app.remote::<selo_actors::DeviceMailboxActor>(hub_node.clone());
    let laptop_mailbox = laptop_app.remote::<selo_actors::DeviceMailboxActor>(hub_node.clone());

    let mut missed_enqueue = mailbox_envelope_from(1, 1, 0x91)?;
    missed_enqueue.recipient_node = laptop.clone();
    missed_enqueue.sender_aid = SenderAid::from(laptop.clone());
    missed_enqueue.wake_class = WakeClass::UserActionRequired;
    missed_enqueue.envelope_said = EnvelopeSaid::derive(&missed_enqueue.sealed_envelope)?;
    assert_eq!(
        within_step(
            "laptop_enqueue_offline",
            laptop_mailbox.enqueue(laptop.clone(), missed_enqueue)
        )
        .await???
        .disposition,
        EnqueueDisposition::Enqueued
    );
    // Allow hub's deferred wake publisher to buffer the missed wake before push connects.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // M1: Configure transport where `phone` hangs 5s (> 400ms dispatch_timeout), while `laptop` is instant!
    let slow_transport = SlowOneDeviceTransport {
        slow_device: phone.clone(),
        slow_delay: Duration::from_secs(5),
    };
    let mut push_cfg = PushWorkerConfig::standard();
    push_cfg.clock = controlled_push_clock;
    push_cfg.dispatch_timeout = Duration::from_millis(400);
    let mut push_worker = Box::pin(within_step(
        "start_push_worker",
        start_push_worker(
            push_cfg,
            deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?,
            &hub_node,
            slow_transport,
        ),
    ))
    .await??;

    // M3: Missed wake published while push was offline MUST be replayed and delivered first!
    assert!(push_worker.metrics().replayed_wakes >= 1);
    let replayed_settled = within_step("replayed_wake", push_worker.next_wake_disposition())
        .await??
        .ok_or("missing replayed settlement")?;
    assert_eq!(replayed_settled.recipient, laptop);
    assert!(matches!(
        replayed_settled.disposition,
        PushDisposition::Dispatched { .. }
    ));

    // M1: Enqueue slow wake to `phone`, then fast wake to `laptop` immediately after.
    // Fast `laptop` wake MUST settle strictly BEFORE slow `phone` times out!
    let mut slow_env = mailbox_envelope_from(1, 1, 0x92)?;
    slow_env.recipient_node = phone.clone();
    slow_env.sender_aid = SenderAid::from(phone.clone());
    slow_env.wake_class = WakeClass::UserActionRequired;
    slow_env.envelope_said = EnvelopeSaid::derive(&slow_env.sealed_envelope)?;
    assert_eq!(
        within_step(
            "enqueue_slow",
            phone_mailbox.enqueue(phone.clone(), slow_env)
        )
        .await???
        .disposition,
        EnqueueDisposition::Enqueued
    );

    let mut fast_env = mailbox_envelope_from(1, 1, 0x93)?;
    fast_env.recipient_node = laptop.clone();
    fast_env.sender_aid = SenderAid::from(laptop.clone());
    fast_env.wake_class = WakeClass::UserActionRequired;
    fast_env.envelope_said = EnvelopeSaid::derive(&fast_env.sealed_envelope)?;
    assert_eq!(
        within_step(
            "enqueue_fast",
            laptop_mailbox.enqueue(laptop.clone(), fast_env)
        )
        .await???
        .disposition,
        EnqueueDisposition::Enqueued
    );

    let first_settled = within_step("first_settled", push_worker.next_wake_disposition())
        .await??
        .ok_or("missing first settlement")?;
    let second_settled = within_step("second_settled", push_worker.next_wake_disposition())
        .await??
        .ok_or("missing second settlement")?;

    // Strict M1 ordering: fast `laptop` MUST finish Dispatched BEFORE slow `phone` times out!
    assert_eq!(first_settled.recipient, laptop);
    assert!(matches!(
        first_settled.disposition,
        PushDisposition::Dispatched { .. }
    ));
    assert_eq!(second_settled.recipient, phone);
    assert!(matches!(
        second_settled.disposition,
        PushDisposition::DeliveryUncertain { .. }
    ));

    within_step("shutdown_phone", phone_app.shutdown()).await??;
    within_step("shutdown_laptop", laptop_app.shutdown()).await??;
    Box::pin(within_step("shutdown_push", push_worker.shutdown())).await??;
    Box::pin(within_step("shutdown_hub", hub.shutdown())).await??;
    Ok(())
}

#[derive(Clone, Default)]
struct FailOncePerCommandTransport {
    failed_once: Arc<Mutex<BTreeSet<String>>>,
}

impl Service<DispatchPushWake, PushTransportFault> for FailOncePerCommandTransport {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: DispatchPushWake,
    ) -> Outcome<DispatchPushWake, PushTransportFault> {
        let key = operation.order.collapse_key.to_qb64();
        let first_attempt = service
            .failed_once
            .lock()
            .is_ok_and(|mut guard| guard.insert(key));
        if first_attempt {
            tokio::time::sleep(Duration::from_millis(5)).await;
            return Outcome::Uncertain {
                operation,
                reason: PushTransportFault::new(std::io::Error::other(
                    "simulated transient 503 on first attempt",
                )),
            };
        }
        Outcome::Completed(PushDeliveryReceipt {
            ticket: operation.ticket,
            provider_message_id: format!("retry-ok-{}", operation.ticket.number()),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "verifies cancel-safe collector across > in_flight burst (H-D) and bounded transient retry recovery (M-E)"
)]
async fn cancel_safe_collector_survives_burst_above_in_flight_and_transient_retry_recovers()
-> TestOutcome {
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
    hub_cfg.relay.quota_policy.open_per_sender_cap_bytes = 2 * 1024 * 1024;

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

    // Small in_flight = 8 with 24 wakes (3x in_flight!) + transient fail-once transport +
    // deliberate select!/timeout cancellation proves zero leaked settlements (H-D) and
    // automatic transient retry recovery (M-E)!
    let mut push_cfg = PushWorkerConfig::standard();
    push_cfg.clock = controlled_push_clock;
    push_cfg.in_flight = MailboxCapacity::new(8).unwrap_or_default();
    push_cfg.max_dispatch_retries = 2;
    let mut push_worker = Box::pin(within_step(
        "start_push_worker",
        start_push_worker(
            push_cfg,
            deployment.infra_mesh(PUSH_SEED, MeshPlacement::Connecting)?,
            &hub_node,
            FailOncePerCommandTransport::default(),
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

    let total_wakes = 24_u8;
    let mut expected_saids = BTreeSet::new();
    for idx in 1_u8..=total_wakes {
        let mut env = mailbox_envelope_from(1, 1, 0xA0_u8.wrapping_add(idx))?;
        env.recipient_node = phone.clone();
        env.sender_aid = SenderAid::from(phone.clone());
        env.wake_class = WakeClass::UserActionRequired;
        env.envelope_said = EnvelopeSaid::derive(&env.sealed_envelope)?;
        expected_saids.insert(env.command_said.clone());
        assert_eq!(
            within_step("enqueue_burst", phone_mailbox.enqueue(phone.clone(), env))
                .await???
                .disposition,
            EnqueueDisposition::Enqueued
        );
    }

    // Repeatedly cancel `next_wake_disposition()` with short timeouts while draining all 24 wakes!
    // Before H-D fix, losing > 8 settlements wedged `pending_settlements == max_in_flight` forever!
    let mut settled_saids = BTreeSet::new();
    while settled_saids.len() < usize::from(total_wakes) {
        // Deliberately provoke select!/timeout cancellations on the first few polls.
        if settled_saids.len() < 12 {
            let probed = timeout(
                Duration::from_millis(1),
                push_worker.next_wake_disposition(),
            )
            .await;
            if let Ok(Ok(Some(SettledPushWake {
                recipient,
                command_said,
                disposition,
            }))) = probed
            {
                assert_eq!(recipient, phone);
                assert!(matches!(disposition, PushDisposition::Dispatched { .. }));
                settled_saids.insert(command_said);
                continue;
            }
        }
        let SettledPushWake {
            recipient,
            command_said,
            disposition,
        } = within_step("drain_burst", push_worker.next_wake_disposition())
            .await??
            .ok_or("stream ended early during burst")?;
        assert_eq!(recipient, phone);
        assert!(matches!(disposition, PushDisposition::Dispatched { .. }));
        settled_saids.insert(command_said);
    }
    assert_eq!(settled_saids, expected_saids);

    within_step("shutdown_phone", phone_app.shutdown()).await??;
    Box::pin(within_step("shutdown_push", push_worker.shutdown())).await??;
    Box::pin(within_step("shutdown_hub", hub.shutdown())).await??;
    Ok(())
}
