//! End-to-end virtual-actor tests for [`DeviceMailboxActor`] and [`FailSafeOwnershipResolver`]:
//! - Direct per-device virtual actors (`VirtualActorsSpec::with_factory`) with `CallContext`
//!   principal enforcement;
//! - Full E2EE roundtrip (`seal_relay` -> `EnvelopeSaid::derive` -> `seal_push_teaser` ->
//!   `enqueue` -> `RelayWakeSignal` -> `open_push_teaser` -> `fetch_batch` -> `open_relay` ->
//!   `ack_up_to`), plus swapped-`envelope_said` defect-inversion proof;
//! - Cross-device snooping refusal, sender-AID spoofing refusal, and misrouted-envelope refusal;
//! - Registrar allowlist outage fail-safe downgrade to `OpenExternal` (while preserving the
//!   owner's reserved slice) and immediate revocation drop from `TrustedAllowlisted`.

mod directory_fixtures;
mod kel_fixtures;

use std::collections::BTreeMap;
use std::error::Error;
use std::future::{Future, ready};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::actors::external::{Outcome, Service};
use bombay::ports::identity::{
    CallContext, CallerSession, OperationPermission, PrincipalAid, RuntimeSessionId,
};
use bombay::prelude::*;
use directory_fixtures::{ADD, CUT, KeptDirectory, RootController};
use selo_actors::{
    AnnounceWake, DeviceMailboxActor, FailSafeOwnershipResolver, InMemoryRelayQueue,
    InMemoryRelayTable, MailboxBackend, MailboxOwnerRefusal, MailboxQuotaPolicy, MailboxWorker,
    ReadTrustedSenders, ResolveDeviceController, StoreFault, TrustedMailboxSenders,
};
use selo_bombay::{
    DEVICE_MAILBOX_PROTOCOL, EnqueueDisposition, MailboxCursor, MailboxEnqueue, MailboxFetch,
    MailboxFetchLimit, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt, RelayRefusal,
    RelayWakeSignal, TRUSTED_MAILBOX_SENDER_ROLE,
};
use selo_core::{
    CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeContext, EnvelopeSaid, InceptionConfig,
    KeyAlgorithm, PushTeaserContext, RelayCryptoError, SecretSeed, SenderAid, SenderAuthority,
    SenderSigningSlot, Signer, SoftwareCustody, WakeClass, XWingEncryptionKeyring, XWingKeyPair,
    XWingKeyPurpose, incept, open_push_teaser, open_relay, pq_pre_rotation_commitment,
    seal_push_teaser, seal_relay,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopRelay = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

const ENVELOPE_BYTES: u32 = 60_000;

const ONE_ENVELOPE_EACH: MailboxQuotaPolicy = MailboxQuotaPolicy {
    owner_reserved_bytes: ENVELOPE_BYTES,
    trusted_reserved_bytes: ENVELOPE_BYTES,
    trusted_per_sender_cap_bytes: ENVELOPE_BYTES,
    open_external_bytes: ENVELOPE_BYTES,
    open_per_sender_cap_bytes: ENVELOPE_BYTES,
};

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

fn verified_call_context(principal_qb64: &str) -> Result<CallContext, Box<dyn Error>> {
    let principal: PrincipalAid = principal_qb64.parse()?;
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("device-mailbox-test"))
        .map_err(|err| format!("runtime session id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
}

fn test_envelope(
    recipient: &DeviceNodeAid,
    sender_aid: &SenderAid,
    tag: u8,
) -> Result<MailboxEnqueue, Box<dyn Error>> {
    let mut envelope = mailbox_envelope_from(1, 1, tag)?;
    envelope.recipient_node = recipient.clone();
    envelope.sender_aid = sender_aid.clone();
    envelope.envelope_said = EnvelopeSaid::derive(&envelope.sealed_envelope)?;
    Ok(envelope)
}

#[derive(Clone)]
struct StaticControllers {
    owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for StaticControllers {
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

#[derive(Default)]
struct AllowlistHolder {
    by_controller: BTreeMap<ControllerAid, TrustedMailboxSenders>,
}

#[bombay::actor]
impl AllowlistHolder {
    fn set(&mut self, controller: ControllerAid, senders: TrustedMailboxSenders) {
        self.by_controller.insert(controller, senders);
    }

    fn get(&self, controller: ControllerAid) -> TrustedMailboxSenders {
        self.by_controller
            .get(&controller)
            .cloned()
            .unwrap_or_else(TrustedMailboxSenders::empty)
    }
}

#[derive(Clone)]
struct LiveDirectoryAllowlist {
    directory: ActorRef<AllowlistHolder>,
    outage: Arc<AtomicBool>,
}

impl Service<ReadTrustedSenders, StoreFault> for LiveDirectoryAllowlist {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        service: Self,
        operation: ReadTrustedSenders,
    ) -> Outcome<ReadTrustedSenders, StoreFault> {
        if service.outage.load(Ordering::Acquire) {
            return Outcome::Uncertain {
                operation,
                reason: StoreFault::new(io::Error::other("registrar unreachable")),
            };
        }
        match service.directory.get(operation.controller.clone()).await {
            Ok(senders) => Outcome::Completed(senders),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Default)]
struct RecordedWakes {
    signals: Vec<RelayWakeSignal>,
}

#[bombay::actor]
impl RecordedWakes {
    fn record(&mut self, signal: RelayWakeSignal) {
        self.signals.push(signal);
    }

    fn signals(&self) -> Vec<RelayWakeSignal> {
        self.signals.clone()
    }
}

#[derive(Clone)]
struct WakeRecorder {
    log: ActorRef<RecordedWakes>,
}

impl Service<AnnounceWake, StoreFault> for WakeRecorder {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(recorder: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        match recorder.log.record(operation.signal.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

struct SeededRng {
    state: u64,
}

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64_inner(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl selo_core::TryRng for SeededRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::try_from(self.next_u64_inner() >> 32).unwrap_or(0))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64_inner())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64_inner().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl selo_core::TryCryptoRng for SeededRng {}

struct RunningRelay {
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    allowlist: ActorRef<AllowlistHolder>,
    wakes: ActorRef<RecordedWakes>,
    outage: Arc<AtomicBool>,
    stop: StopRelay,
}

impl RunningRelay {
    async fn start(owners: BTreeMap<DeviceNodeAid, ControllerAid>) -> Result<Self, Box<dyn Error>> {
        let outage = Arc::new(AtomicBool::new(false));
        let outage_for_app = Arc::clone(&outage);
        let table_app = within(
            App::new()
                .actor(InMemoryRelayTable::new(ONE_ENVELOPE_EACH).stop_on_shutdown())
                .start(),
        )
        .await??;
        let relay_table = table_app
            .endpoint::<StopOnShutdown<InMemoryRelayTable>, _>()
            .ok_or("relay table endpoint missing")?;

        let capacity = MailboxCapacity::new(8)?;
        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .actor(AllowlistHolder::default())
                .actor(RecordedWakes::default())
                .actor_with(move |ctx| {
                    let backend = MailboxBackend {
                        owners: FailSafeOwnershipResolver {
                            controllers: StaticControllers { owners },
                            allowlists: LiveDirectoryAllowlist {
                                directory: ctx.actor::<AllowlistHolder, _>(),
                                outage: outage_for_app,
                            },
                        },
                        queue: InMemoryRelayQueue::new(relay_table),
                        wakes: WakeRecorder {
                            log: ctx.actor::<RecordedWakes, _>(),
                        },
                    };
                    MailboxWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(|ctx| {
                    let worker = ctx.actor::<StopOnShutdown<MailboxWorker>, _>();
                    VirtualActorsSpec::<DeviceMailboxActor, DeviceNodeAid, _>::with_factory(
                        VirtualActorPolicy::standard(),
                        move |_key: &DeviceNodeAid| DeviceMailboxActor::new(worker.clone()),
                    )
                })
                .start(),
        )
        .await??;

        let mailboxes = app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>();
        let allowlist = app.actor::<AllowlistHolder, _>();
        let wakes = app.actor::<RecordedWakes, _>();
        Ok(Self {
            mailboxes,
            allowlist,
            wakes,
            outage,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(table_app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

struct SealedPackage {
    enqueue: MailboxEnqueue,
    env_ctx: EnvelopeContext,
    relay_ring: XWingEncryptionKeyring,
    push_ring: XWingEncryptionKeyring,
}

fn incept_software_owner() -> Result<(SoftwareCustody, ControllerAid, VerifiedKel), Box<dyn Error>>
{
    let mut owner_seed = [10_u8; 32];
    let custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut owner_seed)?,
    )?;
    let mut next_seed = [19_u8; 32];
    let next = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut next_seed)?,
    )?;
    let next_digest = pq_pre_rotation_commitment(&next.current_verifying_key()?)?;
    let incepted = incept(&custody, &InceptionConfig::single_key(next_digest))?;
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(incepted.inception_frame.as_bytes())?;
    Ok((custody, incepted.aid, kel))
}

fn seal_for_phone(
    owner_custody: &SoftwareCustody,
    owner_kel: &VerifiedKel,
    owner_aid: &ControllerAid,
    phone: &DeviceNodeAid,
    plaintext: &[u8],
    teaser_text: &[u8],
) -> Result<SealedPackage, Box<dyn Error>> {
    let mut rng = SeededRng::new(0x5E10_0001);
    let relay_kp = XWingKeyPair::generate(XWingKeyPurpose::RelayEnvelope, &mut rng)?;
    let push_kp = XWingKeyPair::generate(XWingKeyPurpose::PushTeaser, &mut rng)?;
    let relay_pub = relay_kp.public_key().clone();
    let push_pub = push_kp.public_key().clone();
    let sender_aid = SenderAid::from(owner_aid.clone());
    let command_said = CommandSaid::derive(&sender_aid, phone, plaintext)?;
    let env_ctx = EnvelopeContext::new(
        sender_aid.clone(),
        phone.clone(),
        command_said.clone(),
        WakeClass::UserActionRequired,
    );
    let slot = SenderSigningSlot::from_verified_kel(owner_custody, owner_kel)?;
    let sealed_envelope = seal_relay(&env_ctx, &relay_pub, &slot, plaintext, &mut rng)?;
    let envelope_said = EnvelopeSaid::derive(&sealed_envelope)?;
    let teaser_ctx = PushTeaserContext::new(env_ctx.clone(), envelope_said.clone());
    let push_teaser = seal_push_teaser(&teaser_ctx, &push_pub, &slot, teaser_text, &mut rng)?;
    Ok(SealedPackage {
        enqueue: MailboxEnqueue {
            envelope_said,
            recipient_node: phone.clone(),
            sender_aid,
            command_said,
            wake_class: WakeClass::UserActionRequired,
            sealed_envelope,
            collapse_key: None,
            push_teaser: Some(push_teaser),
        },
        env_ctx,
        relay_ring: XWingEncryptionKeyring::new(relay_kp),
        push_ring: XWingEncryptionKeyring::new(push_kp),
    })
}

async fn assert_e2ee_wake_and_teaser_swap_rejection(
    relay: &RunningRelay,
    owner_kel: &VerifiedKel,
    phone: &DeviceNodeAid,
    pkg: &SealedPackage,
    teaser_text: &[u8],
) -> Result<EnvelopeSaid, Box<dyn Error>> {
    let announced = within(relay.wakes.signals()).await??;
    assert_eq!(announced.len(), 1);
    let signal = &announced[0];
    assert_eq!(signal.envelope_said, pkg.enqueue.envelope_said);
    let teaser_wire = signal.push_teaser.as_ref().ok_or("missing teaser")?;
    let opened = open_push_teaser(
        &signal.teaser_context(),
        &pkg.push_ring,
        SenderAuthority::VerifiedKel(owner_kel),
        teaser_wire,
    )?;
    assert_eq!(opened.plaintext(), teaser_text);
    assert_eq!(opened.bound_envelope_said(), &pkg.enqueue.envelope_said);

    let other_env = test_envelope(phone, &pkg.enqueue.sender_aid, 99)?;
    let swapped = PushTeaserContext::new(pkg.env_ctx.clone(), other_env.envelope_said);
    assert!(matches!(
        open_push_teaser(
            &swapped,
            &pkg.push_ring,
            SenderAuthority::VerifiedKel(owner_kel),
            teaser_wire,
        ),
        Err(RelayCryptoError::HpkeOpen { .. })
    ));
    Ok(opened.bound_envelope_said().clone())
}

async fn assert_phone_fetch_open_and_ack(
    relay: &RunningRelay,
    owner_kel: &VerifiedKel,
    phone: &DeviceNodeAid,
    laptop: &DeviceNodeAid,
    pkg: &SealedPackage,
    bound_said: &EnvelopeSaid,
    plaintext: &[u8],
) -> TestOutcome {
    let fetch = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(8)?,
    };
    let laptop_ctx = verified_call_context(&laptop.to_qb64())?;
    assert_eq!(
        within(relay.mailboxes.for_key(phone).fetch_batch(
            laptop_ctx.clone(),
            phone.clone(),
            fetch,
        ))
        .await??,
        Err(RelayRefusal::UnauthorizedCaller)
    );
    assert_eq!(
        within(relay.mailboxes.for_key(phone).ack_up_to(
            laptop_ctx,
            phone.clone(),
            MailboxSeq::FIRST,
        ))
        .await??,
        Err(RelayRefusal::UnauthorizedCaller)
    );
    let phone_ctx = verified_call_context(&phone.to_qb64())?;
    let batch = within(relay.mailboxes.for_key(phone).fetch_batch(
        phone_ctx.clone(),
        phone.clone(),
        fetch,
    ))
    .await???;
    assert_eq!(batch.items().len(), 1);
    let item = &batch.items()[0];
    assert_eq!(&item.envelope_said, bound_said);
    let opened_env = open_relay(
        &item.context(phone),
        &pkg.relay_ring,
        SenderAuthority::VerifiedKel(owner_kel),
        &item.sealed_envelope,
    )?;
    assert_eq!(opened_env.plaintext(), plaintext);
    assert_eq!(
        within(relay.mailboxes.for_key(phone).ack_up_to(
            phone_ctx.clone(),
            phone.clone(),
            item.seq,
        ))
        .await??,
        Ok(RelayAckReceipt {
            acked_through: MailboxSeq::FIRST,
        })
    );
    let after_ack = within(relay.mailboxes.for_key(phone).fetch_batch(
        phone_ctx,
        phone.clone(),
        fetch,
    ))
    .await???;
    assert_eq!(after_ack.items(), []);
    Ok(())
}

#[test]
fn device_mailbox_protocol_matches_selo_bombay_constant() {
    assert_eq!(
        <DeviceMailboxActor as bombay::remote::RemoteProtocol>::PROTOCOL,
        DEVICE_MAILBOX_PROTOCOL
    );
}

#[tokio::test]
async fn end_to_end_e2ee_teaser_binding_cross_device_and_spoof_guards() -> TestOutcome {
    let (owner_custody, owner_aid, owner_kel) = incept_software_owner()?;
    let phone = device(1)?;
    let laptop = device(2)?;
    let stranger = RootController::incept(30)?;
    let relay = RunningRelay::start(BTreeMap::from([
        (phone.clone(), owner_aid.clone()),
        (laptop.clone(), owner_aid.clone()),
    ]))
    .await?;

    let plaintext = b"approve merge of PR #42";
    let teaser_text = b"PR #42 ready for approval";
    let pkg = seal_for_phone(
        &owner_custody,
        &owner_kel,
        &owner_aid,
        &phone,
        plaintext,
        teaser_text,
    )?;

    // Misrouted envelope and spoofed sender_aid are refused before touching quota or queue.
    let owner_ctx = verified_call_context(&owner_aid.to_qb64())?;
    assert_eq!(
        within(relay.mailboxes.for_key(&laptop).enqueue(
            owner_ctx.clone(),
            laptop.clone(),
            pkg.enqueue.clone(),
        ))
        .await??,
        Err(RelayRefusal::MisroutedEnvelope)
    );
    let stranger_ctx = verified_call_context(&stranger.aid.to_qb64())?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            stranger_ctx,
            phone.clone(),
            pkg.enqueue.clone(),
        ))
        .await??,
        Err(RelayRefusal::UnauthorizedCaller)
    );

    // Legitimate owner enqueue succeeds and emits RelayWakeSignal carrying bound envelope_said.
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            owner_ctx,
            phone.clone(),
            pkg.enqueue.clone(),
        ))
        .await??,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Enqueued,
        })
    );
    let bound_said =
        assert_e2ee_wake_and_teaser_swap_rejection(&relay, &owner_kel, &phone, &pkg, teaser_text)
            .await?;

    assert_phone_fetch_open_and_ack(
        &relay,
        &owner_kel,
        &phone,
        &laptop,
        &pkg,
        &bound_said,
        plaintext,
    )
    .await?;
    relay.shutdown().await
}

#[tokio::test]
async fn allowlist_outage_degrades_fail_safe_to_open_external_and_revocation_drops_trusted_slice()
-> TestOutcome {
    let owner = RootController::incept(11)?;
    let org = RootController::incept(12)?;
    let stranger = RootController::incept(13)?;
    let phone = device(3)?;
    let org_sender = SenderAid::from(org.aid.clone());
    let stranger_sender = SenderAid::from(stranger.aid.clone());
    let owner_sender = SenderAid::from(owner.aid.clone());

    let mut directory = KeptDirectory::of(&owner);
    let add_reply = owner.replies(
        ADD,
        TRUSTED_MAILBOX_SENDER_ROLE,
        org_sender.as_identifier(),
        1,
    )?;
    directory.publish(&add_reply, owner.key_state()?)?;

    let relay = RunningRelay::start(BTreeMap::from([(phone.clone(), owner.aid.clone())])).await?;
    within(
        relay
            .allowlist
            .set(owner.aid.clone(), directory.state.trusted_mailbox_senders()),
    )
    .await??;

    // Saturate the 1-envelope OpenExternal slice via stranger.
    let stranger_ctx = verified_call_context(&stranger.aid.to_qb64())?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            stranger_ctx,
            phone.clone(),
            test_envelope(&phone, &stranger_sender, 1)?,
        ))
        .await??,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Enqueued,
        })
    );

    // Outage fail-safe: org degrades to OpenExternal (refused), owner still reaches Owner slice.
    relay.outage.store(true, Ordering::Release);
    let org_ctx = verified_call_context(&org.aid.to_qb64())?;
    let org_env = test_envelope(&phone, &org_sender, 2)?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            org_ctx.clone(),
            phone.clone(),
            org_env.clone(),
        ))
        .await??,
        Err(RelayRefusal::ExternalQuotaExceeded)
    );
    let owner_ctx = verified_call_context(&owner.aid.to_qb64())?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            owner_ctx,
            phone.clone(),
            test_envelope(&phone, &owner_sender, 3)?,
        ))
        .await??
        .map(|receipt| receipt.disposition),
        Ok(EnqueueDisposition::Enqueued)
    );

    // Registrar recovers -> org succeeds on TrustedAllowlisted slice.
    relay.outage.store(false, Ordering::Release);
    assert_eq!(
        within(
            relay
                .mailboxes
                .for_key(&phone)
                .enqueue(org_ctx.clone(), phone.clone(), org_env,)
        )
        .await??
        .map(|receipt| receipt.disposition),
        Ok(EnqueueDisposition::Enqueued)
    );

    // Revocation via Root-signed /end/role/cut immediately drops org back to OpenExternal.
    let cut_reply = owner.replies(
        CUT,
        TRUSTED_MAILBOX_SENDER_ROLE,
        org_sender.as_identifier(),
        2,
    )?;
    directory.publish(&cut_reply, owner.key_state()?)?;
    within(
        relay
            .allowlist
            .set(owner.aid.clone(), directory.state.trusted_mailbox_senders()),
    )
    .await??;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue(
            org_ctx,
            phone.clone(),
            test_envelope(&phone, &org_sender, 4)?,
        ))
        .await??,
        Err(RelayRefusal::ExternalQuotaExceeded)
    );
    relay.shutdown().await
}
