//! Wave `S4-B1` Stage-9 Red-Team defect-inversion and aggregate-guard suite for `selo-actors`:
//! - **(A) Seat-B High-1:** `rip` framed without `-G` (`TelSource`) re-sealed after KEL recovery
//!   at both `head.tel_sn == 0` (Case A1) and `head.tel_sn > 0` (Case A2).
//! - **(B) Seat-B Medium-1:** Idempotent `vcp`/`rip` inception replay with a distinct valid `-A`
//!   controller signature attachment.
//! - **(C) Seat-B Medium-2 + `credential.rs`:** V1 direct replacement of orphaned `iss` and
//!   orphaned `rev`, refusal of `rev` against orphaned `iss`, and standing `Revoked` idempotency.
//! - **(D) Blindable recovery, fork/sequence guards, late openings & out-of-order pre-seal
//!   stream recovery:** Direct replacement without restoring `rip`, `rip` vs skip-ahead `upd`
//!   under `!diverged` and `diverged` when `upd_1` stands, opened `bup` preservation across
//!   unopened restore, late `"issued"` and `acdc = None` `"revoked"` `bup` openings, wrong-issuer
//!   advance, and `StandingChain` gap-rejection across pre-sealed out-of-order events.
//! - **(E) Pure `sans-IO` `TelRegistryEntity` `Handle` guards & direct `ExternalMailboxBackend`
//!   `verify_caller`:** Every branch of `InceptTelRegistry`, `AdvanceBlindableRegistry`, and
//!   `breaks_off_at`, plus direct `ExternalMailboxBackend` unpinned-caller rejection.

mod kel_fixtures;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::error::Error;
use std::future::{Future, ready};
use std::io;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::durable::{AggregateHosting, StoreConfig};
use bombay::ports::identity::{PrincipalAid, ProtocolName};
use bombay::ports::outbox::{
    OutboxDispatch, OutboxTransportPort, OwnedOutboxRoute, PublicationConfirmation,
    PublicationOutcome,
};
use bombay::prelude::{ActorExt as _, StopOnShutdown};
use bombay::{ActorRef, App, MailboxCapacity};
use bytes::Bytes;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::{Labeler, Noncer, Number};
use cesr_stream::group::{BlindedStateQuadruple, BlindedStateQuadruples, ControllerIdxSigs};
use kel_fixtures::{
    RotationSpec, WitnessSet, controller_key, inception, interaction, rotation, signed_frame,
    subject_of,
};
use keri_codec::{
    BlidCommitment as _, Exn, Serialize as _, SerializedBlindableEvent, SerializedEvent, TelSource,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BlidAttributeBlock, ConfigTrait, Identifier, Said, Seal, TransactionDisclosure,
    TransactionState,
};
use mnesis::{AggregateState as _, Handle, Version, events};
use mnesis_inmemory::{
    InMemoryAllPos, InMemoryAllStream, InMemoryStore, InMemoryStoreError, InMemoryStream,
};
use mnesis_store::inbox::{
    AuthorityChange, CommandCommit, CommandInbox, CommandKey, CommandLookup, CommandWrite,
    GuardedCommit, GuardedWrite, PolicyChange, PolicyInbox, PolicyRead, PolicyRevision,
    PolicyValue,
};
use mnesis_store::{AppendError, PendingBatch, RawEventStore, Store, StreamKey};
use selo_actors::{
    AdvanceBlindableRegistry, AnnounceWake, BlindableRecoveryBase, ClockFault,
    CredentialStatusEntity, DeliverExternalEnvelope, ExnExternalSenderVerifier,
    ExternalMailboxBackend, FailSafeOwnershipResolver, InMemoryRelayQueue, InMemoryRelayTable,
    InceptTelRegistry, IssuerTelQuotaEntity, KelCborCodec, MailboxBackend, MailboxOperation,
    MailboxOperationKind, MailboxOutcome, MailboxOwnerRefusal, MailboxQuotaPolicy,
    MailboxSettlement, MailboxTicket, ReadTrustedSenders, ResolveDeviceController,
    ResolveIssuerVerifiedKel, ResolveSenderVerifiedKel, ResolvedIssuerKel, ResolvedSenderKel,
    StoreFault, StoreInstant, TEL_CREDENTIAL_STREAM_FAMILY, TEL_QUOTA_STREAM_FAMILY,
    TEL_REGISTRY_STREAM_FAMILY, TEL_REVOKED_OUTBOX_ROUTE, TelRegistryBackend, TelRegistryEntity,
    TelRegistryEvent, TelRegistryIngress, TelRegistryState, TelRegistryWorker,
    TrustedMailboxSenders, WitnessTailStatus,
};
use selo_bombay::{
    ExternalMailboxEnqueue, ExternalSenderProof, FrameBatch, KelAnchor, RelayRefusal,
    TelCommittedRecord, TelFrameSubmission, TelIlk, TelRegistryRefusal, TelRevokedNotice,
    TelStatusAnswer, TelStatusQuery,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder,
    BoundStateUpdateBuilder, CesrFrame, CommandSaid, ControllerAid, CustodyError, EnvelopeSaid,
    EventSaid, InfraNodeAid, IssueBuilder, KeyAlgorithm, KeyTransferability,
    RegistryInceptionBuilder, RevokeBuilder, SecretSeed, SenderAid, SequenceNo, SoftwareKeyPair,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{SELO_ORGANIZATION_SCHEMA_SAID, VerificationPolicy, VerifiedKel, Verifier};
use tokio::sync::Notify;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopFn = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

const DT_ISS_1: &str = "2026-04-01T10:03:00.000000+00:00";
const DT_ISS_2: &str = "2026-04-01T11:03:00.000000+00:00";
const DT_ISS_FORK: &str = "2026-04-01T12:03:00.000000+00:00";
const DT_REV_1: &str = "2026-04-02T12:00:00.000000+00:00";
const DT_REV_2: &str = "2026-04-02T13:00:00.000000+00:00";
const DT_REV_FORK: &str = "2026-04-02T14:00:00.000000+00:00";
const ORG_ATTRS_JSON: &str = "{\"display_name\":\"Selo Lab\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"selo-lab\",\"primary_domain\":\"selo.example\"}";

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), Box::pin(work)).await?)
}

fn fixed_relay_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_secs(1_790_813_101))
}

fn seed_from_tag(domain: &[u8], index: u8) -> Result<SecretSeed, CustodyError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[index]);
    let mut raw = *hasher.finalize().as_bytes();
    SecretSeed::from_bytes(&mut raw)
}

fn infra_aid_from_tag(tag: &[u8]) -> Result<InfraNodeAid, Box<dyn Error>> {
    let pair = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_from_tag(tag, 0)?,
    )?;
    Ok(InfraNodeAid::new(pair.basic_prefix())?)
}

fn protocol_family(raw: &'static str) -> Result<ProtocolName, Box<dyn Error>> {
    ProtocolName::try_from(Box::<str>::from(raw))
        .map_err(|err| format!("invalid protocol family {raw}: {err:?}").into())
}

fn salt128_from(tag: &[u8]) -> Result<Noncer<'static>, Box<dyn Error>> {
    let bytes = *blake3::hash(tag).as_bytes();
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(bytes[..16].to_vec())?
        .build()?
        .into_static())
}

fn salt256_from(tag: &[u8]) -> Result<Noncer<'static>, Box<dyn Error>> {
    let bytes = *blake3::hash(tag).as_bytes();
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(bytes.to_vec())?
        .build()?
        .into_static())
}

fn empty_noncer() -> Result<Noncer<'static>, Box<dyn Error>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Empty)
        .with_raw(Vec::new())?
        .build()?
        .into_static())
}

fn said_as_noncer(said: &Said<'_>) -> Result<Noncer<'static>, Box<dyn Error>> {
    Ok(MatterBuilder::new()
        .from_qualified_base64(said.to_qb64().as_bytes())?
        .narrow::<NoncerCode>()?
        .into_static())
}

fn parse_said_qb64_str(qb64: &str) -> Result<Said<'static>, Box<dyn Error>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<DigestCode>()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn said_from_tag(tag: &[u8]) -> Result<Said<'static>, Box<dyn Error>> {
    let raw = *blake3::hash(tag).as_bytes();
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(raw.to_vec())?
        .build()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn tel_event_seal(
    subject: &Said<'static>,
    tel_sn: u128,
    event_said: &Said<'static>,
) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(subject.clone()),
        s: Number::new(tel_sn),
        d: event_said.clone(),
    }
}

fn verify_kel_bytes(bytes: &[u8]) -> Result<VerifiedKel, Box<dyn Error>> {
    Ok(Verifier::new(VerificationPolicy::standard()).verify_kel_stream(bytes)?)
}

fn frame_v1_at_kel(
    issuer: &ControllerAid,
    kel_sn: u128,
    kel_event: &SerializedEvent,
    tel_event: &SerializedEvent,
    sigs: Option<&ControllerIdxSigs>,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let src = TelSource::new(Number::new(kel_sn), kel_event.said().clone());
    let wire = tel_event.frame_tel_v1(sigs, Some(&src), None)?;
    Ok(TelFrameSubmission {
        issuer: issuer.clone(),
        anchoring_kel_sn: SequenceNo::new(kel_sn),
        tel_frame: CesrFrame::new(Bytes::from(wire))?,
    })
}

fn frame_blindable_sourced(
    issuer: &ControllerAid,
    kel_sn: u128,
    kel_event: &SerializedEvent,
    tel_event: &SerializedBlindableEvent,
    sigs: Option<&ControllerIdxSigs>,
    blinded: Option<&BlindedStateQuadruples>,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let src = TelSource::new(Number::new(kel_sn), kel_event.said().clone());
    let wire = tel_event.frame_v2(Some(&src), sigs, blinded, None, None)?;
    Ok(TelFrameSubmission {
        issuer: issuer.clone(),
        anchoring_kel_sn: SequenceNo::new(kel_sn),
        tel_frame: CesrFrame::new(Bytes::from(wire))?,
    })
}

fn frame_blindable_unsourced(
    issuer: &ControllerAid,
    kel_sn: u128,
    signing_key: &kel_fixtures::ControllerKey,
    tel_event: &SerializedBlindableEvent,
    blinded: Option<&BlindedStateQuadruples>,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let sig = signing_key.sign_indexed(tel_event.as_bytes(), 0)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let wire = tel_event.frame_v2(None, Some(&sigs), blinded, None, None)?;
    Ok(TelFrameSubmission {
        issuer: issuer.clone(),
        anchoring_kel_sn: SequenceNo::new(kel_sn),
        tel_frame: CesrFrame::new(Bytes::from(wire))?,
    })
}

// ============================================================================
// Shared Hub Fixture
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq)]
struct CapturedRevocationNotice {
    destination: String,
    notice: TelRevokedNotice,
}

#[derive(Default)]
struct OutboxNoticeLog {
    notices: Vec<CapturedRevocationNotice>,
}

#[bombay::actor]
impl OutboxNoticeLog {
    fn record(&mut self, item: CapturedRevocationNotice) {
        self.notices.push(item);
    }

    fn notices(&self) -> Vec<CapturedRevocationNotice> {
        self.notices.clone()
    }
}

#[derive(Clone)]
struct RecordingOutboxTransport {
    log: ActorRef<OutboxNoticeLog>,
    woken: Arc<Notify>,
}

impl OutboxTransportPort for RecordingOutboxTransport {
    type Error = StoreFault;

    async fn publish(&self, dispatch: &OutboxDispatch) -> Result<PublicationOutcome, Self::Error> {
        let OwnedOutboxRoute::External { destination, .. } = dispatch.intent().route() else {
            return Err(StoreFault::new(io::Error::other("expected external route")));
        };
        let route_text = std::str::from_utf8(destination)
            .map_err(|err| StoreFault::new(io::Error::other(err)))?
            .to_owned();
        let notice: TelRevokedNotice = ciborium::de::from_reader(dispatch.intent().payload())
            .map_err(|err| StoreFault::new(io::Error::other(err)))?;
        self.log
            .record(CapturedRevocationNotice {
                destination: route_text,
                notice,
            })
            .await
            .map_err(StoreFault::new)?;
        self.woken.notify_waiters();
        Ok(PublicationOutcome::Confirmed(
            PublicationConfirmation::ExternalEffectConfirmed,
        ))
    }
}

#[derive(Default)]
struct KelDirectoryActor {
    kels: BTreeMap<ControllerAid, ResolvedIssuerKel>,
}

#[bombay::actor]
impl KelDirectoryActor {
    fn put(
        &mut self,
        issuer: ControllerAid,
        kel: Box<VerifiedKel>,
        tail_status: WitnessTailStatus,
    ) {
        self.kels.insert(
            issuer,
            ResolvedIssuerKel {
                verified: *kel,
                tail_status,
            },
        );
    }

    fn get(&self, issuer: ControllerAid) -> Option<Box<ResolvedIssuerKel>> {
        self.kels.get(&issuer).cloned().map(Box::new)
    }
}

#[derive(Clone)]
struct CatalogKelLookup {
    catalog: ActorRef<KelDirectoryActor>,
}

impl Service<ResolveIssuerVerifiedKel, StoreFault> for CatalogKelLookup {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        lookup: Self,
        operation: ResolveIssuerVerifiedKel,
    ) -> Outcome<ResolveIssuerVerifiedKel, StoreFault> {
        match lookup.catalog.get(operation.issuer.clone()).await {
            Ok(Some(resolved)) => Outcome::Completed(Some(*resolved)),
            Ok(None) => Outcome::Completed(None),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

struct RunningTelHub {
    ingress: ActorRef<TelRegistryIngress>,
    kels: ActorRef<KelDirectoryActor>,
    outbox: ActorRef<OutboxNoticeLog>,
    outbox_notify: Arc<Notify>,
    stop: StopFn,
}

impl RunningTelHub {
    async fn start(max_registries: u32) -> Result<Self, Box<dyn Error>> {
        let outbox_notify = Arc::new(Notify::new());
        let capture_app = within(App::new().actor(OutboxNoticeLog::default()).start()).await??;
        let outbox = capture_app.actor::<OutboxNoticeLog, _>();
        let recorder = RecordingOutboxTransport {
            log: outbox.clone(),
            woken: Arc::clone(&outbox_notify),
        };

        let capacity = MailboxCapacity::new(16)?;
        let events = Store::new(InMemoryStore::new());
        let store_cfg = StoreConfig::new(events.clone()).codec(KelCborCodec::default());
        let max_registries_per_issuer =
            NonZeroU32::new(max_registries).ok_or("max_registries must be non-zero")?;
        let quota_family = protocol_family(TEL_QUOTA_STREAM_FAMILY)?;
        let cred_family = protocol_family(TEL_CREDENTIAL_STREAM_FAMILY)?;
        let reg_family = protocol_family(TEL_REGISTRY_STREAM_FAMILY)?;

        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .store(store_cfg)
                .actor(AggregateHosting::new(IssuerTelQuotaEntity).family(quota_family))
                .actor(
                    AggregateHosting::new(CredentialStatusEntity)
                        .family(cred_family)
                        .with_outbox_target(recorder.clone()),
                )
                .actor(
                    AggregateHosting::new(TelRegistryEntity)
                        .family(reg_family)
                        .with_outbox_target(recorder),
                )
                .actor(KelDirectoryActor::default())
                .actor_with(move |ctx| {
                    let backend = TelRegistryBackend {
                        quotas: ctx.entities::<IssuerTelQuotaEntity, _>(),
                        credentials: ctx.entities::<CredentialStatusEntity, _>(),
                        registries: ctx.entities::<TelRegistryEntity, _>(),
                        events,
                        key_states: CatalogKelLookup {
                            catalog: ctx.actor::<KelDirectoryActor, _>(),
                        },
                        max_registries_per_issuer,
                    };
                    TelRegistryWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(|ctx| {
                    TelRegistryIngress::new(ctx.actor::<StopOnShutdown<TelRegistryWorker>, _>())
                })
                .start(),
        )
        .await??;

        Ok(Self {
            ingress: app.actor::<TelRegistryIngress, _>(),
            kels: app.actor::<KelDirectoryActor, _>(),
            outbox,
            outbox_notify,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(capture_app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    async fn publish_kel(&self, issuer: &ControllerAid, kel: &VerifiedKel) -> TestOutcome {
        within(self.kels.put(
            issuer.clone(),
            Box::new(kel.clone()),
            WitnessTailStatus::Clean,
        ))
        .await??;
        Ok(())
    }

    async fn submit(
        &self,
        sub: TelFrameSubmission,
    ) -> Result<Result<TelCommittedRecord, TelRegistryRefusal>, Box<dyn Error>> {
        Ok(within(self.ingress.submit_tel_frame(sub)).await??)
    }

    async fn status(
        &self,
        registry_said: &EventSaid,
        subject_said: &EventSaid,
    ) -> Result<Result<TelStatusAnswer, TelRegistryRefusal>, Box<dyn Error>> {
        Ok(within(self.ingress.query_tel_status(TelStatusQuery {
            registry_said: registry_said.clone(),
            subject_said: subject_said.clone(),
        }))
        .await??)
    }

    async fn wait_for_outbox_count(
        &self,
        expected: usize,
    ) -> Result<Vec<CapturedRevocationNotice>, Box<dyn Error>> {
        within(async {
            loop {
                let notified = self.outbox_notify.notified();
                let current = self.outbox.notices().await?;
                if current.len() >= expected {
                    return Ok::<_, Box<dyn Error>>(current);
                }
                notified.await;
            }
        })
        .await?
    }

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

fn build_upd_with_blid(
    rip_said: &Said<'static>,
    tel_sn: u128,
    prior_said: &Said<'static>,
    tag: &[u8],
) -> Result<(SerializedBlindableEvent, BlindedStateQuadruples, EventSaid), Box<dyn Error>> {
    let acdc = said_from_tag(&[tag, b"-acdc"].concat())?;
    let uuid = salt256_from(&[tag, b"-uuid"].concat())?;
    let blid = BlidAttributeBlock {
        uuid: uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let upd = BoundStateUpdateBuilder::new(rip_said.clone(), tel_sn, prior_said.clone(), DT_ISS_1)
        .acdc(acdc.clone())
        .state(TransactionState::new(Cow::Borrowed("issued"))?)
        .build()?;
    let quad = BlindedStateQuadruple {
        blid: blid.as_matter().clone(),
        uuid,
        acdc: said_as_noncer(&acdc)?,
        state: Labeler::from_text("issued")?,
    };
    let group = BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&quad))?;
    Ok((upd, group, EventSaid::new(blid)))
}

// ============================================================================
// (A) Seat-B High-1: `rip` WITHOUT `-G` (`TelSource`) Re-Sealed After Recovery
// ============================================================================

struct UnsourcedRipRecoveryFixture {
    issuer: ControllerAid,
    registry_said: EventSaid,
    rip_at_sn1: TelFrameSubmission,
    upd1_at_sn2: TelFrameSubmission,
    rip_resealed_at_sn2: TelFrameSubmission,
    kel_initial_sn1: VerifiedKel,
    kel_advanced_sn2: VerifiedKel,
    kel_recovered_resealed_sn2: VerifiedKel,
}

fn build_unsourced_rip_recovery_fixture(
    seed_base: u8,
) -> Result<UnsourcedRipRecoveryFixture, Box<dyn Error>> {
    let (active_key, next_key) = (controller_key(seed_base)?, controller_key(seed_base + 1)?);
    let icp = inception(&active_key, &active_key, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(&[b"unsourced-rip-".as_slice(), &[seed_base]].concat())?,
        DT_ISS_1,
    )
    .build()?;
    let registry_said = EventSaid::new(rip.said().clone());

    let ixn_one = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let icp_bytes = signed_frame(&icp, &active_key, &[])?.as_bytes().to_vec();
    let mut stream_sn1 = icp_bytes.clone();
    stream_sn1.extend_from_slice(signed_frame(&ixn_one, &active_key, &[])?.as_bytes());
    let kel_initial_sn1 = verify_kel_bytes(&stream_sn1)?;

    let (upd_one, upd_quads, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"a2-upd1")?;
    let ixn_two = interaction(
        &ixn_one,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 1, upd_one.said())],
    )?;
    let mut stream_sn2 = stream_sn1;
    stream_sn2.extend_from_slice(signed_frame(&ixn_two, &active_key, &[])?.as_bytes());
    let kel_advanced_sn2 = verify_kel_bytes(&stream_sn2)?;

    // Recover at `rot@1` (orphaning `ixn@1` and `ixn@2`) + `ixn@2` re-sealing the SAME `rip`!
    let rot_one = rotation(RotationSpec {
        subject: &issuer,
        prior: icp.said(),
        sn: 1,
        revealed: &active_key,
        next: &next_key,
        prior_witnesses: Vec::new(),
        removed_witnesses: Vec::new(),
        witness_threshold: 0,
    })?;
    let ixn_reseal_two = interaction(
        &rot_one,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let mut recovered_stream = icp_bytes;
    recovered_stream.extend_from_slice(signed_frame(&rot_one, &active_key, &[])?.as_bytes());
    recovered_stream.extend_from_slice(signed_frame(&ixn_reseal_two, &active_key, &[])?.as_bytes());
    let kel_recovered_resealed_sn2 = verify_kel_bytes(&recovered_stream)?;

    Ok(UnsourcedRipRecoveryFixture {
        rip_at_sn1: frame_blindable_unsourced(&issuer, 1, &active_key, &rip, None)?,
        upd1_at_sn2: frame_blindable_sourced(
            &issuer,
            2,
            &ixn_two,
            &upd_one,
            None,
            Some(&upd_quads),
        )?,
        rip_resealed_at_sn2: frame_blindable_unsourced(&issuer, 2, &active_key, &rip, None)?,
        issuer,
        registry_said,
        kel_initial_sn1,
        kel_advanced_sn2,
        kel_recovered_resealed_sn2,
    })
}

#[tokio::test]
async fn a1_rip_without_source_couple_resealed_at_head_zero_updates_anchor_after_kel_recovery()
-> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let fx = build_unsourced_rip_recovery_fixture(10)?;
    hub.publish_kel(&fx.issuer, &fx.kel_initial_sn1).await?;

    let initial = hub.submit(fx.rip_at_sn1).await??;
    assert_eq!(initial.anchor.sn, SequenceNo::new(1));

    // Recover KEL via `rot@1` + `ixn@2` sealing the SAME unsourced `rip` at `sn_kel = 2`.
    hub.publish_kel(&fx.issuer, &fx.kel_recovered_resealed_sn2)
        .await?;
    let resealed = hub.submit(fx.rip_resealed_at_sn2).await??;
    assert_eq!(resealed.tel_sn, 0);
    assert_eq!(resealed.anchor.sn, SequenceNo::new(2));

    let status = hub.status(&fx.registry_said, &fx.registry_said).await??;
    assert_eq!(status.head.tel_sn, 0);
    assert_eq!(status.anchor.sn, SequenceNo::new(2));
    assert_eq!(status.head.anchor.sn, SequenceNo::new(2));
    hub.shutdown().await
}

#[tokio::test]
async fn a2_rip_without_source_couple_resealed_from_advanced_head_restores_zero_after_kel_recovery()
-> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let fx = build_unsourced_rip_recovery_fixture(15)?;
    hub.publish_kel(&fx.issuer, &fx.kel_advanced_sn2).await?;

    let initial = hub.submit(fx.rip_at_sn1).await??;
    assert_eq!(initial.anchor.sn, SequenceNo::new(1));
    let moved = hub.submit(fx.upd1_at_sn2).await??;
    assert_eq!(moved.tel_sn, 1);

    // Recover KEL at `rot@1` (orphaning BOTH `ixn@1` and `ixn@2`!) + `ixn@2` re-sealing `rip`.
    hub.publish_kel(&fx.issuer, &fx.kel_recovered_resealed_sn2)
        .await?;
    let resealed = hub.submit(fx.rip_resealed_at_sn2).await??;
    assert_eq!(resealed.tel_sn, 0);
    assert_eq!(resealed.anchor.sn, SequenceNo::new(2));

    let status = hub.status(&fx.registry_said, &fx.registry_said).await??;
    assert_eq!(status.head.tel_sn, 0);
    assert_eq!(status.anchor.sn, SequenceNo::new(2));
    hub.shutdown().await
}

#[tokio::test]
async fn a3_lagging_kel_cannot_rewrite_inception_anchor_at_head_zero_or_advanced_head()
-> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1) = (controller_key(18)?, controller_key(19)?);
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"m1-lagging-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());
    let (upd_1, q_1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"m1-upd1")?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let ixn_3 = interaction(
        &ixn_2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 1, upd_1.said())],
    )?;
    let stream_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?;
    let stream_sn2 = extend_kel(&stream_sn1, &ixn_2, &k0)?;
    let stream_sn3 = extend_kel(&stream_sn2, &ixn_3, &k0)?;
    let kel_sn1 = verify_kel_bytes(&stream_sn1)?;
    let kel_sn2 = verify_kel_bytes(&stream_sn2)?;
    let kel_sn3 = verify_kel_bytes(&stream_sn3)?;

    let rip_at_sn1 = frame_blindable_unsourced(&issuer, 1, &k0, &rip, None)?;
    let rip_at_sn2 = frame_blindable_unsourced(&issuer, 2, &k0, &rip, None)?;

    hub.publish_kel(&issuer, &kel_sn2).await?;
    let initial = hub.submit(rip_at_sn2).await??;
    assert_eq!(initial.anchor.sn, SequenceNo::new(2));

    // At `head.tel_sn == 0`, lagging `kel_sn1` (`0..=1`, uncontradicted) MUST NOT rewrite anchor `2 -> 1`!
    hub.publish_kel(&issuer, &kel_sn1).await?;
    assert_eq!(
        hub.submit(rip_at_sn1.clone()).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Advance to `head.tel_sn == 1` under `kel_sn3`, then prove lagging `kel_sn1` is also refused.
    hub.publish_kel(&issuer, &kel_sn3).await?;
    let advanced = hub
        .submit(frame_blindable_sourced(
            &issuer,
            3,
            &ixn_3,
            &upd_1,
            None,
            Some(&q_1),
        )?)
        .await??;
    assert_eq!(advanced.tel_sn, 1);

    hub.publish_kel(&issuer, &kel_sn1).await?;
    assert_eq!(
        hub.submit(rip_at_sn1).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    hub.publish_kel(&issuer, &kel_sn3).await?;
    assert_eq!(hub.status(&reg_said, &reg_said).await??.head.tel_sn, 1);
    hub.shutdown().await
}

// ============================================================================
// (B) Seat-B Medium-1: Idempotent Inception Replay With Distinct `-A` Sigs
// ============================================================================

#[tokio::test]
async fn b_idempotent_inception_replay_with_distinct_valid_signature_attachment_succeeds()
-> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (active_key, next_key) = (controller_key(21)?, controller_key(22)?);
    let icp = inception(&active_key, &next_key, WitnessSet::none())?;
    let issuer = subject_of(&icp);

    let vcp =
        RegistryInceptionBuilder::new(issuer.as_identifier().clone(), salt128_from(b"b-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let vcp_said = EventSaid::new(vcp.said().clone());

    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"b-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let rip_said = EventSaid::new(rip.said().clone());

    // `incept_credential_registry` requires `ixn_one` to solely seal `vcp`, so seal `rip` at `ixn_two`.
    let ixn_one = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(vcp.said(), 0, vcp.said())],
    )?;
    let ixn_two = interaction(
        &ixn_one,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let stream = extend_kel(
        &extend_kel(
            signed_frame(&icp, &active_key, &[])?.as_bytes(),
            &ixn_one,
            &active_key,
        )?,
        &ixn_two,
        &active_key,
    )?;
    let kel = verify_kel_bytes(&stream)?;
    hub.publish_kel(&issuer, &kel).await?;

    // 1. V1 `vcp` framed WITHOUT `-A` sigs, then re-submitted WITH valid `-A` sigs.
    let vcp_unsigned = frame_v1_at_kel(&issuer, 1, &ixn_one, &vcp, None)?;
    let vcp_unsigned_frame = vcp_unsigned.tel_frame.clone();
    let vcp_sig = active_key.sign_indexed(vcp.as_bytes(), 0)?;
    let vcp_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&vcp_sig))?;
    let vcp_signed = frame_v1_at_kel(&issuer, 1, &ixn_one, &vcp, Some(&vcp_sigs))?;
    assert_ne!(vcp_unsigned.tel_frame, vcp_signed.tel_frame);

    let first_vcp = hub.submit(vcp_unsigned).await??;
    assert_eq!(first_vcp.tel_event_said, vcp_said);
    assert_eq!(first_vcp.tel_frame, vcp_unsigned_frame);
    assert_eq!(first_vcp.anchor.sn, SequenceNo::new(1));
    let replay_vcp = hub.submit(vcp_signed).await??;
    assert_eq!(replay_vcp, first_vcp);

    // 2. V2 `rip` framed WITHOUT `-A` sigs, then re-submitted WITH valid `-A` sigs.
    let rip_unsigned = frame_blindable_sourced(&issuer, 2, &ixn_two, &rip, None, None)?;
    let rip_unsigned_frame = rip_unsigned.tel_frame.clone();
    let rip_sig = active_key.sign_indexed(rip.as_bytes(), 0)?;
    let rip_sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&rip_sig))?;
    let rip_signed = frame_blindable_sourced(&issuer, 2, &ixn_two, &rip, Some(&rip_sigs), None)?;
    assert_ne!(rip_unsigned.tel_frame, rip_signed.tel_frame);

    let first_rip = hub.submit(rip_unsigned).await??;
    assert_eq!(first_rip.tel_event_said, rip_said);
    assert_eq!(first_rip.tel_frame, rip_unsigned_frame);
    assert_eq!(first_rip.anchor.sn, SequenceNo::new(2));
    let replay_rip = hub.submit(rip_signed).await??;
    assert_eq!(replay_rip, first_rip);
    hub.shutdown().await
}

// ============================================================================
// (C) Seat-B Medium-2 + `credential.rs:186, 188, 211, 212, 213`
// ============================================================================

struct V1DirectReplacementFixture {
    issuer: ControllerAid,
    registry_said: EventSaid,
    credential_said: EventSaid,
    vcp_sub: TelFrameSubmission,
    iss1_sub: TelFrameSubmission,
    rev_on_orphaned_iss1_sub: TelFrameSubmission,
    iss2_sub: TelFrameSubmission,
    iss2_fork_sub: TelFrameSubmission,
    rev1_sub: TelFrameSubmission,
    rev1_fork_sub: TelFrameSubmission,
    rev2_sub: TelFrameSubmission,
    kel_iss1_sn2: VerifiedKel,
    kel_rot2_orphan_rev_sn3: VerifiedKel,
    kel_rot2_iss2_sn3: VerifiedKel,
    kel_rev1_sn4: VerifiedKel,
    kel_rot4_rev2_sn5: VerifiedKel,
}

struct V1StagedEvents {
    vcp: SerializedEvent,
    acdc_said: Said<'static>,
    iss_one: SerializedEvent,
    rev_orphan_iss1: SerializedEvent,
    iss_two: SerializedEvent,
    iss_fork: SerializedEvent,
    rev_one: SerializedEvent,
    rev_fork: SerializedEvent,
    rev_two: SerializedEvent,
}

fn build_v1_staged_events(issuer: &ControllerAid) -> Result<V1StagedEvents, Box<dyn Error>> {
    let holder = subject_of(&inception(
        &controller_key(29)?,
        &controller_key(30)?,
        WitnessSet::none(),
    )?);
    let vcp =
        RegistryInceptionBuilder::new(issuer.as_identifier().clone(), salt128_from(b"c-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let acdc = AcdcBuilder::with_schema_said(issuer.as_identifier().clone(), schema)
        .nonce(salt128_from(b"c-acdc")?)
        .subject_nonce(salt128_from(b"c-subj")?)
        .registry(vcp.said().clone())
        .targeted_attributes(holder.as_identifier().clone(), Some(ORG_ATTRS_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;
    let iss_one = IssueBuilder::new(acdc.said().clone(), vcp.said().clone(), DT_ISS_1).build()?;
    let rev_orphan_iss1 = RevokeBuilder::new(
        acdc.said().clone(),
        vcp.said().clone(),
        iss_one.said().clone(),
        DT_REV_1,
    )
    .build()?;
    let iss_two = IssueBuilder::new(acdc.said().clone(), vcp.said().clone(), DT_ISS_2).build()?;
    let iss_fork =
        IssueBuilder::new(acdc.said().clone(), vcp.said().clone(), DT_ISS_FORK).build()?;
    let rev_one = RevokeBuilder::new(
        acdc.said().clone(),
        vcp.said().clone(),
        iss_two.said().clone(),
        DT_REV_1,
    )
    .build()?;
    let rev_fork = RevokeBuilder::new(
        acdc.said().clone(),
        vcp.said().clone(),
        iss_two.said().clone(),
        DT_REV_FORK,
    )
    .build()?;
    let rev_two = RevokeBuilder::new(
        acdc.said().clone(),
        vcp.said().clone(),
        iss_two.said().clone(),
        DT_REV_2,
    )
    .build()?;
    Ok(V1StagedEvents {
        vcp,
        acdc_said: acdc.said().clone(),
        iss_one,
        rev_orphan_iss1,
        iss_two,
        iss_fork,
        rev_one,
        rev_fork,
        rev_two,
    })
}

fn zero_witness_rot(
    subject: &ControllerAid,
    prior: &Said<'static>,
    sn: u128,
    revealed: &kel_fixtures::ControllerKey,
    next: &kel_fixtures::ControllerKey,
) -> Result<SerializedEvent, Box<dyn Error>> {
    rotation(RotationSpec {
        subject,
        prior,
        sn,
        revealed,
        next,
        prior_witnesses: Vec::new(),
        removed_witnesses: Vec::new(),
        witness_threshold: 0,
    })
}

fn extend_kel(
    base: &[u8],
    event: &SerializedEvent,
    key: &kel_fixtures::ControllerKey,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = base.to_vec();
    out.extend_from_slice(signed_frame(event, key, &[])?.as_bytes());
    Ok(out)
}

fn build_v1_direct_replacement_fixture() -> Result<V1DirectReplacementFixture, Box<dyn Error>> {
    let (k0, k1, k2, k3) = (
        controller_key(31)?,
        controller_key(32)?,
        controller_key(33)?,
        controller_key(34)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let ev = build_v1_staged_events(&issuer)?;

    let ixn_vcp = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(ev.vcp.said(), 0, ev.vcp.said())],
    )?;
    let base_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_vcp, &k0)?;
    let ixn_iss1 = interaction(
        &ixn_vcp,
        &issuer,
        2,
        vec![tel_event_seal(&ev.acdc_said, 0, ev.iss_one.said())],
    )?;
    let stream_iss1 = extend_kel(&base_sn1, &ixn_iss1, &k0)?;

    let rot_two = zero_witness_rot(&issuer, ixn_vcp.said(), 2, &k1, &k2)?;
    let stream_rot2 = extend_kel(&base_sn1, &rot_two, &k1)?;
    let ixn_orphan_rev = interaction(
        &rot_two,
        &issuer,
        3,
        vec![tel_event_seal(&ev.acdc_said, 1, ev.rev_orphan_iss1.said())],
    )?;
    let stream_orphan_rev = extend_kel(&stream_rot2, &ixn_orphan_rev, &k1)?;
    let ixn_iss2 = interaction(
        &rot_two,
        &issuer,
        3,
        vec![tel_event_seal(&ev.acdc_said, 0, ev.iss_two.said())],
    )?;
    let stream_iss2 = extend_kel(&stream_rot2, &ixn_iss2, &k1)?;

    let ixn_rev1 = interaction(
        &ixn_iss2,
        &issuer,
        4,
        vec![tel_event_seal(&ev.acdc_said, 1, ev.rev_one.said())],
    )?;
    let stream_rev1 = extend_kel(&stream_iss2, &ixn_rev1, &k1)?;
    let rot_four = zero_witness_rot(&issuer, ixn_iss2.said(), 4, &k2, &k3)?;
    let ixn_rev2 = interaction(
        &rot_four,
        &issuer,
        5,
        vec![tel_event_seal(&ev.acdc_said, 1, ev.rev_two.said())],
    )?;
    let stream_rev2 = extend_kel(&extend_kel(&stream_iss2, &rot_four, &k2)?, &ixn_rev2, &k2)?;

    Ok(V1DirectReplacementFixture {
        registry_said: EventSaid::new(ev.vcp.said().clone()),
        credential_said: EventSaid::new(ev.acdc_said),
        vcp_sub: frame_v1_at_kel(&issuer, 1, &ixn_vcp, &ev.vcp, None)?,
        iss1_sub: frame_v1_at_kel(&issuer, 2, &ixn_iss1, &ev.iss_one, None)?,
        rev_on_orphaned_iss1_sub: frame_v1_at_kel(
            &issuer,
            3,
            &ixn_orphan_rev,
            &ev.rev_orphan_iss1,
            None,
        )?,
        iss2_sub: frame_v1_at_kel(&issuer, 3, &ixn_iss2, &ev.iss_two, None)?,
        iss2_fork_sub: frame_v1_at_kel(&issuer, 3, &ixn_iss2, &ev.iss_fork, None)?,
        rev1_sub: frame_v1_at_kel(&issuer, 4, &ixn_rev1, &ev.rev_one, None)?,
        rev1_fork_sub: frame_v1_at_kel(&issuer, 4, &ixn_rev1, &ev.rev_fork, None)?,
        rev2_sub: frame_v1_at_kel(&issuer, 5, &ixn_rev2, &ev.rev_two, None)?,
        issuer,
        kel_iss1_sn2: verify_kel_bytes(&stream_iss1)?,
        kel_rot2_orphan_rev_sn3: verify_kel_bytes(&stream_orphan_rev)?,
        kel_rot2_iss2_sn3: verify_kel_bytes(&stream_iss2)?,
        kel_rev1_sn4: verify_kel_bytes(&stream_rev1)?,
        kel_rot4_rev2_sn5: verify_kel_bytes(&stream_rev2)?,
    })
}

#[tokio::test]
async fn c_v1_credential_direct_replacement_and_standing_idempotency() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let fx = build_v1_direct_replacement_fixture()?;
    hub.publish_kel(&fx.issuer, &fx.kel_iss1_sn2).await?;

    hub.submit(fx.vcp_sub.clone()).await??;
    let iss1_rec = hub.submit(fx.iss1_sub.clone()).await??;
    assert_eq!(iss1_rec.anchor.sn, SequenceNo::new(2));

    // `rot@2` orphans `iss_1`: `rev` against orphaned `iss_1` fails with `UnanchoredOrPendingKel`.
    hub.publish_kel(&fx.issuer, &fx.kel_rot2_orphan_rev_sn3)
        .await?;
    assert_eq!(
        hub.submit(fx.rev_on_orphaned_iss1_sub.clone()).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Direct submission of `iss_2` sealed at `ixn@3` replaces orphaned `iss_1` cleanly.
    hub.publish_kel(&fx.issuer, &fx.kel_rot2_iss2_sn3).await?;
    let iss2_rec = hub.submit(fx.iss2_sub.clone()).await??;
    assert_eq!(iss2_rec.ilk, TelIlk::Iss);
    assert_eq!(iss2_rec.anchor.sn, SequenceNo::new(3));

    Box::pin(verify_v1_standing_revoked_and_direct_rev_replacement(
        &hub, &fx, &iss2_rec,
    ))
    .await?;
    hub.shutdown().await
}

async fn verify_v1_standing_revoked_and_direct_rev_replacement(
    hub: &RunningTelHub,
    fx: &V1DirectReplacementFixture,
    iss2_rec: &TelCommittedRecord,
) -> TestOutcome {
    hub.publish_kel(&fx.issuer, &fx.kel_rev1_sn4).await?;
    let rev1_rec = hub.submit(fx.rev1_sub.clone()).await??;
    assert_eq!(rev1_rec.ilk, TelIlk::Rev);
    assert_eq!(rev1_rec.anchor.sn, SequenceNo::new(4));

    assert_v1_standing_revoked_idempotency(hub, fx, iss2_rec, &rev1_rec).await?;

    // Recover KEL at `rot@4` (orphaning `rev_1@4` while `iss_2@3` stands) + `ixn@5` sealing `rev_2`:
    // directly submitting `rev_2` without re-submitting `iss_2` first commits `Rev` at `sn = 5`!
    hub.publish_kel(&fx.issuer, &fx.kel_rot4_rev2_sn5).await?;
    let rev2_rec = hub.submit(fx.rev2_sub.clone()).await??;
    assert_eq!(rev2_rec.ilk, TelIlk::Rev);
    assert_eq!(rev2_rec.anchor.sn, SequenceNo::new(5));
    let final_status = hub.status(&fx.registry_said, &fx.credential_said).await??;
    assert_eq!(final_status.head.tel_event_said, rev2_rec.tel_event_said);
    assert_eq!(final_status.anchor.sn, SequenceNo::new(5));
    Ok(())
}

async fn assert_v1_standing_revoked_idempotency(
    hub: &RunningTelHub,
    fx: &V1DirectReplacementFixture,
    iss2_rec: &TelCommittedRecord,
    rev1_rec: &TelCommittedRecord,
) -> TestOutcome {
    let repeat_iss2 = hub.submit(fx.iss2_sub.clone()).await??;
    assert_eq!(repeat_iss2.tel_event_said, iss2_rec.tel_event_said);
    assert_eq!(
        hub.submit(fx.iss2_fork_sub.clone()).await?,
        Err(TelRegistryRefusal::RollbackOrFork)
    );
    assert_eq!(
        hub.status(&fx.registry_said, &fx.credential_said)
            .await??
            .head
            .ilk,
        TelIlk::Rev
    );

    let repeat_rev1 = hub.submit(fx.rev1_sub.clone()).await??;
    assert_eq!(repeat_rev1.tel_event_said, rev1_rec.tel_event_said);
    assert_eq!(
        hub.submit(fx.rev1_fork_sub.clone()).await?,
        Err(TelRegistryRefusal::RollbackOrFork)
    );
    Ok(())
}

// ============================================================================
// (D) Blindable Direct Replacement, Fork/Sequence Guards, Late Openings &
//     Out-of-Order Pre-Seal Recovery
// ============================================================================

#[tokio::test]
async fn d1_blindable_direct_replacement_surviving_update_rip_guards_and_fork_checks() -> TestOutcome
{
    Box::pin(verify_direct_blindable_replacement_without_rip_restore()).await?;
    Box::pin(verify_surviving_upd1_rip_and_skip_ahead_guards()).await?;
    Box::pin(verify_blindable_fork_sequence_and_wrong_issuer_guards()).await
}

async fn verify_direct_blindable_replacement_without_rip_restore() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1, k2) = (
        controller_key(41)?,
        controller_key(42)?,
        controller_key(43)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d1-direct-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let base_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?;
    let (att_1, q_1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"d1-att1")?;
    let ixn_att2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 1, att_1.said())],
    )?;
    let (att_2, q_2, _) = build_upd_with_blid(rip.said(), 2, att_1.said(), b"d1-att2")?;
    let ixn_att3 = interaction(
        &ixn_att2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 2, att_2.said())],
    )?;
    let att_stream = extend_kel(&extend_kel(&base_sn1, &ixn_att2, &k0)?, &ixn_att3, &k0)?;

    hub.publish_kel(&issuer, &verify_kel_bytes(&att_stream)?)
        .await?;
    hub.submit(frame_blindable_sourced(
        &issuer, 1, &ixn_1, &rip, None, None,
    )?)
    .await??;
    hub.submit(frame_blindable_sourced(
        &issuer,
        2,
        &ixn_att2,
        &att_1,
        None,
        Some(&q_1),
    )?)
    .await??;
    hub.submit(frame_blindable_sourced(
        &issuer,
        3,
        &ixn_att3,
        &att_2,
        None,
        Some(&q_2),
    )?)
    .await??;

    // Recover at `rot@2` + `ixn@3` sealing `legit_1`, and DIRECTLY submit `legit_1` without restoring `rip`!
    let rot_two = zero_witness_rot(&issuer, ixn_1.said(), 2, &k1, &k2)?;
    let (legit_1, legit_q, legit_blid) =
        build_upd_with_blid(rip.said(), 1, rip.said(), b"d1-legit1")?;
    let ixn_legit3 = interaction(
        &rot_two,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 1, legit_1.said())],
    )?;
    let rec_stream = extend_kel(&extend_kel(&base_sn1, &rot_two, &k1)?, &ixn_legit3, &k1)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&rec_stream)?)
        .await?;

    let replaced = hub
        .submit(frame_blindable_sourced(
            &issuer,
            3,
            &ixn_legit3,
            &legit_1,
            None,
            Some(&legit_q),
        )?)
        .await??;
    assert_eq!(replaced.tel_sn, 1);
    assert_eq!(replaced.anchor.sn, SequenceNo::new(3));
    assert_eq!(hub.status(&reg_said, &legit_blid).await??.head.tel_sn, 1);
    hub.shutdown().await
}

async fn verify_surviving_upd1_rip_and_skip_ahead_guards() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1, k2) = (
        controller_key(44)?,
        controller_key(45)?,
        controller_key(46)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d1-surv1-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let (upd_1, q_1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"d1-surv-u1")?;
    let (upd_2, q_2, _) = build_upd_with_blid(rip.said(), 2, upd_1.said(), b"d1-surv-u2")?;
    let (upd_3, q_3, _) = build_upd_with_blid(rip.said(), 3, upd_2.said(), b"d1-surv-u3")?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![
            tel_event_seal(rip.said(), 1, upd_1.said()),
            tel_event_seal(rip.said(), 3, upd_3.said()),
        ],
    )?;
    let ixn_3 = interaction(
        &ixn_2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 2, upd_2.said())],
    )?;
    let base_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?;
    let stream_sn2 = extend_kel(&base_sn1, &ixn_2, &k0)?;
    let stream_sn3 = extend_kel(&stream_sn2, &ixn_3, &k0)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_sn3)?)
        .await?;

    let rip_sub = frame_blindable_sourced(&issuer, 1, &ixn_1, &rip, None, None)?;
    hub.submit(rip_sub.clone()).await??;
    hub.submit(frame_blindable_sourced(
        &issuer,
        2,
        &ixn_2,
        &upd_1,
        None,
        Some(&q_1),
    )?)
    .await??;
    hub.submit(frame_blindable_sourced(
        &issuer,
        3,
        &ixn_3,
        &upd_2,
        None,
        Some(&q_2),
    )?)
    .await??;

    // 1. Lagging KEL `0..=2` (`!diverged`, `base.surviving` is `upd_1` at `tel_sn = 1`):
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_sn2)?)
        .await?;
    assert_eq!(
        hub.submit(rip_sub.clone()).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    assert_eq!(
        hub.submit(frame_blindable_sourced(
            &issuer,
            2,
            &ixn_2,
            &upd_3,
            None,
            Some(&q_3)
        )?)
        .await?,
        Err(TelRegistryRefusal::RollbackOrFork)
    );

    // 2. Recovered KEL `rot@3` (`diverged == true`, `upd_1@2` still stands!):
    let rot_3 = zero_witness_rot(&issuer, ixn_2.said(), 3, &k1, &k2)?;
    let stream_rot3 = extend_kel(&stream_sn2, &rot_3, &k1)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_rot3)?)
        .await?;
    assert_eq!(
        hub.submit(rip_sub).await?,
        Err(TelRegistryRefusal::RollbackOrFork)
    );
    hub.shutdown().await
}

async fn verify_blindable_fork_sequence_and_wrong_issuer_guards() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1) = (controller_key(47)?, controller_key(48)?);
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d1-fork-rip")?,
        DT_ISS_1,
    )
    .build()?;

    let bogus_prior = said_from_tag(b"d1-bogus-prior")?;
    let (upd_skip, q_skip, _) = build_upd_with_blid(rip.said(), 2, rip.said(), b"d1-skip2")?;
    let (upd_bad_prior, q_bad_prior, _) =
        build_upd_with_blid(rip.said(), 1, &bogus_prior, b"d1-badprior")?;
    let (upd_ok, q_ok, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"d1-ok1")?;
    let (upd_fork, q_fork, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"d1-fork1")?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![
            tel_event_seal(rip.said(), 2, upd_skip.said()),
            tel_event_seal(rip.said(), 1, upd_bad_prior.said()),
            tel_event_seal(rip.said(), 1, upd_ok.said()),
            tel_event_seal(rip.said(), 1, upd_fork.said()),
        ],
    )?;
    let stream = extend_kel(
        &extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?,
        &ixn_2,
        &k0,
    )?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream)?)
        .await?;

    hub.submit(frame_blindable_sourced(
        &issuer, 1, &ixn_1, &rip, None, None,
    )?)
    .await??;
    for bad in [
        frame_blindable_sourced(&issuer, 2, &ixn_2, &upd_skip, None, Some(&q_skip))?,
        frame_blindable_sourced(&issuer, 2, &ixn_2, &upd_bad_prior, None, Some(&q_bad_prior))?,
    ] {
        assert_eq!(
            hub.submit(bad).await?,
            Err(TelRegistryRefusal::RollbackOrFork)
        );
    }
    hub.submit(frame_blindable_sourced(
        &issuer,
        2,
        &ixn_2,
        &upd_ok,
        None,
        Some(&q_ok),
    )?)
    .await??;
    assert_eq!(
        hub.submit(frame_blindable_sourced(
            &issuer,
            2,
            &ixn_2,
            &upd_fork,
            None,
            Some(&q_fork)
        )?)
        .await?,
        Err(TelRegistryRefusal::RollbackOrFork)
    );

    verify_wrong_issuer_blindable_advance_refused(&hub, rip.said(), &upd_skip, &q_skip).await?;
    hub.shutdown().await
}

async fn verify_wrong_issuer_blindable_advance_refused(
    hub: &RunningTelHub,
    rip_said: &Said<'static>,
    upd_skip: &SerializedBlindableEvent,
    q_skip: &BlindedStateQuadruples,
) -> TestOutcome {
    let (rk0, rk1) = (controller_key(49)?, controller_key(50)?);
    let rival_icp = inception(&rk0, &rk1, WitnessSet::none())?;
    let rival_issuer = subject_of(&rival_icp);
    let rival_ixn = interaction(
        &rival_icp,
        &rival_issuer,
        1,
        vec![tel_event_seal(rip_said, 2, upd_skip.said())],
    )?;
    let rival_stream = extend_kel(
        signed_frame(&rival_icp, &rk0, &[])?.as_bytes(),
        &rival_ixn,
        &rk0,
    )?;
    hub.publish_kel(&rival_issuer, &verify_kel_bytes(&rival_stream)?)
        .await?;
    assert_eq!(
        hub.submit(frame_blindable_sourced(
            &rival_issuer,
            1,
            &rival_ixn,
            upd_skip,
            None,
            Some(q_skip)
        )?)
        .await?,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );
    Ok(())
}

#[tokio::test]
async fn d2_blindable_opened_bup_preserved_across_unopened_restore_and_late_openings() -> TestOutcome
{
    Box::pin(verify_opened_bup_not_reblinded_on_unopened_restore()).await?;
    Box::pin(verify_late_issued_and_empty_acdc_revoked_bup_openings()).await
}

#[derive(Clone, Copy)]
struct BupSpec<'a> {
    rip_said: &'a Said<'static>,
    tel_sn: u128,
    prior_said: &'a Said<'static>,
    dt: &'static str,
    acdc: Option<&'a Said<'static>>,
    state_label: &'static str,
    tag: &'a [u8],
}

fn build_bup_with_quad(
    spec: BupSpec<'_>,
) -> Result<(SerializedBlindableEvent, BlindedStateQuadruples, EventSaid), Box<dyn Error>> {
    let uuid = salt256_from(spec.tag)?;
    let blid = BlidAttributeBlock {
        uuid: uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: spec.acdc.cloned(),
            state: Some(TransactionState::new(Cow::Borrowed(spec.state_label))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let bup = BlindedStateUpdateBuilder::new(
        spec.rip_said.clone(),
        spec.tel_sn,
        spec.prior_said.clone(),
        spec.dt,
        blid.clone(),
    )
    .build()?;
    let acdc_noncer = match spec.acdc {
        Some(said) => said_as_noncer(said)?,
        None => empty_noncer()?,
    };
    let quads = BlindedStateQuadruples::from_quadruples(&[BlindedStateQuadruple {
        blid: blid.as_matter().clone(),
        uuid,
        acdc: acdc_noncer,
        state: Labeler::from_text(spec.state_label)?,
    }])?;
    Ok((bup, quads, EventSaid::new(blid)))
}

async fn verify_opened_bup_not_reblinded_on_unopened_restore() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1, k2) = (
        controller_key(51)?,
        controller_key(52)?,
        controller_key(53)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d2-preserve-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());
    let acdc_raw = said_from_tag(b"d2-preserve-acdc")?;
    let acdc_said = EventSaid::new(acdc_raw.clone());
    let (bup, quads, _) = build_bup_with_quad(BupSpec {
        rip_said: rip.said(),
        tel_sn: 1,
        prior_said: rip.said(),
        dt: DT_REV_1,
        acdc: Some(&acdc_raw),
        state_label: "revoked",
        tag: b"d2-preserve-uuid",
    })?;
    let (att_2, q_att2, _) = build_upd_with_blid(rip.said(), 2, bup.said(), b"d2-att2")?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 1, bup.said())],
    )?;
    let ixn_3 = interaction(
        &ixn_2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 2, att_2.said())],
    )?;
    let stream_sn2 = extend_kel(
        &extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?,
        &ixn_2,
        &k0,
    )?;
    let stream_sn3 = extend_kel(&stream_sn2, &ixn_3, &k0)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_sn3)?)
        .await?;

    hub.submit(frame_blindable_sourced(
        &issuer, 1, &ixn_1, &rip, None, None,
    )?)
    .await??;
    hub.submit(frame_blindable_sourced(
        &issuer,
        2,
        &ixn_2,
        &bup,
        None,
        Some(&quads),
    )?)
    .await??;
    assert_eq!(hub.wait_for_outbox_count(1).await?.len(), 1);
    hub.submit(frame_blindable_sourced(
        &issuer,
        3,
        &ixn_3,
        &att_2,
        None,
        Some(&q_att2),
    )?)
    .await??;

    // Recover at `rot@3` (orphaning `att_2` while opened `bup@2` stands), then restore with UNOPENED `bup`!
    let rot_3 = zero_witness_rot(&issuer, ixn_2.said(), 3, &k1, &k2)?;
    let stream_rot3 = extend_kel(&stream_sn2, &rot_3, &k1)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_rot3)?)
        .await?;

    let restored = hub
        .submit(frame_blindable_sourced(
            &issuer, 2, &ixn_2, &bup, None, None,
        )?)
        .await??;
    assert_eq!(restored.tel_sn, 1);
    assert_eq!(hub.status(&reg_said, &acdc_said).await??.head.tel_sn, 1);
    hub.shutdown().await
}

async fn verify_late_issued_and_empty_acdc_revoked_bup_openings() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1) = (controller_key(54)?, controller_key(55)?);
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d2-late-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());

    let acdc_raw = said_from_tag(b"d2-late-issued-acdc")?;
    let acdc_said = EventSaid::new(acdc_raw.clone());
    let (bup_iss, quad_iss, _) = build_bup_with_quad(BupSpec {
        rip_said: rip.said(),
        tel_sn: 1,
        prior_said: rip.said(),
        dt: DT_ISS_1,
        acdc: Some(&acdc_raw),
        state_label: "issued",
        tag: b"d2-late-issued-uuid",
    })?;
    let (bup_rev, quad_rev, blid_rev_said) = build_bup_with_quad(BupSpec {
        rip_said: rip.said(),
        tel_sn: 2,
        prior_said: bup_iss.said(),
        dt: DT_REV_1,
        acdc: None,
        state_label: "revoked",
        tag: b"d2-late-empty-acdc-uuid",
    })?;
    let bup_rev_said = EventSaid::new(bup_rev.said().clone());

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![
            tel_event_seal(rip.said(), 0, rip.said()),
            tel_event_seal(rip.said(), 1, bup_iss.said()),
        ],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 2, bup_rev.said())],
    )?;
    let stream_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?;
    let stream_sn2 = extend_kel(&stream_sn1, &ixn_2, &k0)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_sn1)?)
        .await?;

    hub.submit(frame_blindable_sourced(
        &issuer, 1, &ixn_1, &rip, None, None,
    )?)
    .await??;
    assert_late_issued_case(
        &hub,
        &LateBupOpeningCase {
            issuer: &issuer,
            reg_said: &reg_said,
            kel_sn: 1,
            ixn: &ixn_1,
            bup: &bup_iss,
            quads: &quad_iss,
        },
        &acdc_said,
    )
    .await?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&stream_sn2)?)
        .await?;
    assert_late_empty_acdc_case(
        &hub,
        &LateBupOpeningCase {
            issuer: &issuer,
            reg_said: &reg_said,
            kel_sn: 2,
            ixn: &ixn_2,
            bup: &bup_rev,
            quads: &quad_rev,
        },
        &blid_rev_said,
        &bup_rev_said,
    )
    .await?;
    hub.shutdown().await
}

struct LateBupOpeningCase<'a> {
    issuer: &'a ControllerAid,
    reg_said: &'a EventSaid,
    kel_sn: u128,
    ixn: &'a SerializedEvent,
    bup: &'a SerializedBlindableEvent,
    quads: &'a BlindedStateQuadruples,
}

async fn assert_late_issued_case(
    hub: &RunningTelHub,
    case: &LateBupOpeningCase<'_>,
    acdc_said: &EventSaid,
) -> TestOutcome {
    hub.submit(frame_blindable_sourced(
        case.issuer,
        case.kel_sn,
        case.ixn,
        case.bup,
        None,
        None,
    )?)
    .await??;
    assert_eq!(
        hub.status(case.reg_said, acdc_said).await?,
        Err(TelRegistryRefusal::NotFound)
    );
    hub.submit(frame_blindable_sourced(
        case.issuer,
        case.kel_sn,
        case.ixn,
        case.bup,
        None,
        Some(case.quads),
    )?)
    .await??;
    assert_eq!(hub.status(case.reg_said, acdc_said).await??.head.tel_sn, 1);
    assert_eq!(within(hub.outbox.notices()).await??.len(), 0);
    Ok(())
}

async fn assert_late_empty_acdc_case(
    hub: &RunningTelHub,
    case: &LateBupOpeningCase<'_>,
    blid_rev_said: &EventSaid,
    bup_rev_said: &EventSaid,
) -> TestOutcome {
    hub.submit(frame_blindable_sourced(
        case.issuer,
        case.kel_sn,
        case.ixn,
        case.bup,
        None,
        None,
    )?)
    .await??;
    assert_eq!(within(hub.outbox.notices()).await??.len(), 0);
    hub.submit(frame_blindable_sourced(
        case.issuer,
        case.kel_sn,
        case.ixn,
        case.bup,
        None,
        Some(case.quads),
    )?)
    .await??;
    let notices = hub.wait_for_outbox_count(1).await?;
    assert_eq!(
        notices,
        vec![CapturedRevocationNotice {
            destination: TEL_REVOKED_OUTBOX_ROUTE.to_owned(),
            notice: TelRevokedNotice::new(
                case.reg_said.clone(),
                blid_rev_said.clone(),
                case.issuer.clone(),
                2,
                bup_rev_said.clone(),
                DT_REV_1.to_owned(),
            ),
        }]
    );
    Ok(())
}

#[tokio::test]
async fn d3_blindable_out_of_order_preseal_recovery_does_not_skip_orphaned_link() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let (k0, k1, k2) = (
        controller_key(56)?,
        controller_key(57)?,
        controller_key(58)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"d3-preseal-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());

    let acdc_raw = said_from_tag(b"d3-bup1-acdc")?;
    let (bup_1, bup_1_quad, _) = build_bup_with_quad(BupSpec {
        rip_said: rip.said(),
        tel_sn: 1,
        prior_said: rip.said(),
        dt: DT_ISS_1,
        acdc: Some(&acdc_raw),
        state_label: "issued",
        tag: b"d3-bup1-uuid",
    })?;
    let (upd_2, q_2, _) = build_upd_with_blid(rip.said(), 2, bup_1.said(), b"d3-upd2")?;
    let (att_3, q_3, _) = build_upd_with_blid(rip.said(), 3, upd_2.said(), b"d3-att3")?;
    let bogus = said_from_tag(b"d3-bogus")?;
    let (upd_bad_sn, _, _) = build_upd_with_blid(rip.said(), 2, rip.said(), b"d3-badsn")?;
    let (upd_bad_prior, _, _) = build_upd_with_blid(rip.said(), 1, &bogus, b"d3-badprior")?;
    let (legit_1, q_legit1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"d3-legit1")?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![
            tel_event_seal(rip.said(), 0, rip.said()),
            tel_event_seal(rip.said(), 2, upd_2.said()),
            tel_event_seal(rip.said(), 2, upd_bad_sn.said()),
            tel_event_seal(rip.said(), 1, upd_bad_prior.said()),
        ],
    )?;
    let ixn_2 = interaction(
        &ixn_1,
        &issuer,
        2,
        vec![
            tel_event_seal(rip.said(), 1, bup_1.said()),
            tel_event_seal(rip.said(), 3, att_3.said()),
        ],
    )?;
    let base_sn1 = extend_kel(signed_frame(&icp, &k0, &[])?.as_bytes(), &ixn_1, &k0)?;
    hub.publish_kel(
        &issuer,
        &verify_kel_bytes(&extend_kel(&base_sn1, &ixn_2, &k0)?)?,
    )
    .await?;

    for sub in [
        frame_blindable_sourced(&issuer, 1, &ixn_1, &rip, None, None)?,
        frame_blindable_sourced(&issuer, 2, &ixn_2, &bup_1, None, None)?,
        frame_blindable_sourced(&issuer, 2, &ixn_2, &bup_1, None, Some(&bup_1_quad))?,
        frame_blindable_sourced(&issuer, 1, &ixn_1, &upd_2, None, Some(&q_2))?,
        frame_blindable_sourced(&issuer, 2, &ixn_2, &att_3, None, Some(&q_3))?,
    ] {
        hub.submit(sub).await??;
    }

    // `rot@2` orphans `ixn@2` (`bup_1(1)` and `att_3(3)`), while `upd_2(2)`'s pre-seal in `ixn@1` STILL stands!
    let rot_2 = zero_witness_rot(&issuer, ixn_1.said(), 2, &k1, &k2)?;
    let ixn_3 = interaction(
        &rot_2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 1, legit_1.said())],
    )?;
    let rec_stream = extend_kel(&extend_kel(&base_sn1, &rot_2, &k1)?, &ixn_3, &k1)?;
    hub.publish_kel(&issuer, &verify_kel_bytes(&rec_stream)?)
        .await?;

    let recovered = hub
        .submit(frame_blindable_sourced(
            &issuer,
            3,
            &ixn_3,
            &legit_1,
            None,
            Some(&q_legit1),
        )?)
        .await??;
    assert_eq!(recovered.tel_sn, 1);
    assert_eq!(recovered.anchor.sn, SequenceNo::new(3));
    assert_eq!(
        hub.status(&reg_said, &reg_said).await?,
        Err(TelRegistryRefusal::Superseded {
            head_sn: 2,
            head_said: EventSaid::new(upd_2.said().clone()),
        })
    );
    hub.shutdown().await
}

// ============================================================================
// (E) Pure `sans-IO` `TelRegistryEntity` Guards & Direct `ExternalMailboxBackend`
// ============================================================================

struct SansIoEntityFixture {
    other_issuer: ControllerAid,
    kel_initial: VerifiedKel,
    kel_recovered: VerifiedKel,
    other_kel: VerifiedKel,
    vcp_hosted: TelRegistryState,
    rip_hosted_sn0: TelRegistryState,
    rip_hosted_orphaned_sn1: TelRegistryState,
    rip_record: TelCommittedRecord,
    orphan_upd1_anchor: KelAnchor,
    iss_sub: TelFrameSubmission,
    iss_on_rip_sub: TelFrameSubmission,
    upd_on_vcp_sub: TelFrameSubmission,
    other_rip_sub: TelFrameSubmission,
    same_issuer_other_reg_upd_sub: TelFrameSubmission,
    legit_post_rot_upd_sub: TelFrameSubmission,
    expected_post_rot_record: TelCommittedRecord,
    corrupt_frame: CesrFrame,
}

fn apply_incept(
    sub: TelFrameSubmission,
    kel: &VerifiedKel,
) -> Result<(TelRegistryState, TelCommittedRecord), Box<dyn Error>> {
    let events = <TelRegistryEntity as Handle<InceptTelRegistry>>::handle(
        &TelRegistryState::Absent,
        InceptTelRegistry {
            submission: sub,
            issuer_kel: Box::new(kel.clone()),
        },
    )?
    .ok_or("expected RegistryIncepted event")?;
    let mut state = TelRegistryState::initial();
    for ev in &events {
        state = state.apply(ev);
    }
    let TelRegistryState::Hosted(hosted) = &state else {
        return Err("expected Hosted TelRegistryState".into());
    };
    let rec = hosted.head().clone();
    Ok((state, rec))
}

fn build_other_issuer_rip_fixture()
-> Result<(ControllerAid, VerifiedKel, TelFrameSubmission), Box<dyn Error>> {
    let (ok0, ok1) = (controller_key(64)?, controller_key(65)?);
    let other_icp = inception(&ok0, &ok1, WitnessSet::none())?;
    let other_issuer = subject_of(&other_icp);
    let other_rip = BlindableRegistryInceptionBuilder::new(
        other_issuer.as_identifier().clone(),
        salt128_from(b"e-other-rip")?,
        DT_ISS_1,
    )
    .build()?;
    let other_ixn = interaction(
        &other_icp,
        &other_issuer,
        1,
        vec![tel_event_seal(other_rip.said(), 0, other_rip.said())],
    )?;
    let other_stream = extend_kel(
        signed_frame(&other_icp, &ok0, &[])?.as_bytes(),
        &other_ixn,
        &ok0,
    )?;
    let other_kel = verify_kel_bytes(&other_stream)?;
    let other_rip_sub =
        frame_blindable_sourced(&other_issuer, 1, &other_ixn, &other_rip, None, None)?;
    Ok((other_issuer, other_kel, other_rip_sub))
}

fn apply_advance(
    state: &TelRegistryState,
    sub: TelFrameSubmission,
    kel: &VerifiedKel,
) -> Result<(TelRegistryState, KelAnchor), Box<dyn Error>> {
    let events = <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
        state,
        AdvanceBlindableRegistry {
            submission: sub,
            issuer_kel: Box::new(kel.clone()),
            expected_head_said: None,
            recovery_base: None,
        },
    )?
    .ok_or("expected BlindableAdvanced")?;
    let mut next = state.clone();
    for ev in &events {
        next = next.apply(ev);
    }
    let TelRegistryState::Hosted(ref hosted) = next else {
        return Err("expected Hosted".into());
    };
    let anchor = hosted.head().anchor.clone();
    Ok((next, anchor))
}

fn make_expected_post_rot_record(
    issuer: &ControllerAid,
    rip_said: &Said<'static>,
    upd_said: &Said<'static>,
    tel_frame: &CesrFrame,
    kel_sn: u128,
    kel_event_said: &Said<'static>,
) -> TelCommittedRecord {
    let reg = EventSaid::new(rip_said.clone());
    TelCommittedRecord {
        registry_said: reg.clone(),
        subject_said: reg.clone(),
        issuer: issuer.clone(),
        ilk: TelIlk::Upd,
        tel_sn: 1,
        tel_event_said: EventSaid::new(upd_said.clone()),
        prior_tel_said: Some(reg),
        tel_frame: tel_frame.clone(),
        anchor: KelAnchor {
            issuer: issuer.clone(),
            sn: SequenceNo::new(kel_sn),
            event_said: EventSaid::new(kel_event_said.clone()),
        },
    }
}

fn new_rip_for(
    issuer: &ControllerAid,
    tag: &[u8],
) -> Result<SerializedBlindableEvent, Box<dyn Error>> {
    Ok(BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(tag)?,
        DT_ISS_1,
    )
    .build()?)
}

struct SansIoTelArtifacts {
    vcp: SerializedEvent,
    rip: SerializedBlindableEvent,
    rip_b: SerializedBlindableEvent,
    acdc_said: Said<'static>,
    iss: SerializedEvent,
    iss_on_rip: SerializedEvent,
    upd_on_vcp: SerializedBlindableEvent,
    q_on_vcp: BlindedStateQuadruples,
    upd_1: SerializedBlindableEvent,
    q_1: BlindedStateQuadruples,
    upd_b: SerializedBlindableEvent,
    q_b: BlindedStateQuadruples,
    legit_1: SerializedBlindableEvent,
    q_legit1: BlindedStateQuadruples,
}

fn build_sans_io_tel_artifacts(
    issuer: &ControllerAid,
) -> Result<SansIoTelArtifacts, Box<dyn Error>> {
    let vcp =
        RegistryInceptionBuilder::new(issuer.as_identifier().clone(), salt128_from(b"e-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let rip = new_rip_for(issuer, b"e-rip")?;
    let rip_b = new_rip_for(issuer, b"e-rip-b")?;
    let acdc_said = said_from_tag(b"e-iss-acdc")?;
    let iss = IssueBuilder::new(acdc_said.clone(), vcp.said().clone(), DT_ISS_1).build()?;
    let iss_on_rip = IssueBuilder::new(acdc_said.clone(), rip.said().clone(), DT_ISS_1).build()?;
    let (upd_on_vcp, q_on_vcp, _) = build_upd_with_blid(vcp.said(), 1, vcp.said(), b"e-updvcp")?;
    let (upd_1, q_1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"e-upd1")?;
    let (upd_b, q_b, _) = build_upd_with_blid(rip_b.said(), 1, rip_b.said(), b"e-updb")?;
    let (legit_1, q_legit1, _) = build_upd_with_blid(rip.said(), 1, rip.said(), b"e-legit1")?;
    Ok(SansIoTelArtifacts {
        vcp,
        rip,
        rip_b,
        acdc_said,
        iss,
        iss_on_rip,
        upd_on_vcp,
        q_on_vcp,
        upd_1,
        q_1,
        upd_b,
        q_b,
        legit_1,
        q_legit1,
    })
}

fn sans_io_ixn2_seals(art: &SansIoTelArtifacts) -> Vec<Seal<'static>> {
    vec![
        tel_event_seal(art.rip.said(), 0, art.rip.said()),
        tel_event_seal(art.rip_b.said(), 0, art.rip_b.said()),
        tel_event_seal(&art.acdc_said, 0, art.iss.said()),
        tel_event_seal(&art.acdc_said, 0, art.iss_on_rip.said()),
        tel_event_seal(art.vcp.said(), 1, art.upd_on_vcp.said()),
        tel_event_seal(art.rip_b.said(), 1, art.upd_b.said()),
    ]
}

fn build_sans_io_entity_fixture() -> Result<SansIoEntityFixture, Box<dyn Error>> {
    let (k0, k1, k2) = (
        controller_key(61)?,
        controller_key(62)?,
        controller_key(63)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &k0, &[])?;
    let (other_issuer, other_kel, other_rip_sub) = build_other_issuer_rip_fixture()?;
    let art = build_sans_io_tel_artifacts(&issuer)?;

    // `ixn_1` solely seals `vcp` (required by `incept_credential_registry`), `ixn_2` seals `rip`/`iss`/`upd_b`,
    // and `ixn_3` seals `upd_1` (orphaned by `rot_3` + `ixn_4`).
    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(art.vcp.said(), 0, art.vcp.said())],
    )?;
    let ixn_2 = interaction(&ixn_1, &issuer, 2, sans_io_ixn2_seals(&art))?;
    let ixn_3 = interaction(
        &ixn_2,
        &issuer,
        3,
        vec![tel_event_seal(art.rip.said(), 1, art.upd_1.said())],
    )?;
    let base_sn2 = extend_kel(&extend_kel(icp_frame.as_bytes(), &ixn_1, &k0)?, &ixn_2, &k0)?;
    let kel_initial = verify_kel_bytes(&extend_kel(&base_sn2, &ixn_3, &k0)?)?;

    let rot_3 = zero_witness_rot(&issuer, ixn_2.said(), 3, &k1, &k2)?;
    let ixn_4 = interaction(
        &rot_3,
        &issuer,
        4,
        vec![tel_event_seal(art.rip.said(), 1, art.legit_1.said())],
    )?;
    let kel_recovered = verify_kel_bytes(&extend_kel(
        &extend_kel(&base_sn2, &rot_3, &k1)?,
        &ixn_4,
        &k1,
    )?)?;

    let (vcp_hosted, _) = apply_incept(
        frame_v1_at_kel(&issuer, 1, &ixn_1, &art.vcp, None)?,
        &kel_initial,
    )?;
    let (rip_hosted_sn0, rip_record) = apply_incept(
        frame_blindable_sourced(&issuer, 2, &ixn_2, &art.rip, None, None)?,
        &kel_initial,
    )?;
    let (rip_hosted_orphaned_sn1, orphan_upd1_anchor) = apply_advance(
        &rip_hosted_sn0,
        frame_blindable_sourced(&issuer, 3, &ixn_3, &art.upd_1, None, Some(&art.q_1))?,
        &kel_initial,
    )?;
    let legit_post_rot_upd_sub =
        frame_blindable_sourced(&issuer, 4, &ixn_4, &art.legit_1, None, Some(&art.q_legit1))?;
    let expected_post_rot_record = make_expected_post_rot_record(
        &issuer,
        art.rip.said(),
        art.legit_1.said(),
        &legit_post_rot_upd_sub.tel_frame,
        4,
        ixn_4.said(),
    );

    Ok(SansIoEntityFixture {
        iss_sub: frame_v1_at_kel(&issuer, 2, &ixn_2, &art.iss, None)?,
        iss_on_rip_sub: frame_v1_at_kel(&issuer, 2, &ixn_2, &art.iss_on_rip, None)?,
        upd_on_vcp_sub: frame_blindable_sourced(
            &issuer,
            2,
            &ixn_2,
            &art.upd_on_vcp,
            None,
            Some(&art.q_on_vcp),
        )?,
        other_rip_sub,
        same_issuer_other_reg_upd_sub: frame_blindable_sourced(
            &issuer,
            2,
            &ixn_2,
            &art.upd_b,
            None,
            Some(&art.q_b),
        )?,
        legit_post_rot_upd_sub,
        expected_post_rot_record,
        other_issuer,
        kel_initial,
        kel_recovered,
        other_kel,
        vcp_hosted,
        rip_hosted_sn0,
        rip_hosted_orphaned_sn1,
        rip_record,
        orphan_upd1_anchor,
        corrupt_frame: icp_frame,
    })
}

fn assert_pure_incept_and_advance_guards(fx: &SansIoEntityFixture) -> TestOutcome {
    // 1. `InceptTelRegistry` with `Iss` -> `InvalidTelFrame`.
    assert_eq!(
        <TelRegistryEntity as Handle<InceptTelRegistry>>::handle(
            &TelRegistryState::Absent,
            InceptTelRegistry {
                submission: fx.iss_sub.clone(),
                issuer_kel: Box::new(fx.kel_initial.clone()),
            },
        ),
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 2. Orphaned `Hosted` registry A given valid `InceptTelRegistry` for DIFFERENT registry B (`registry.rs:301`).
    assert_eq!(
        <TelRegistryEntity as Handle<InceptTelRegistry>>::handle(
            &fx.rip_hosted_sn0,
            InceptTelRegistry {
                submission: fx.other_rip_sub.clone(),
                issuer_kel: Box::new(fx.other_kel.clone()),
            },
        ),
        Err(TelRegistryRefusal::RollbackOrFork)
    );

    // 3. `AdvanceBlindableRegistry` on `Absent` -> `RollbackOrFork`, `Hosted(Vcp)` with same `issuer` & `registry_said` -> `InvalidTelFrame` (`331`).
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &TelRegistryState::Absent,
            AdvanceBlindableRegistry {
                submission: fx.legit_post_rot_upd_sub.clone(),
                issuer_kel: Box::new(fx.kel_recovered.clone()),
                expected_head_said: None,
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::RollbackOrFork)
    );
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.vcp_hosted,
            AdvanceBlindableRegistry {
                submission: fx.upd_on_vcp_sub.clone(),
                issuer_kel: Box::new(fx.kel_initial.clone()),
                expected_head_said: None,
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 4. `Hosted(Rip)` with `Iss` naming that exact `rip` (`332`), mismatched `submission.issuer`, and mismatched `registry_said` (`334`).
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.rip_hosted_sn0,
            AdvanceBlindableRegistry {
                submission: fx.iss_on_rip_sub.clone(),
                issuer_kel: Box::new(fx.kel_initial.clone()),
                expected_head_said: None,
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::InvalidTelFrame)
    );
    let mut wrong_issuer_sub = fx.legit_post_rot_upd_sub.clone();
    wrong_issuer_sub.issuer = fx.other_issuer.clone();
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.rip_hosted_sn0,
            AdvanceBlindableRegistry {
                submission: wrong_issuer_sub,
                issuer_kel: Box::new(fx.other_kel.clone()),
                expected_head_said: None,
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::InvalidTelFrame)
    );
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.rip_hosted_sn0,
            AdvanceBlindableRegistry {
                submission: fx.same_issuer_other_reg_upd_sub.clone(),
                issuer_kel: Box::new(fx.kel_initial.clone()),
                expected_head_said: None,
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::InvalidTelFrame)
    );
    assert_eq!(
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.rip_hosted_sn0,
            AdvanceBlindableRegistry {
                submission: fx.legit_post_rot_upd_sub.clone(),
                issuer_kel: Box::new(fx.kel_recovered.clone()),
                expected_head_said: Some(EventSaid::new(said_from_tag(b"stale-head")?)),
                recovery_base: None,
            },
        ),
        Err(TelRegistryRefusal::Unavailable)
    );
    Ok(())
}

fn assert_breaks_off_at_conjuncts(fx: &SansIoEntityFixture) -> TestOutcome {
    let valid_base = BlindableRecoveryBase {
        surviving: fx.rip_record.clone(),
        first_orphan_anchor: fx.orphan_upd1_anchor.clone(),
    };
    let run_with_base = |base: BlindableRecoveryBase| {
        <TelRegistryEntity as Handle<AdvanceBlindableRegistry>>::handle(
            &fx.rip_hosted_orphaned_sn1,
            AdvanceBlindableRegistry {
                submission: fx.legit_post_rot_upd_sub.clone(),
                issuer_kel: Box::new(fx.kel_recovered.clone()),
                expected_head_said: None,
                recovery_base: Some(Box::new(base)),
            },
        )
    };

    // Control check: valid base emits exact `BlindableAdvanced` at `tel_sn == 1`!
    assert_eq!(fx.expected_post_rot_record.tel_sn, 1);
    assert_eq!(
        run_with_base(valid_base.clone())?,
        Some(events![TelRegistryEvent::BlindableAdvanced {
            record: Box::new(fx.expected_post_rot_record.clone()),
        }])
    );

    // Conjunct 1 (`415`): wrong `surviving.registry_said`.
    let mut bad_reg = valid_base.clone();
    bad_reg.surviving.registry_said = EventSaid::new(said_from_tag(b"forged-reg")?);
    assert_eq!(
        run_with_base(bad_reg),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 2 (`416`): wrong `surviving.issuer`.
    let mut bad_issuer = valid_base.clone();
    bad_issuer.surviving.issuer = fx.other_issuer.clone();
    assert_eq!(
        run_with_base(bad_issuer),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 3 (`417`): standing `first_orphan_anchor`.
    let mut standing_orphan = valid_base.clone();
    standing_orphan.first_orphan_anchor = fx.rip_record.anchor.clone();
    assert_eq!(
        run_with_base(standing_orphan),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 4 (`418`): corrupt `surviving.tel_frame`.
    let mut bad_frame = valid_base.clone();
    bad_frame.surviving.tel_frame = fx.corrupt_frame.clone();
    assert_eq!(
        run_with_base(bad_frame),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 5 (`419`): mismatched `surviving.tel_sn` (`!event.is_recorded_by(surviving)`).
    let mut bad_sn = valid_base.clone();
    bad_sn.surviving.tel_sn = 1;
    assert_eq!(
        run_with_base(bad_sn),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 6a (`421`): unsealed `surviving.anchor.sn`.
    let mut unsealed_sn = valid_base.clone();
    unsealed_sn.surviving.anchor.sn = SequenceNo::new(99);
    assert_eq!(
        run_with_base(unsealed_sn),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Conjunct 6b (`422`): sealed `sn`, forged `surviving.anchor.event_said` (`anchor != surviving.anchor`).
    let mut bad_anchor_said = valid_base;
    bad_anchor_said.surviving.anchor.event_said = EventSaid::new(said_from_tag(b"forged-anchor")?);
    assert_eq!(
        run_with_base(bad_anchor_said),
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    Ok(())
}

#[derive(Clone, Copy)]
struct NoKnownDevices;

impl Service<ResolveDeviceController, StoreFault> for NoKnownDevices {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _svc: Self,
        operation: ResolveDeviceController,
    ) -> impl Future<Output = Outcome<ResolveDeviceController, StoreFault>> + Send + 'static {
        ready(Outcome::Rejected {
            operation,
            reason: MailboxOwnerRefusal::UnknownDevice,
        })
    }
}

#[derive(Clone, Copy)]
struct EmptyAllowlistSvc;

impl Service<ReadTrustedSenders, StoreFault> for EmptyAllowlistSvc {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _svc: Self,
        _op: ReadTrustedSenders,
    ) -> impl Future<Output = Outcome<ReadTrustedSenders, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(TrustedMailboxSenders::empty()))
    }
}

#[derive(Clone, Copy)]
struct NoOpWakeSvc;

impl Service<AnnounceWake, StoreFault> for NoOpWakeSvc {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _svc: Self,
        _op: AnnounceWake,
    ) -> impl Future<Output = Outcome<AnnounceWake, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

#[derive(Clone, Copy)]
struct NoSenderKelsSvc;

impl Service<ResolveSenderVerifiedKel, StoreFault> for NoSenderKelsSvc {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _svc: Self,
        _op: ResolveSenderVerifiedKel,
    ) -> impl Future<Output = Outcome<ResolveSenderVerifiedKel, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(None::<ResolvedSenderKel>))
    }
}

async fn verify_direct_external_mailbox_backend_caller_check() -> TestOutcome {
    let pinned_gw = infra_aid_from_tag(b"e-pinned-gw")?;
    let unpinned_gw = infra_aid_from_tag(b"e-unpinned-gw")?;
    let unpinned_caller: PrincipalAid = unpinned_gw.to_qb64().parse()?;

    let (sk0, sk1) = (controller_key(71)?, controller_key(72)?);
    let sender_icp = inception(&sk0, &sk1, WitnessSet::none())?;
    let sender_aid = subject_of(&sender_icp);
    let sender_frame = signed_frame(&sender_icp, &sk0, &[])?;

    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let exn_ser = Exn::ipex_apply(
        sender_aid.as_identifier(),
        DT_ISS_1,
        "e-direct-exn",
        &schema,
        &SadBlock::verbatim(Cow::Borrowed("{}")),
        sender_aid.as_identifier(),
    )?
    .serialize()?;
    let cmd = CommandSaid::new(exn_ser.said().clone());
    let sig = sk0.sign_indexed(exn_ser.as_bytes(), 0)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let signed_exn = CesrFrame::new(Bytes::from(exn_ser.frame_v1(&sigs)?))?;

    let recipient = device(9)?;
    let mut env = mailbox_envelope_from(1, 1, 88)?;
    env.recipient_node = recipient;
    env.sender_aid = SenderAid::from(sender_aid);
    env.command_said = cmd;
    env.envelope_said = EnvelopeSaid::derive(&env.sealed_envelope)?;

    let policy = MailboxQuotaPolicy {
        owner_reserved_bytes: 64_000,
        trusted_reserved_bytes: 64_000,
        trusted_per_sender_cap_bytes: 64_000,
        open_external_bytes: 64_000,
        open_per_sender_cap_bytes: 64_000,
    };
    let table_app = within(
        App::new()
            .actor(InMemoryRelayTable::new(policy).stop_on_shutdown())
            .start(),
    )
    .await??;
    let queue = InMemoryRelayQueue::new(
        table_app
            .endpoint::<StopOnShutdown<InMemoryRelayTable>, _>()
            .ok_or("missing relay table")?,
    );
    let mut backend = MailboxBackend {
        owners: FailSafeOwnershipResolver {
            controllers: NoKnownDevices,
            allowlists: EmptyAllowlistSvc,
        },
        queue,
        wakes: NoOpWakeSvc,
    }
    .with_external(ExnExternalSenderVerifier {
        directory_kels: NoSenderKelsSvc,
        gateway_aids: BTreeSet::from([pinned_gw]),
        min_external_sender_witnesses: NonZeroU16::MIN,
        max_past_age_s: 300,
        max_future_drift_s: 60,
        clock: fixed_relay_clock,
    });

    let ticket = MailboxTicket::new(42);
    let op = MailboxOperation {
        ticket,
        kind: MailboxOperationKind::DeliverExternal(Box::new(DeliverExternalEnvelope {
            caller: unpinned_caller,
            request: ExternalMailboxEnqueue {
                envelope: env,
                proof: ExternalSenderProof {
                    signed_exn,
                    inline_sender_kel: Some(FrameBatch::new(vec![sender_frame])?),
                },
            },
        })),
    };
    let outcome = within(<ExternalMailboxBackend<_, _, _, _> as Service<
        MailboxOperation,
        Infallible,
    >>::run(backend.prepare(), op))
    .await?;
    let Outcome::Completed(settlement) = outcome;
    assert_eq!(
        settlement,
        MailboxSettlement {
            ticket,
            outcome: MailboxOutcome::Enqueued(Err(RelayRefusal::UnauthorizedCaller)),
        }
    );
    within(table_app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn e_pure_sans_io_tel_registry_entity_guards_and_direct_external_mailbox_verify_caller()
-> TestOutcome {
    let fx = build_sans_io_entity_fixture()?;
    assert_pure_incept_and_advance_guards(&fx)?;
    assert_breaks_off_at_conjuncts(&fx)?;
    verify_direct_external_mailbox_backend_caller_check().await
}

// ============================================================================
// (F) `EntityError::Uncertain` Authoritative-Fact Conservation (`backend.rs:249, 495-497`)
// ============================================================================

struct FaultableInMemoryStore {
    inner: InMemoryStore,
    fail_writes_uncertain: Arc<AtomicBool>,
}

impl FaultableInMemoryStore {
    fn new(fail_writes_uncertain: Arc<AtomicBool>) -> Self {
        Self {
            inner: InMemoryStore::new(),
            fail_writes_uncertain,
        }
    }

    fn check_write_fault(&self) -> Result<(), AppendError<InMemoryStoreError>> {
        if self.fail_writes_uncertain.load(Ordering::Acquire) {
            Err(AppendError::Store(InMemoryStoreError::GlobalSeqOverflow))
        } else {
            Ok(())
        }
    }
}

impl RawEventStore for FaultableInMemoryStore {
    type Error = InMemoryStoreError;
    type Stream = InMemoryStream;
    type AllPosition = InMemoryAllPos;
    type AllStream = InMemoryAllStream;

    async fn append(
        &self,
        id: &StreamKey,
        expected_version: Option<Version>,
        envelopes: PendingBatch<'_>,
    ) -> Result<Self::AllPosition, AppendError<Self::Error>> {
        self.check_write_fault()?;
        self.inner.append(id, expected_version, envelopes).await
    }

    async fn read_stream(
        &self,
        id: &StreamKey,
        from: Version,
    ) -> Result<Self::Stream, Self::Error> {
        self.inner.read_stream(id, from).await
    }

    async fn read_all(
        &self,
        from: Option<Self::AllPosition>,
    ) -> Result<Self::AllStream, Self::Error> {
        self.inner.read_all(from).await
    }
}

impl CommandInbox for FaultableInMemoryStore {
    async fn transfer_authority(
        &self,
        stream: &StreamKey,
        expected: Option<NonZeroU64>,
    ) -> Result<AuthorityChange, Self::Error> {
        self.inner.transfer_authority(stream, expected).await
    }

    async fn lookup_command(
        &self,
        stream: &StreamKey,
        key: CommandKey,
    ) -> Result<CommandLookup<Self::AllPosition>, Self::Error> {
        self.inner.lookup_command(stream, key).await
    }

    async fn commit_command(
        &self,
        stream: &StreamKey,
        write: CommandWrite<'_>,
    ) -> Result<CommandCommit<Self::AllPosition>, AppendError<Self::Error>> {
        self.check_write_fault()?;
        self.inner.commit_command(stream, write).await
    }
}

impl PolicyInbox for FaultableInMemoryStore {
    async fn read_policy(
        &self,
        stream: &StreamKey,
        key: Option<CommandKey>,
    ) -> Result<PolicyRead<Self::AllPosition>, Self::Error> {
        self.inner.read_policy(stream, key).await
    }

    async fn compare_policy(
        &self,
        stream: &StreamKey,
        expected: Option<PolicyRevision>,
        value: PolicyValue,
    ) -> Result<PolicyChange, Self::Error> {
        self.inner.compare_policy(stream, expected, value).await
    }

    async fn commit_guarded(
        &self,
        stream: &StreamKey,
        expected_policy: Option<PolicyRevision>,
        write: GuardedWrite<'_>,
    ) -> Result<GuardedCommit<Self::AllPosition>, AppendError<Self::Error>> {
        self.check_write_fault()?;
        self.inner
            .commit_guarded(stream, expected_policy, write)
            .await
    }
}

struct UncertainTelHub {
    ingress: ActorRef<TelRegistryIngress>,
    kels: ActorRef<KelDirectoryActor>,
    fail_writes_uncertain: Arc<AtomicBool>,
    stop: StopFn,
}

impl UncertainTelHub {
    async fn start() -> Result<Self, Box<dyn Error>> {
        let fail_writes_uncertain = Arc::new(AtomicBool::new(false));
        let capacity = MailboxCapacity::new(16)?;
        let events = Store::new(FaultableInMemoryStore::new(Arc::clone(
            &fail_writes_uncertain,
        )));
        let store_cfg = StoreConfig::new(events.clone()).codec(KelCborCodec::default());
        let max_registries_per_issuer = NonZeroU32::new(4).ok_or("non-zero")?;
        let quota_family = protocol_family(TEL_QUOTA_STREAM_FAMILY)?;
        let cred_family = protocol_family(TEL_CREDENTIAL_STREAM_FAMILY)?;
        let reg_family = protocol_family(TEL_REGISTRY_STREAM_FAMILY)?;

        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .store(store_cfg)
                .actor(AggregateHosting::new(IssuerTelQuotaEntity).family(quota_family))
                .actor(AggregateHosting::new(CredentialStatusEntity).family(cred_family))
                .actor(AggregateHosting::new(TelRegistryEntity).family(reg_family))
                .actor(KelDirectoryActor::default())
                .actor_with(move |ctx| {
                    let backend = TelRegistryBackend {
                        quotas: ctx.entities::<IssuerTelQuotaEntity, _>(),
                        credentials: ctx.entities::<CredentialStatusEntity, _>(),
                        registries: ctx.entities::<TelRegistryEntity, _>(),
                        events,
                        key_states: CatalogKelLookup {
                            catalog: ctx.actor::<KelDirectoryActor, _>(),
                        },
                        max_registries_per_issuer,
                    };
                    TelRegistryWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(|ctx| {
                    TelRegistryIngress::new(ctx.actor::<StopOnShutdown<TelRegistryWorker>, _>())
                })
                .start(),
        )
        .await??;

        Ok(Self {
            ingress: app.actor::<TelRegistryIngress, _>(),
            kels: app.actor::<KelDirectoryActor, _>(),
            fail_writes_uncertain,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    fn set_fail_writes_uncertain(&self, enabled: bool) {
        self.fail_writes_uncertain.store(enabled, Ordering::Release);
    }

    async fn publish_kel(&self, issuer: &ControllerAid, kel: &VerifiedKel) -> TestOutcome {
        within(self.kels.put(
            issuer.clone(),
            Box::new(kel.clone()),
            WitnessTailStatus::Clean,
        ))
        .await??;
        Ok(())
    }

    async fn submit(
        &self,
        sub: TelFrameSubmission,
    ) -> Result<Result<TelCommittedRecord, TelRegistryRefusal>, Box<dyn Error>> {
        Ok(within(self.ingress.submit_tel_frame(sub)).await??)
    }

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

struct UncertainScenario {
    issuer: ControllerAid,
    kel_initial_sn1: VerifiedKel,
    kel_rot1_rip_sn2: VerifiedKel,
    kel_bup_sn3: VerifiedKel,
    kel_rot3_bup_sn4: VerifiedKel,
    rip_sn1: TelFrameSubmission,
    rip_sn2: TelFrameSubmission,
    bup_unopened_sn3: TelFrameSubmission,
    bup_unopened_sn4: TelFrameSubmission,
    bup_opened_sn4: TelFrameSubmission,
}

fn build_uncertain_scenario() -> Result<UncertainScenario, Box<dyn Error>> {
    let (k0, k1, k2, k3) = (
        controller_key(81)?,
        controller_key(82)?,
        controller_key(83)?,
        controller_key(84)?,
    );
    let icp = inception(&k0, &k1, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let icp_bytes = signed_frame(&icp, &k0, &[])?.as_bytes().to_vec();
    let rip = new_rip_for(&issuer, b"f-uncertain-rip")?;
    let acdc_raw = said_from_tag(b"f-uncertain-acdc")?;
    let (bup_1, bup_1_quad, _) = build_bup_with_quad(BupSpec {
        rip_said: rip.said(),
        tel_sn: 1,
        prior_said: rip.said(),
        dt: DT_ISS_1,
        acdc: Some(&acdc_raw),
        state_label: "issued",
        tag: b"f-uncertain-uuid",
    })?;

    let ixn_1 = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let kel_initial_sn1 = verify_kel_bytes(&extend_kel(&icp_bytes, &ixn_1, &k0)?)?;

    let rot_1 = zero_witness_rot(&issuer, icp.said(), 1, &k1, &k2)?;
    let ixn_2 = interaction(
        &rot_1,
        &issuer,
        2,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let stream_rot1_sn2 = extend_kel(&extend_kel(&icp_bytes, &rot_1, &k1)?, &ixn_2, &k1)?;
    let kel_rot1_rip_sn2 = verify_kel_bytes(&stream_rot1_sn2)?;

    let ixn_3 = interaction(
        &ixn_2,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 1, bup_1.said())],
    )?;
    let kel_bup_sn3 = verify_kel_bytes(&extend_kel(&stream_rot1_sn2, &ixn_3, &k1)?)?;

    let rot_3 = zero_witness_rot(&issuer, ixn_2.said(), 3, &k2, &k3)?;
    let ixn_4 = interaction(
        &rot_3,
        &issuer,
        4,
        vec![tel_event_seal(rip.said(), 1, bup_1.said())],
    )?;
    let kel_rot3_bup_sn4 = verify_kel_bytes(&extend_kel(
        &extend_kel(&stream_rot1_sn2, &rot_3, &k2)?,
        &ixn_4,
        &k2,
    )?)?;

    Ok(UncertainScenario {
        rip_sn1: frame_blindable_sourced(&issuer, 1, &ixn_1, &rip, None, None)?,
        rip_sn2: frame_blindable_sourced(&issuer, 2, &ixn_2, &rip, None, None)?,
        bup_unopened_sn3: frame_blindable_sourced(&issuer, 3, &ixn_3, &bup_1, None, None)?,
        bup_unopened_sn4: frame_blindable_sourced(&issuer, 4, &ixn_4, &bup_1, None, None)?,
        bup_opened_sn4: frame_blindable_sourced(
            &issuer,
            4,
            &ixn_4,
            &bup_1,
            None,
            Some(&bup_1_quad),
        )?,
        issuer,
        kel_initial_sn1,
        kel_rot1_rip_sn2,
        kel_bup_sn3,
        kel_rot3_bup_sn4,
    })
}

#[tokio::test]
async fn f_uncertain_store_writes_never_report_stale_or_unopened_state_as_committed() -> TestOutcome
{
    let hub = UncertainTelHub::start().await?;
    let sc = build_uncertain_scenario()?;

    // Case U1 (`host_registry` `backend.rs:249`): stale orphaned `sn = 1` inception MUST NOT report `Ok`!
    hub.publish_kel(&sc.issuer, &sc.kel_initial_sn1).await?;
    let first = hub.submit(sc.rip_sn1).await??;
    assert_eq!(first.anchor.sn, SequenceNo::new(1));

    hub.publish_kel(&sc.issuer, &sc.kel_rot1_rip_sn2).await?;
    hub.set_fail_writes_uncertain(true);
    assert_eq!(
        hub.submit(sc.rip_sn2.clone()).await?,
        Err(TelRegistryRefusal::CommitUncertain)
    );

    // Case U2a (`head_record` `backend.rs:495`): standing `rip` MUST NOT report `Ok` for uncommitted `bup_1`!
    hub.set_fail_writes_uncertain(false);
    assert_eq!(hub.submit(sc.rip_sn2).await??.anchor.sn, SequenceNo::new(2));

    hub.publish_kel(&sc.issuer, &sc.kel_bup_sn3).await?;
    hub.set_fail_writes_uncertain(true);
    assert_eq!(
        hub.submit(sc.bup_unopened_sn3.clone()).await?,
        Err(TelRegistryRefusal::CommitUncertain)
    );

    // Case U2b (`head_record` `backend.rs:496`): orphaned `bup_1@3` MUST NOT report `Ok` for uncommitted `bup_1@4`!
    hub.set_fail_writes_uncertain(false);
    assert_eq!(
        hub.submit(sc.bup_unopened_sn3).await??.anchor.sn,
        SequenceNo::new(3)
    );

    hub.publish_kel(&sc.issuer, &sc.kel_rot3_bup_sn4).await?;
    hub.set_fail_writes_uncertain(true);
    assert_eq!(
        hub.submit(sc.bup_unopened_sn4.clone()).await?,
        Err(TelRegistryRefusal::CommitUncertain)
    );

    // Case U3 (`head_record` `backend.rs:497`): unopened `bup_1@4` MUST NOT report `Ok` for uncommitted opening!
    hub.set_fail_writes_uncertain(false);
    assert_eq!(
        hub.submit(sc.bup_unopened_sn4).await??.anchor.sn,
        SequenceNo::new(4)
    );
    hub.set_fail_writes_uncertain(true);
    assert_eq!(
        hub.submit(sc.bup_opened_sn4.clone()).await?,
        Err(TelRegistryRefusal::CommitUncertain)
    );

    // Control: disarming fault commits the opening cleanly!
    hub.set_fail_writes_uncertain(false);
    let opened = hub.submit(sc.bup_opened_sn4.clone()).await??;
    assert_eq!(opened.tel_frame, sc.bup_opened_sn4.tel_frame);
    hub.shutdown().await
}
