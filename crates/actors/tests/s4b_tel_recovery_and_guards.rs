//! Wave `S4-B1` Stage-7 Red-Team defect-inversion and mutant-killing integration suite for
//! `selo-actors`:
//! 1. Backed V1 (`vcp` with backers / without `NoBackers`, `bis`, `brv`) refused with
//!    `UnsupportedTelIlk` before charging `IssuerTelQuotaEntity` (`B-Low-5`).
//! 2. V1 & V2 `-G` source-couple (`sn` and `said` independently), `-A` controller signature
//!    (forged, duplicate-index, sub-threshold multisig), `-B` backer signature, and `-a`/`-s`
//!    BLID opening / placeholder validation (`A-High-3`, `B-Medium-1`).
//! 3. Opened `"revoked"` `bup` outbox announcement and late BLID opening enrichment
//!    (`A-Medium-3`, `B-Low-6`).
//! 4. KEL-recovery TEL re-anchoring and lagging-KEL rollback protection for both Blindable
//!    (`N = 2` compromised updates + `rot` recovery) and V1 (`iss -> thief rev -> rot -> clear`
//!    + post-recovery `rev` without `OrdinaryCommandId` collision) (`B-High-1`, `B-Medium-5`).
//! 5. Early `DeviceMailboxActor::with_gateway_aids` caller barrier ahead of recipient lookup,
//!    millisecond `exn` freshness window, and single-wake deduplication (`B-Medium-4`,
//!    `A-Medium-5`).
//! 6. `SeloTopicOutboxTransport` loopback `TopicPublisher` + `TopicSubscriber` delivery and
//!    route/payload refusal, plus targeted `selo-actors` mutant killers (`B-Low-8` redacted
//!    `RedeemAuthCodeOnce` `Debug`, `principal_of_controller`, exact body-size boundaries, and
//!    1-slot worker saturation).

mod directory_fixtures;
mod kel_fixtures;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::error::Error;
use std::future::{Future, ready};
use std::io;
use std::net::TcpListener;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::durable::{
    AggregateHosting, ConfiguredStore, Decision, Entities, EntityRef, StoreConfig,
};
use bombay::ports::identity::{
    ActorName, AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallContext,
    CallerSession, DeploymentId, DiscoveryEpoch, EvidenceClaims, NodeAid, OperationPermission,
    PrincipalAid, ProtocolName, RequestBinding, RuntimeSessionId, TenantId, TopicAuthorityRequest,
    TopicName, TopicPublicationBinding, VerificationEpoch,
};
use bombay::ports::outbox::{
    ExternalEffectContract, OutboxDispatch, OutboxDraft, OutboxTransportPort, OwnedOutboxRoute,
    OwnedStreamScope, PublicationAck, PublicationConfirmation, PublicationOutcome,
    PublicationRefusal,
};
use bombay::ports::topic::{TopicPublisherConfig, TopicSubscriberConfig};
use bombay::prelude::{ActorExt as _, StopOnShutdown};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, MeshIdentity, Network, OwnedResponderAuthority,
    TopicRecv, TopicSubscriberMatch, WireProfile,
};
use bombay::testing::{CapabilityHost, capability_host};
use bombay::{
    ActorRef, App, HostedAggregate, MailboxCapacity, RunningApp, VirtualActorPolicy, VirtualActors,
    VirtualActorsSpec,
};
use bytes::Bytes;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::{Labeler, Noncer, Number};
use cesr_stream::group::{
    BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple, BoundStateSextuples,
    ControllerIdxSigs, WitnessIdxSigs,
};
use kel_fixtures::{
    ControllerKey, RotationSpec, WitnessSet, controller_key, inception, interaction,
    jointly_held_inception, rotation, signed_frame, subject_of, witness_key,
};
use keri_codec::{
    BackedIssueBuilder, BackedRevokeBuilder, BlidCommitment as _, Deserialize as _, Exn,
    Serialize as _, SerializedBlindableEvent, SerializedEvent, TelSource,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BlidAttributeBlock, ConfigTrait, Identifier, KeyStateBinding, Said, Seal, TelEvent,
    TransactionDisclosure, TransactionState,
};
use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::{SerdeFormat, Store};
use selo_actors::{
    AnnounceWake, Cbor, ClockFault, CommitKelEvent, CommittedKelProof, CredentialStatusEntity,
    DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, DeviceMailboxActor, ExnExternalSenderVerifier,
    FailSafeOwnershipResolver, InMemoryRelayQueue, InMemoryRelayTable, InceptTelRegistry,
    IssuerTelQuotaEntity, KelCborCodec, KelCommitGate, KelEntity, KelEventLimit, MailboxBackend,
    MailboxOwnerRefusal, MailboxQuotaPolicy, MailboxTicket, MailboxWorker, OAuthGrantCommand,
    OAuthGrantOperation, OAuthGrantOutcome, OAuthGrantSettlement, OAuthGrantWorker,
    ReadTrustedSenders, RedeemAuthCodeOnce, RemoteCustodyWitnessSigner, ResolveDeviceController,
    ResolveIssuerVerifiedKel, ResolveSenderVerifiedKel, ResolvedIssuerKel, ResolvedSenderKel,
    SeloTopicOutboxTransport, SignEventBody, SignWitnessReceipt, StoreFault, StoreInstant,
    TEL_CREDENTIAL_STREAM_FAMILY, TEL_QUOTA_STREAM_FAMILY, TEL_REGISTRY_STREAM_FAMILY,
    TEL_REVOKED_OUTBOX_ROUTE, TelRegistryAggregateId, TelRegistryBackend, TelRegistryCommand,
    TelRegistryEntity, TelRegistryIngress, TelRegistryOperation, TelRegistryOutcome,
    TelRegistrySettlement, TelRegistryTicket, TelRegistryWorker, TrustedMailboxSenders,
    WitnessActor, WitnessAdmissionPolicy, WitnessCommitTerms, WitnessSigningRefusal,
    WitnessTailStatus, principal_of_controller,
};
use selo_bombay::{
    ConsumeParRpcRequest, DelegationAuthority, EnqueueDisposition, ExternalMailboxEnqueue,
    ExternalSenderProof, FrameBatch, HIGH_ASSURANCE_MESH_WIRE_LIMITS, MeshAuthority,
    OAuthGrantRpcRefusal, RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal, SeloMeshConfig,
    SeloMeshIdentity, SeloTopic, StaticDelegationSource, TelCesrRangeQuery, TelCommittedRecord,
    TelFrameSubmission, TelIlk, TelRangeLimit, TelRegistryRefusal, TelRevokedNotice,
    TelStatusAnswer, TelStatusQuery, TelStreamCursor, TopicPublicationGrant, TopicSubscriberStatus,
    VerifiedKelDirectory, bootstrap_infra_node_aid,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindableTelBatchItem,
    BlindedStateUpdateBuilder, BoundStateUpdateBuilder, CesrFrame, CommandSaid, ControllerAid,
    ControllerLedger, CustodyError, DeviceNodeAid, EnvelopeSaid, EventSaid, InceptionConfig,
    InfraNodeAid, IssueBuilder, KeyAlgorithm, KeyTransferability, RegistryInceptionBuilder,
    RevokeBuilder, SecretSeed, SenderAid, SequenceNo, Signer, SoftwareCustody, SoftwareKeyPair,
    incept, stage_blindable_tel_batch, stage_v1_tel_event,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, SELO_ORGANIZATION_SCHEMA_SAID, VerificationPolicy, VerifiedKel,
    Verifier,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopFn = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;
type KelOnlyApp = RunningApp<
    (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

const DT_ISS: &str = "2026-04-01T10:03:00.000000+00:00";
const DT_REV: &str = "2026-04-02T12:00:00.000000+00:00";
const ORG_ATTRS_JSON: &str = "{\"display_name\":\"Selo Lab\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"selo-lab\",\"primary_domain\":\"selo.example\"}";

const LOOPBACK_CA_PEM_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJTekNCOHFBREFnRUNBZ0VCTUFvR0NDcUdTTTQ5QkFNQ01Cc3hHVEFYQmdOVkJBTU1FSE5sYkc4dGJHOXYKY0dKaFkyc3RZMkV3SWhnUE1qQXlNREF4TURFd01EQXdNREJhR0E4eU1EazVNVEl6TVRJek5UazFPVm93R3pFWgpNQmNHQTFVRUF3d1FjMlZzYnkxc2IyOXdZbUZqYXkxallUQlpNQk1HQnlxR1NNNDlBZ0VHQ0NxR1NNNDlBd0VICkEwSUFCS1IvZ3hjRzI2NklYM3F1KzFDaU1NakR4ZitvUDlmNUVSTCt0cnJNNWRtWFcyRDdHNk1CSXN0SHdPSGQKZUNHUk52eTJJVGVuaGMyMEtISlAvM2xtQ1Vxakl6QWhNQThHQTFVZEV3RUIvd1FGTUFNQkFmOHdEZ1lEVlIwUApBUUgvQkFRREFnRUdNQW9HQ0NxR1NNNDlCQU1DQTBnQU1FVUNJUUN5dEJDUkpnUDU2amw1bE12NG1MYms1VitECkxLRC82UDUxVU5vZ2kveTAxQUlnRG5zdmN4K0QxWG5iQ2dnYnNXNXVkeThHU1JuOUZFdE40MWpldEhFQ0l0bz0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=";
const LOOPBACK_CERT_PEM_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJmRENDQVNPZ0F3SUJBZ0lCQWpBS0JnZ3Foa2pPUFFRREFqQWJNUmt3RndZRFZRUUREQkJ6Wld4dkxXeHYKYjNCaVlXTnJMV05oTUNJWUR6SXdNakF3TVRBeE1EQXdNREF3V2hnUE1qQTVPVEV5TXpFeU16VTVOVGxhTUJReApFakFRQmdOVkJBTU1DV3h2WTJGc2FHOXpkREJaTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEEwSUFCSDIyCkF3MTQwWmtOcG5pSUNPUjU3SE4yY1NNOXZleW9CbFZpQ2J6Mmc1alA0UlJNcU1TVHlmZXJVcVEvTmxzWDFhMWoKbHhtOTcyemUzOTdlWlJtanpvdWpXekJaTUF3R0ExVWRFd0VCL3dRQ01BQXdEZ1lEVlIwUEFRSC9CQVFEQWdlQQpNQjBHQTFVZEpRUVdNQlFHQ0NzR0FRVUZCd01CQmdnckJnRUZCUWNEQWpBYUJnTlZIUkVFRXpBUmdnbHNiMk5oCmJHaHZjM1NIQkg4QUFBRXdDZ1lJS29aSXpqMEVBd0lEUndBd1JBSWdBbzNrK3A3blRTb2VGbEx2TGxxUzlzLzUKRlFCM1BLQW82NldGeEVTaThCSUNJSHBpSGt2aVZQUDh5Yk1JdDM1b2ZScG82L3pOK2tjcUpmOFRhOGtVVDFVVQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg==";
const LOOPBACK_KEY_PEM_B64: &str = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JR0hBZ0VBTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEJHMHdhd0lCQVFRZzRkYUdhSTAwUGNtM0pXV2gKbnNoM05DTFJsVkFCUlVSRWRvblpUd3A1WjRlaFJBTkNBQVI5dGdNTmVOR1pEYVo0aUFqa2VleHpkbkVqUGIzcwpxQVpWWWdtODlvT1l6K0VVVEtqRWs4bjNxMUtrUHpaYkY5V3RZNWNadmU5czN0L2UzbVVabzg2TAotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg==";

static MILLIS_RELAY_CLOCK: AtomicU64 = AtomicU64::new(1_790_813_100_850);

fn millis_relay_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(MILLIS_RELAY_CLOCK.load(Ordering::Acquire)))
}

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), Box::pin(work)).await?)
}

async fn within_step<Work: Future>(
    label: &'static str,
    work: Work,
) -> Result<Work::Output, Box<dyn Error>> {
    timeout(Duration::from_secs(3), Box::pin(work))
        .await
        .map_err(|_elapsed| format!("step timed out: {label}").into())
}

fn seed_from_tag(domain: &[u8], index: u8) -> Result<SecretSeed, CustodyError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[index]);
    let mut raw = *hasher.finalize().as_bytes();
    SecretSeed::from_bytes(&mut raw)
}

fn infra_pair(
    algorithm: KeyAlgorithm,
    tag: &[u8],
) -> Result<(SoftwareKeyPair, InfraNodeAid), Box<dyn Error>> {
    let pair = SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        KeyTransferability::NonTransferable,
        seed_from_tag(tag, 0)?,
    )?;
    let aid = InfraNodeAid::new(pair.basic_prefix())?;
    Ok((pair, aid))
}

fn protocol_family(raw: &'static str) -> Result<ProtocolName, Box<dyn Error>> {
    ProtocolName::try_from(Box::<str>::from(raw))
        .map_err(|err| format!("invalid protocol family {raw}: {err:?}").into())
}

fn call_ctx_of(principal_qb64: &str) -> Result<CallContext, Box<dyn Error>> {
    let principal: PrincipalAid = principal_qb64.parse()?;
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("s4b-stage7-red"))
        .map_err(|err| format!("runtime session id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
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

fn command_said_from_tag(tag: &[u8]) -> Result<CommandSaid, Box<dyn Error>> {
    Ok(CommandSaid::new(said_from_tag(tag)?))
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

// ============================================================================
// Shared TEL Hub Fixture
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

struct RunningTelGuardHub {
    ingress: ActorRef<TelRegistryIngress>,
    kels: ActorRef<KelDirectoryActor>,
    outbox: ActorRef<OutboxNoticeLog>,
    outbox_notify: Arc<Notify>,
    registries: Entities<TelRegistryEntity, InMemoryStore, KelCborCodec>,
    stop: StopFn,
}

impl RunningTelGuardHub {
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
            registries: app.entities::<TelRegistryEntity, _>(),
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(capture_app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    async fn publish_kel(
        &self,
        issuer: &ControllerAid,
        kel: &VerifiedKel,
        tail: WitnessTailStatus,
    ) -> TestOutcome {
        within(self.kels.put(issuer.clone(), Box::new(kel.clone()), tail)).await??;
        Ok(())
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

    async fn submit(
        &self,
        submission: TelFrameSubmission,
    ) -> Result<Result<TelCommittedRecord, TelRegistryRefusal>, Box<dyn Error>> {
        Ok(within(self.ingress.submit_tel_frame(submission)).await??)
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

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

struct IssuerFixture {
    aid: ControllerAid,
    custody: SoftwareCustody,
    ledger: ControllerLedger,
    kel_stream: Vec<u8>,
    kel: VerifiedKel,
}

impl IssuerFixture {
    fn incept(tag: &[u8]) -> Result<Self, Box<dyn Error>> {
        let active = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, 0)?)?;
        let next = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed_from_tag(tag, 1)?)?;
        let custody = SoftwareCustody::with_initial_keys(active, next, seed_from_tag(tag, 2)?)?;
        let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
        let kel_stream = incepted.inception_frame.as_bytes().to_vec();
        let kel = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&kel_stream)?;
        Ok(Self {
            aid: incepted.aid,
            custody,
            ledger: incepted.controller,
            kel_stream,
            kel,
        })
    }

    fn identifier(&self) -> Identifier<'static> {
        self.aid.as_identifier().clone()
    }

    fn append_interaction(&mut self, frame: &CesrFrame) -> TestOutcome {
        self.kel_stream.extend_from_slice(frame.as_bytes());
        self.kel =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&self.kel_stream)?;
        self.ledger.observe_kel(&self.kel)?;
        Ok(())
    }
}

// ============================================================================
// 1. Backed V1 Refusal Before Quota Charge (`B-Low-5`)
// ============================================================================

#[tokio::test]
async fn backed_v1_frames_refused_without_charging_issuer_quota() -> TestOutcome {
    let hub = RunningTelGuardHub::start(1).await?;
    let mut issuer = IssuerFixture::incept(b"b-low-5-issuer")?;
    let backer = witness_key(71)?;

    // 1. Backed `vcp` declaring a backer prefix and lacking `NoBackers`.
    let backed_vcp_ser =
        RegistryInceptionBuilder::new(issuer.identifier(), salt128_from(b"backed-vcp-1")?)
            .backers(vec![backer.prefix()], 1)
            .build()?;
    let backed_vcp_sub = seal_and_stage_v1(&mut issuer, &backed_vcp_ser)?;

    // 2. `vcp` without explicit backers yet lacking `ConfigTrait::NoBackers`.
    let unflagged_vcp_ser =
        RegistryInceptionBuilder::new(issuer.identifier(), salt128_from(b"backed-vcp-2")?)
            .build()?;
    let unflagged_vcp_sub = seal_and_stage_v1(&mut issuer, &unflagged_vcp_ser)?;

    // 3. Backed `bis` and `brv`.
    let cred_said = said_from_tag(b"backed-cred")?;
    let reg_anchor = tel_event_seal(backed_vcp_ser.said(), 0, backed_vcp_ser.said());
    let bis_ser = BackedIssueBuilder::new(
        cred_said.clone(),
        backed_vcp_ser.said().clone(),
        reg_anchor.clone(),
        DT_ISS,
    )
    .build()?;
    let bis_sub = seal_and_stage_v1(&mut issuer, &bis_ser)?;
    let brv_ser =
        BackedRevokeBuilder::new(cred_said, bis_ser.said().clone(), reg_anchor, DT_REV).build()?;
    let brv_sub = seal_and_stage_v1(&mut issuer, &brv_ser)?;

    // 4. Genuine backerless `vcp` (`ConfigTrait::NoBackers`).
    let clean_vcp_ser =
        RegistryInceptionBuilder::new(issuer.identifier(), salt128_from(b"clean-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let clean_vcp_sub = seal_and_stage_v1(&mut issuer, &clean_vcp_ser)?;
    hub.publish_kel(&issuer.aid, &issuer.kel, WitnessTailStatus::Clean)
        .await?;

    for forbidden in [backed_vcp_sub, unflagged_vcp_sub, bis_sub, brv_sub] {
        assert_eq!(
            within(hub.ingress.submit_tel_frame(forbidden)).await??,
            Err(TelRegistryRefusal::UnsupportedTelIlk)
        );
    }

    // Zero quota was charged: the 1 allowed registry slot is still available!
    let hosted = within(hub.ingress.submit_tel_frame(clean_vcp_sub)).await???;
    assert_eq!(hosted.ilk, TelIlk::Vcp);
    assert_eq!(hosted.tel_sn, 0);
    hub.shutdown().await
}

fn seal_and_stage_v1(
    issuer: &mut IssuerFixture,
    serialized: &SerializedEvent,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let tel = TelEvent::deserialize(serialized.as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)?;
    let staged = stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &tel)?;
    issuer.append_interaction(&staged.anchored_interaction.interaction_frame)?;
    Ok(TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: staged.anchored_interaction.sn,
        tel_frame: staged.tel_frame,
    })
}

// ============================================================================
// 2. V1 & V2 `-G` Source-Couple, Signature-Attachment & Opening Validation
// ============================================================================

#[tokio::test]
async fn v1_source_couple_and_signature_attachments_fail_closed() -> TestOutcome {
    let hub = RunningTelGuardHub::start(4).await?;
    let (current, next) = (controller_key(21)?, controller_key(22)?);
    let stranger = controller_key(23)?;
    let backer = witness_key(24)?;

    let icp = inception(&current, &next, WitnessSet::none())?;
    let subject = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &current, &[])?;

    let vcp_ser =
        RegistryInceptionBuilder::new(subject.as_identifier().clone(), salt128_from(b"v1-src")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let seal = tel_event_seal(vcp_ser.said(), 0, vcp_ser.said());

    // Seal `vcp` at `sn = 1` AND repeat the identical seal at `sn = 2`!
    let ixn_first = interaction(&icp, &subject, 1, vec![seal.clone()])?;
    let ixn_second = interaction(&ixn_first, &subject, 2, vec![seal])?;
    let mut stream = Vec::new();
    stream.extend_from_slice(icp_frame.as_bytes());
    stream.extend_from_slice(signed_frame(&ixn_first, &current, &[])?.as_bytes());
    stream.extend_from_slice(signed_frame(&ixn_second, &current, &[])?.as_bytes());
    let kel = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&stream)?;
    hub.publish_kel(&subject, &kel, WitnessTailStatus::Clean)
        .await?;

    verify_polluted_v1_frames_rejected(&hub, &subject, &vcp_ser, &ixn_first, &stranger, &backer)
        .await?;

    // Clean V1 frame (`-G` `(1, ixn_first.said)` at `anchoring_kel_sn = 1`) still succeeds!
    let src_first = TelSource::new(Number::new(1), ixn_first.said().clone());
    let clean_bytes = vcp_ser.frame_tel_v1(None, Some(&src_first), None)?;
    let clean_sub = TelFrameSubmission {
        issuer: subject,
        anchoring_kel_sn: SequenceNo::new(1),
        tel_frame: CesrFrame::new(Bytes::from(clean_bytes))?,
    };
    let committed = within(hub.ingress.submit_tel_frame(clean_sub)).await???;
    assert_eq!(committed.ilk, TelIlk::Vcp);
    hub.shutdown().await
}

async fn verify_polluted_v1_frames_rejected(
    hub: &RunningTelGuardHub,
    subject: &ControllerAid,
    vcp_ser: &SerializedEvent,
    ixn_first: &SerializedEvent,
    stranger: &ControllerKey,
    backer: &kel_fixtures::WitnessKey,
) -> TestOutcome {
    let src_first = TelSource::new(Number::new(1), ixn_first.said().clone());
    let clean_bytes = vcp_ser.frame_tel_v1(None, Some(&src_first), None)?;

    // 1. `-G` names `sn = 1`, submitted with `anchoring_kel_sn = 2` (which also seals `vcp`!).
    let wrong_sn_sub = TelFrameSubmission {
        issuer: subject.clone(),
        anchoring_kel_sn: SequenceNo::new(2),
        tel_frame: CesrFrame::new(Bytes::from(clean_bytes))?,
    };
    assert_eq!(
        within(hub.ingress.submit_tel_frame(wrong_sn_sub)).await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 2. `-G` names `sn = 1` with wrong SAID.
    let bad_said_src = TelSource::new(Number::new(1), said_from_tag(b"wrong-kel-said")?);
    let bad_said_bytes = vcp_ser.frame_tel_v1(None, Some(&bad_said_src), None)?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(TelFrameSubmission {
            issuer: subject.clone(),
            anchoring_kel_sn: SequenceNo::new(1),
            tel_frame: CesrFrame::new(Bytes::from(bad_said_bytes))?,
        }))
        .await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 3. Forged `-A` controller signature attached alongside valid `-G`.
    let forged_sig = stranger.sign_indexed(vcp_ser.as_bytes(), 0)?;
    let forged_group =
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&forged_sig))?;
    let forged_bytes = vcp_ser.frame_tel_v1(Some(&forged_group), Some(&src_first), None)?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(TelFrameSubmission {
            issuer: subject.clone(),
            anchoring_kel_sn: SequenceNo::new(1),
            tel_frame: CesrFrame::new(Bytes::from(forged_bytes))?,
        }))
        .await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 4. Non-empty `-B` backer signature attached alongside valid `-G`.
    let backer_sig = backer.receipt(vcp_ser, 0)?;
    let backer_group = WitnessIdxSigs::from_indexed_signatures(std::slice::from_ref(&backer_sig))?;
    let backed_bytes = vcp_ser.frame_tel_v1(None, Some(&src_first), Some(&backer_group))?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(TelFrameSubmission {
            issuer: subject.clone(),
            anchoring_kel_sn: SequenceNo::new(1),
            tel_frame: CesrFrame::new(Bytes::from(backed_bytes))?,
        }))
        .await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );
    Ok(())
}

#[tokio::test]
async fn v2_blindable_source_couples_multisig_signatures_openings_and_reinception_guards()
-> TestOutcome {
    let hub = RunningTelGuardHub::start(8).await?;
    Box::pin(verify_v2_multisig_and_source_couple_guards(&hub)).await?;
    Box::pin(verify_v2_openings_and_reinception_guards(&hub)).await?;
    hub.shutdown().await
}

async fn verify_v2_multisig_and_source_couple_guards(hub: &RunningTelGuardHub) -> TestOutcome {
    let (m_alpha, m_beta, m_next) = (
        controller_key(31)?,
        controller_key(32)?,
        controller_key(33)?,
    );
    let stranger = controller_key(34)?;
    let icp = jointly_held_inception([&m_alpha, &m_beta], &m_next, WitnessSet::none())?;
    let subject = subject_of(&icp);
    let icp_sigs = ControllerIdxSigs::from_indexed_signatures(&[
        m_alpha.sign_indexed(icp.as_bytes(), 0)?,
        m_beta.sign_indexed(icp.as_bytes(), 1)?,
    ])?;
    let icp_wire = icp.frame_v1(&icp_sigs, None)?;

    let rip = BlindableRegistryInceptionBuilder::new(
        subject.as_identifier().clone(),
        salt128_from(b"v2-multisig-rip")?,
        DT_ISS,
    )
    .build()?;
    let seal = tel_event_seal(rip.said(), 0, rip.said());
    let ixn_one = interaction(&icp, &subject, 1, vec![seal.clone()])?;
    let ixn_two = interaction(&ixn_one, &subject, 2, vec![seal])?;
    let ixn_one_sigs = ControllerIdxSigs::from_indexed_signatures(&[
        m_alpha.sign_indexed(ixn_one.as_bytes(), 0)?,
        m_beta.sign_indexed(ixn_one.as_bytes(), 1)?,
    ])?;
    let ixn_two_sigs = ControllerIdxSigs::from_indexed_signatures(&[
        m_alpha.sign_indexed(ixn_two.as_bytes(), 0)?,
        m_beta.sign_indexed(ixn_two.as_bytes(), 1)?,
    ])?;

    let mut stream = icp_wire;
    stream.extend_from_slice(&ixn_one.frame_v1(&ixn_one_sigs, None)?);
    stream.extend_from_slice(&ixn_two.frame_v1(&ixn_two_sigs, None)?);
    let kel = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&stream)?;
    hub.publish_kel(&subject, &kel, WitnessTailStatus::Clean)
        .await?;

    assert_v2_source_and_sig_rejections(hub, &subject, &rip, &ixn_one, &m_alpha, &m_beta, &stranger)
        .await
}

async fn assert_v2_source_and_sig_rejections(
    hub: &RunningTelGuardHub,
    subject: &ControllerAid,
    rip: &SerializedBlindableEvent,
    ixn_one: &SerializedEvent,
    m_alpha: &ControllerKey,
    m_beta: &ControllerKey,
    stranger: &ControllerKey,
) -> TestOutcome {
    let src_one = TelSource::new(Number::new(1), ixn_one.said().clone());
    // 1. `-G` wrong `sn` (says 1, submitted at `anchoring_kel_sn = 2` where `ixn_two` also seals `rip`!).
    let wrong_sn_wire = rip.frame_v2(Some(&src_one), None, None, None, None)?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(TelFrameSubmission {
            issuer: subject.clone(),
            anchoring_kel_sn: SequenceNo::new(2),
            tel_frame: CesrFrame::new(Bytes::from(wrong_sn_wire))?,
        }))
        .await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 2. `-G` same `sn = 1`, wrong SAID (kills `&& -> ||`!).
    let wrong_said_src = TelSource::new(Number::new(1), said_from_tag(b"v2-wrong-said")?);
    let wrong_said_wire = rip.frame_v2(Some(&wrong_said_src), None, None, None, None)?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(TelFrameSubmission {
            issuer: subject.clone(),
            anchoring_kel_sn: SequenceNo::new(1),
            tel_frame: CesrFrame::new(Bytes::from(wrong_said_wire))?,
        }))
        .await??,
        Err(TelRegistryRefusal::InvalidTelFrame)
    );

    // 3. Forged, duplicate-index `[sig_0, sig_0]`, and sub-threshold 1-of-2 `[sig_0]` `-A` sigs.
    let sig_alpha = m_alpha.sign_indexed(rip.as_bytes(), 0)?;
    let sig_beta = m_beta.sign_indexed(rip.as_bytes(), 1)?;
    let sig_forged = stranger.sign_indexed(rip.as_bytes(), 0)?;
    let forged = ControllerIdxSigs::from_indexed_signatures(&[sig_forged, sig_beta.clone()])?;
    let duplicate_idx =
        ControllerIdxSigs::from_indexed_signatures(&[sig_alpha.clone(), sig_alpha.clone()])?;
    let sub_threshold =
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig_alpha))?;
    for bad_sigs in [&forged, &duplicate_idx, &sub_threshold] {
        let wire = rip.frame_v2(Some(&src_one), Some(bad_sigs), None, None, None)?;
        assert_eq!(
            within(hub.ingress.submit_tel_frame(TelFrameSubmission {
                issuer: subject.clone(),
                anchoring_kel_sn: SequenceNo::new(1),
                tel_frame: CesrFrame::new(Bytes::from(wire))?,
            }))
            .await??,
            Err(TelRegistryRefusal::InvalidTelFrame)
        );
    }

    // Valid 2-of-2 `-A` signatures `[sig_0, sig_1]` succeed!
    let full_sigs = ControllerIdxSigs::from_indexed_signatures(&[sig_alpha, sig_beta])?;
    let ok_wire = rip.frame_v2(Some(&src_one), Some(&full_sigs), None, None, None)?;
    let committed = within(hub.ingress.submit_tel_frame(TelFrameSubmission {
        issuer: subject.clone(),
        anchoring_kel_sn: SequenceNo::new(1),
        tel_frame: CesrFrame::new(Bytes::from(ok_wire))?,
    }))
    .await???;
    assert_eq!(committed.ilk, TelIlk::Rip);
    Ok(())
}

async fn verify_v2_openings_and_reinception_guards(hub: &RunningTelGuardHub) -> TestOutcome {
    let mut issuer = IssuerFixture::incept(b"v2-openings-issuer")?;
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_from(b"v2-openings-rip")?,
        DT_ISS,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());
    let rip_batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event: &rip,
            blinded: None,
            bound: None,
        }],
    )?;
    issuer.append_interaction(&rip_batch.anchored_interaction.interaction_frame)?;
    let rip_sub = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: rip_batch.anchored_interaction.sn,
        tel_frame: rip_batch.tel_frames[0].clone(),
    };

    let (bad_bup_sub, bad_bound_sub, ok_placeholder_sub, rival_rip_sub) =
        stage_opening_and_reinception_cases(&mut issuer, &rip)?;
    hub.publish_kel(&issuer.aid, &issuer.kel, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(rip_sub.clone())).await???;
    for invalid in [bad_bup_sub, bad_bound_sub] {
        assert_eq!(
            within(hub.ingress.submit_tel_frame(invalid)).await??,
            Err(TelRegistryRefusal::InvalidTelFrame)
        );
    }

    // Valid `bound_sn == 0` with empty `bound_said` (`KeyStateBinding::Placeholder`) succeeds!
    let advanced = within(hub.ingress.submit_tel_frame(ok_placeholder_sub)).await???;
    assert_eq!(advanced.tel_sn, 1);

    // Re-submitting `rip` (`sn = 0`) after advancing to `tel_sn = 1` returns `Ok` idempotently
    // without rolling `head` back from `tel_sn = 1`!
    let repeated_rip = within(hub.ingress.submit_tel_frame(rip_sub)).await???;
    assert_eq!(repeated_rip.tel_sn, 0);
    let head_after_repeat = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: reg_said.clone(),
        subject_said: reg_said.clone(),
    }))
    .await???;
    assert_eq!(head_after_repeat.head.tel_sn, 1);

    // Conflicting `sn = 0` inception sent to an already-hosted registry returns `RollbackOrFork`!
    let conflict = within(
        hub.registries
            .get(TelRegistryAggregateId::from(reg_said))
            .handle(InceptTelRegistry {
                submission: rival_rip_sub,
                issuer_kel: Box::new(issuer.kel),
            }),
    )
    .await??;
    assert_eq!(
        conflict,
        Decision::Rejected(TelRegistryRefusal::RollbackOrFork)
    );
    Ok(())
}

#[allow(
    clippy::type_complexity,
    reason = "private test staging helper returning four distinct submission fixtures"
)]
fn stage_opening_and_reinception_cases(
    issuer: &mut IssuerFixture,
    rip: &SerializedBlindableEvent,
) -> Result<
    (
        TelFrameSubmission,
        TelFrameSubmission,
        TelFrameSubmission,
        TelFrameSubmission,
    ),
    Box<dyn Error>,
> {
    let acdc = said_from_tag(b"v2-open-acdc")?;
    let uuid_one = salt256_from(b"v2-open-uuid-1")?;
    let uuid_two = salt256_from(b"v2-open-uuid-2")?;
    let blid_one = BlidAttributeBlock {
        uuid: uuid_one,
        disclosure: TransactionDisclosure {
            acdc: Some(acdc.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let blid_two = BlidAttributeBlock {
        uuid: uuid_two.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;

    // `bup` commits `blid_one` in body, while attached `-a` quadruple opens `blid_two`!
    let bup =
        BlindedStateUpdateBuilder::new(rip.said().clone(), 1, rip.said().clone(), DT_ISS, blid_one)
            .build()?;
    let mismatched_quad = BlindedStateQuadruple {
        blid: blid_two.as_matter().clone(),
        uuid: uuid_two,
        acdc: said_as_noncer(&acdc)?,
        state: Labeler::from_text("issued")?,
    };
    let mismatched_group =
        BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&mismatched_quad))?;
    let bad_bup_sub = stage_single_blindable(issuer, &bup, Some(&mismatched_group), None)?;

    let (bad_bound_sub, ok_placeholder_sub) = stage_bound_sextuple_cases(issuer, rip, &acdc)?;

    let rival_rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_from(b"v2-rival-rip")?,
        DT_ISS,
    )
    .build()?;
    let rival_sub = stage_single_blindable(issuer, &rival_rip, None, None)?;
    Ok((bad_bup_sub, bad_bound_sub, ok_placeholder_sub, rival_sub))
}

fn stage_bound_sextuple_cases(
    issuer: &mut IssuerFixture,
    rip: &SerializedBlindableEvent,
    acdc: &Said<'static>,
) -> Result<(TelFrameSubmission, TelFrameSubmission), Box<dyn Error>> {
    let uuid = salt256_from(b"v2-placeholder-uuid")?;
    let placeholder_blid = BlidAttributeBlock {
        uuid: uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: Some(KeyStateBinding::Placeholder),
    }
    .blid(DigestCode::Blake3_256)?;

    let bup = BlindedStateUpdateBuilder::new(
        rip.said().clone(),
        1,
        rip.said().clone(),
        DT_ISS,
        placeholder_blid.clone(),
    )
    .build()?;

    // 1. Invalid `-s` sextuple: `bound_sn = 1` (`> 0`) with empty `bound_said`!
    let bad_sextuple = BoundStateSextuple {
        blid: placeholder_blid.as_matter().clone(),
        uuid: uuid.clone(),
        acdc: said_as_noncer(acdc)?,
        state: Labeler::from_text("issued")?,
        bound_sn: Number::new(1),
        bound_said: empty_noncer()?,
    };
    let bad_sextuples = BoundStateSextuples::from_sextuples(std::slice::from_ref(&bad_sextuple))?;
    let bad_bound_sub = stage_single_blindable(issuer, &bup, None, Some(&bad_sextuples))?;

    // 2. Valid `-s` sextuple: `bound_sn = 0` with empty `bound_said` (`Placeholder`)!
    let ok_sextuple = BoundStateSextuple {
        blid: placeholder_blid.as_matter().clone(),
        uuid,
        acdc: said_as_noncer(acdc)?,
        state: Labeler::from_text("issued")?,
        bound_sn: Number::new(0),
        bound_said: empty_noncer()?,
    };
    let ok_sextuples = BoundStateSextuples::from_sextuples(std::slice::from_ref(&ok_sextuple))?;
    let ok_placeholder_sub = stage_single_blindable(issuer, &bup, None, Some(&ok_sextuples))?;
    Ok((bad_bound_sub, ok_placeholder_sub))
}

fn stage_single_blindable(
    issuer: &mut IssuerFixture,
    event: &SerializedBlindableEvent,
    blinded: Option<&BlindedStateQuadruples>,
    bound: Option<&BoundStateSextuples>,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event,
            blinded,
            bound,
        }],
    )?;
    issuer.append_interaction(&batch.anchored_interaction.interaction_frame)?;
    Ok(TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: batch.anchored_interaction.sn,
        tel_frame: batch.tel_frames[0].clone(),
    })
}

// ============================================================================
// 3. Opened `"revoked"` `bup` Notice & Late BLID Opening Enrichment
// ============================================================================

#[tokio::test]
async fn opened_revoked_bup_and_late_blid_opening_enrichment_emit_outbox_notice() -> TestOutcome {
    let hub = RunningTelGuardHub::start(4).await?;
    let mut issuer = IssuerFixture::incept(b"late-bup-open-issuer")?;
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_from(b"late-bup-rip")?,
        DT_ISS,
    )
    .build()?;
    let reg_said = EventSaid::new(rip.said().clone());
    let rip_sub = stage_single_blindable(&mut issuer, &rip, None, None)?;

    let acdc_raw = said_from_tag(b"late-bup-acdc")?;
    let acdc_said = EventSaid::new(acdc_raw.clone());
    let uuid = salt256_from(b"late-bup-uuid")?;
    let blid_raw = BlidAttributeBlock {
        uuid: uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_raw.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let blid_said = EventSaid::new(blid_raw.clone());
    let bup = BlindedStateUpdateBuilder::new(
        rip.said().clone(),
        1,
        rip.said().clone(),
        DT_REV,
        blid_raw.clone(),
    )
    .build()?;
    let bup_event_said = EventSaid::new(bup.said().clone());

    // Stage un-opened `bup` first (only `-G` source couple, no `-a` quadruple).
    let unopened_sub = stage_single_blindable(&mut issuer, &bup, None, None)?;
    let sealing_kel = issuer
        .kel
        .event_at(unopened_sub.anchoring_kel_sn.value())
        .ok_or("missing anchoring event")?
        .event()
        .said()
        .clone();
    let src = TelSource::new(
        Number::new(unopened_sub.anchoring_kel_sn.value()),
        sealing_kel,
    );
    let single_quad = BlindedStateQuadruple {
        blid: blid_raw.as_matter().clone(),
        uuid,
        acdc: said_as_noncer(&acdc_raw)?,
        state: Labeler::from_text("revoked")?,
    };
    let opening_group =
        BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&single_quad))?;
    let opened_wire = bup.frame_v2(Some(&src), None, Some(&opening_group), None, None)?;
    let opened_sub = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: unopened_sub.anchoring_kel_sn,
        tel_frame: CesrFrame::new(Bytes::from(opened_wire))?,
    };

    hub.publish_kel(&issuer.aid, &issuer.kel, WitnessTailStatus::Clean)
        .await?;
    assert_late_bup_opening_behavior(
        &hub,
        &issuer.aid,
        &reg_said,
        &acdc_said,
        &blid_said,
        &bup_event_said,
        rip_sub,
        unopened_sub,
        opened_sub,
    )
    .await?;
    hub.shutdown().await
}

#[allow(
    clippy::too_many_arguments,
    reason = "single end-to-end assertion helper over pre-staged un-opened and opened bup frames"
)]
async fn assert_late_bup_opening_behavior(
    hub: &RunningTelGuardHub,
    issuer_aid: &ControllerAid,
    reg_said: &EventSaid,
    acdc_said: &EventSaid,
    blid_said: &EventSaid,
    bup_event_said: &EventSaid,
    rip_sub: TelFrameSubmission,
    unopened_sub: TelFrameSubmission,
    opened_sub: TelFrameSubmission,
) -> TestOutcome {
    hub.submit(rip_sub).await??;
    let first = hub.submit(unopened_sub).await??;
    assert_eq!(first.tel_sn, 1);
    assert_eq!(within(hub.outbox.notices()).await??.len(), 0);
    assert_eq!(
        hub.status(reg_said, acdc_said).await?,
        Err(TelRegistryRefusal::NotFound)
    );
    assert_eq!(hub.status(reg_said, blid_said).await??.head.tel_sn, 1);

    assert_late_bup_enrichment_notice(
        hub,
        issuer_aid,
        reg_said,
        acdc_said,
        bup_event_said,
        opened_sub,
    )
    .await
}

async fn assert_late_bup_enrichment_notice(
    hub: &RunningTelGuardHub,
    issuer_aid: &ControllerAid,
    reg_said: &EventSaid,
    acdc_said: &EventSaid,
    bup_event_said: &EventSaid,
    opened_sub: TelFrameSubmission,
) -> TestOutcome {
    let enriched = hub.submit(opened_sub.clone()).await??;
    assert_eq!(enriched.tel_sn, 1);
    let notices = hub.wait_for_outbox_count(1).await?;
    assert_eq!(
        notices,
        vec![CapturedRevocationNotice {
            destination: TEL_REVOKED_OUTBOX_ROUTE.to_owned(),
            notice: TelRevokedNotice::new(
                reg_said.clone(),
                acdc_said.clone(),
                issuer_aid.clone(),
                1,
                bup_event_said.clone(),
                DT_REV.to_owned(),
            ),
        }]
    );
    assert_eq!(hub.status(reg_said, acdc_said).await??.head.tel_sn, 1);

    // Third submission of the already-opened `bup` emits zero duplicate outbox notices.
    hub.submit(opened_sub).await??;
    assert_eq!(within(hub.outbox.notices()).await??.len(), 1);
    Ok(())
}

// ============================================================================
// 4. KEL-Recovery TEL Re-Anchoring & Lagging-KEL Protection (`B-High-1`)
// ============================================================================

struct BlindableRecoveryScenario {
    issuer: ControllerAid,
    registry_said: EventSaid,
    attacker_blid_first: EventSaid,
    attacker_blid_second: EventSaid,
    legit_blid: EventSaid,
    kel_lagging_sn1: VerifiedKel,
    kel_lagging_attacker_sn2: VerifiedKel,
    kel_attacker_sn3: VerifiedKel,
    kel_recovered_rot2: VerifiedKel,
    kel_post_recovery_sn3: VerifiedKel,
    rip_sub: TelFrameSubmission,
    attacker_first_sub: TelFrameSubmission,
    attacker_second_sub: TelFrameSubmission,
    legit_post_rot_sub: TelFrameSubmission,
}

fn build_blindable_upd_with_blid(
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
    let upd = BoundStateUpdateBuilder::new(rip_said.clone(), tel_sn, prior_said.clone(), DT_ISS)
        .acdc(acdc.clone())
        .state(TransactionState::new(Cow::Borrowed("issued"))?)
        .build()?;
    let single_quad = BlindedStateQuadruple {
        blid: blid.as_matter().clone(),
        uuid,
        acdc: said_as_noncer(&acdc)?,
        state: Labeler::from_text("issued")?,
    };
    let group = BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&single_quad))?;
    Ok((upd, group, EventSaid::new(blid)))
}

fn frame_blindable_at_kel(
    issuer: &ControllerAid,
    kel_sn: u128,
    kel_event: &SerializedEvent,
    tel_event: &SerializedBlindableEvent,
    blinded: Option<&BlindedStateQuadruples>,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let src = TelSource::new(Number::new(kel_sn), kel_event.said().clone());
    let wire = tel_event.frame_v2(Some(&src), None, blinded, None, None)?;
    Ok(TelFrameSubmission {
        issuer: issuer.clone(),
        anchoring_kel_sn: SequenceNo::new(kel_sn),
        tel_frame: CesrFrame::new(Bytes::from(wire))?,
    })
}

struct BlindableAttackerBranch {
    attacker_blid_first: EventSaid,
    attacker_blid_second: EventSaid,
    kel_lagging_attacker_sn2: VerifiedKel,
    kel_attacker_sn3: VerifiedKel,
    attacker_first_sub: TelFrameSubmission,
    attacker_second_sub: TelFrameSubmission,
}

fn build_blindable_attacker_branch(
    issuer: &ControllerAid,
    active_key: &ControllerKey,
    rip_said: &Said<'static>,
    ixn_one: &SerializedEvent,
    stream_sn1: &[u8],
) -> Result<BlindableAttackerBranch, Box<dyn Error>> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let (att_upd_one, att_quads_one, attacker_blid_first) =
        build_blindable_upd_with_blid(rip_said, 1, rip_said, b"att-1")?;
    let att_ixn_two = interaction(
        ixn_one,
        issuer,
        2,
        vec![tel_event_seal(rip_said, 1, att_upd_one.said())],
    )?;
    let mut stream_att_sn2 = stream_sn1.to_vec();
    stream_att_sn2.extend_from_slice(signed_frame(&att_ixn_two, active_key, &[])?.as_bytes());
    let kel_lagging_attacker_sn2 = verifier.verify_kel_stream(&stream_att_sn2)?;

    let (att_upd_two, att_quads_two, attacker_blid_second) =
        build_blindable_upd_with_blid(rip_said, 2, att_upd_one.said(), b"att-2")?;
    let att_ixn_three = interaction(
        &att_ixn_two,
        issuer,
        3,
        vec![tel_event_seal(rip_said, 2, att_upd_two.said())],
    )?;
    let mut stream_att_sn3 = stream_att_sn2;
    stream_att_sn3.extend_from_slice(signed_frame(&att_ixn_three, active_key, &[])?.as_bytes());
    let kel_attacker_sn3 = verifier.verify_kel_stream(&stream_att_sn3)?;

    Ok(BlindableAttackerBranch {
        attacker_first_sub: frame_blindable_at_kel(
            issuer,
            2,
            &att_ixn_two,
            &att_upd_one,
            Some(&att_quads_one),
        )?,
        attacker_second_sub: frame_blindable_at_kel(
            issuer,
            3,
            &att_ixn_three,
            &att_upd_two,
            Some(&att_quads_two),
        )?,
        attacker_blid_first,
        attacker_blid_second,
        kel_lagging_attacker_sn2,
        kel_attacker_sn3,
    })
}

fn build_blindable_recovery_scenario() -> Result<BlindableRecoveryScenario, Box<dyn Error>> {
    let (active_key, recovery_key, next_key) = (
        controller_key(51)?,
        controller_key(52)?,
        controller_key(53)?,
    );
    let icp = inception(&active_key, &recovery_key, WitnessSet::none())?;
    let issuer = subject_of(&icp);
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.as_identifier().clone(),
        salt128_from(b"rec-blind-rip")?,
        DT_ISS,
    )
    .build()?;
    let registry_said = EventSaid::new(rip.said().clone());
    let ixn_one = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(rip.said(), 0, rip.said())],
    )?;
    let mut stream_sn1 = signed_frame(&icp, &active_key, &[])?.as_bytes().to_vec();
    stream_sn1.extend_from_slice(signed_frame(&ixn_one, &active_key, &[])?.as_bytes());
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel_lagging_sn1 = verifier.verify_kel_stream(&stream_sn1)?;

    let att =
        build_blindable_attacker_branch(&issuer, &active_key, rip.said(), &ixn_one, &stream_sn1)?;

    let rot_two = rotation(RotationSpec {
        subject: &issuer,
        prior: ixn_one.said(),
        sn: 2,
        revealed: &recovery_key,
        next: &next_key,
        prior_witnesses: Vec::new(),
        removed_witnesses: Vec::new(),
        witness_threshold: 0,
    })?;
    let mut stream_rot2 = stream_sn1;
    stream_rot2.extend_from_slice(signed_frame(&rot_two, &recovery_key, &[])?.as_bytes());
    let kel_recovered_rot2 = verifier.verify_kel_stream(&stream_rot2)?;

    let (legit_upd, legit_quads, legit_blid) =
        build_blindable_upd_with_blid(rip.said(), 1, rip.said(), b"legit-1")?;
    let legit_ixn_three = interaction(
        &rot_two,
        &issuer,
        3,
        vec![tel_event_seal(rip.said(), 1, legit_upd.said())],
    )?;
    let mut stream_legit_sn3 = stream_rot2;
    stream_legit_sn3
        .extend_from_slice(signed_frame(&legit_ixn_three, &recovery_key, &[])?.as_bytes());
    let kel_post_recovery_sn3 = verifier.verify_kel_stream(&stream_legit_sn3)?;

    Ok(BlindableRecoveryScenario {
        rip_sub: frame_blindable_at_kel(&issuer, 1, &ixn_one, &rip, None)?,
        attacker_first_sub: att.attacker_first_sub,
        attacker_second_sub: att.attacker_second_sub,
        legit_post_rot_sub: frame_blindable_at_kel(
            &issuer,
            3,
            &legit_ixn_three,
            &legit_upd,
            Some(&legit_quads),
        )?,
        issuer,
        registry_said,
        attacker_blid_first: att.attacker_blid_first,
        attacker_blid_second: att.attacker_blid_second,
        legit_blid,
        kel_lagging_sn1,
        kel_lagging_attacker_sn2: att.kel_lagging_attacker_sn2,
        kel_attacker_sn3: att.kel_attacker_sn3,
        kel_recovered_rot2,
        kel_post_recovery_sn3,
    })
}

#[tokio::test]
async fn blindable_kel_recovery_before_replacement_reports_unanchored_head_and_not_found_for_orphaned_blids()
-> TestOutcome {
    let hub = RunningTelGuardHub::start(4).await?;
    let sc = build_blindable_recovery_scenario()?;
    hub.publish_kel(&sc.issuer, &sc.kel_attacker_sn3, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(sc.rip_sub.clone())).await???;
    within(hub.ingress.submit_tel_frame(sc.attacker_first_sub.clone())).await???;
    let att_head = within(hub.ingress.submit_tel_frame(sc.attacker_second_sub.clone())).await???;
    assert_eq!(att_head.tel_sn, 2);

    // 1. Lagging shorter KELs (`0..2` and `0..3`) CANNOT roll `tel_sn = 2` back!
    Box::pin(verify_lagging_kel_cannot_rollback_blindable(&hub, &sc)).await?;

    // 2. Genuine controller recovery `rot` at `sn_kel = 2` before replacement TEL submission:
    hub.publish_kel(&sc.issuer, &sc.kel_recovered_rot2, WitnessTailStatus::Clean)
        .await?;
    assert_eq!(
        hub.status(&sc.registry_said, &sc.registry_said).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    for orphaned in [&sc.attacker_blid_first, &sc.attacker_blid_second] {
        assert_eq!(
            hub.status(&sc.registry_said, orphaned).await?,
            Err(TelRegistryRefusal::NotFound)
        );
    }
    hub.shutdown().await
}

#[tokio::test]
async fn blindable_kel_recovery_resubmitting_rip_restores_head_to_zero_and_advances_post_recovery()
-> TestOutcome {
    let hub = RunningTelGuardHub::start(4).await?;
    let sc = build_blindable_recovery_scenario()?;
    hub.publish_kel(&sc.issuer, &sc.kel_attacker_sn3, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(sc.rip_sub.clone())).await???;
    within(hub.ingress.submit_tel_frame(sc.attacker_first_sub.clone())).await???;
    let att_head = within(hub.ingress.submit_tel_frame(sc.attacker_second_sub.clone())).await???;
    assert_eq!(att_head.tel_sn, 2);

    Box::pin(verify_blindable_recovery_restores_and_advances(&hub, &sc)).await?;
    hub.shutdown().await
}

async fn verify_lagging_kel_cannot_rollback_blindable(
    hub: &RunningTelGuardHub,
    sc: &BlindableRecoveryScenario,
) -> TestOutcome {
    hub.publish_kel(
        &sc.issuer,
        &sc.kel_lagging_attacker_sn2,
        WitnessTailStatus::Clean,
    )
    .await?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(sc.attacker_first_sub.clone())).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    hub.publish_kel(&sc.issuer, &sc.kel_lagging_sn1, WitnessTailStatus::Clean)
        .await?;
    // Even if `rip` is re-submitted under lagging `0..2`, it fails closed and `head` stays at `tel_sn = 2`!
    assert_eq!(
        within(hub.ingress.submit_tel_frame(sc.rip_sub.clone())).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    hub.publish_kel(&sc.issuer, &sc.kel_attacker_sn3, WitnessTailStatus::Clean)
        .await?;
    let still_at_two = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: sc.registry_said.clone(),
        subject_said: sc.registry_said.clone(),
    }))
    .await???;
    assert_eq!(still_at_two.head.tel_sn, 2);
    Ok(())
}

async fn verify_blindable_recovery_restores_and_advances(
    hub: &RunningTelGuardHub,
    sc: &BlindableRecoveryScenario,
) -> TestOutcome {
    hub.publish_kel(&sc.issuer, &sc.kel_recovered_rot2, WitnessTailStatus::Clean)
        .await?;

    // Before replacement TEL submission: registry head is unanchored (`UnanchoredOrPendingKel`).
    assert_eq!(
        hub.status(&sc.registry_said, &sc.registry_said).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Re-submitting standing `rip` (`tel_sn = 0`, `sn_kel = 1`) restores `head` to `tel_sn = 0`!
    let restored = hub.submit(sc.rip_sub.clone()).await??;
    assert_eq!(restored.tel_sn, 0);
    assert_eq!(
        hub.status(&sc.registry_said, &sc.registry_said)
            .await??
            .head
            .tel_sn,
        0
    );

    Box::pin(verify_blindable_post_recovery_advance(hub, sc)).await
}

async fn verify_blindable_post_recovery_advance(
    hub: &RunningTelGuardHub,
    sc: &BlindableRecoveryScenario,
) -> TestOutcome {
    for orphaned in [&sc.attacker_blid_first, &sc.attacker_blid_second] {
        assert_eq!(
            hub.status(&sc.registry_said, orphaned).await?,
            Err(TelRegistryRefusal::NotFound)
        );
    }

    hub.publish_kel(
        &sc.issuer,
        &sc.kel_post_recovery_sn3,
        WitnessTailStatus::Clean,
    )
    .await?;
    let advanced = hub.submit(sc.legit_post_rot_sub.clone()).await??;
    assert_eq!(advanced.tel_sn, 1);
    assert_eq!(
        hub.status(&sc.registry_said, &sc.legit_blid)
            .await??
            .head
            .tel_sn,
        1
    );
    assert_eq!(
        hub.status(&sc.registry_said, &sc.attacker_blid_first)
            .await?,
        Err(TelRegistryRefusal::NotFound)
    );
    Ok(())
}

struct V1RecoveryScenario {
    issuer: ControllerAid,
    registry_said: EventSaid,
    credential_said: EventSaid,
    kel_at_iss_sn2: VerifiedKel,
    kel_thief_sn3: VerifiedKel,
    kel_recovered_rot3: VerifiedKel,
    kel_post_rot_rev_sn4: VerifiedKel,
    vcp_sub: TelFrameSubmission,
    iss_sub: TelFrameSubmission,
    thief_rev_sub: TelFrameSubmission,
    legit_rev_sub: TelFrameSubmission,
}

fn frame_v1_at_kel(
    issuer: &ControllerAid,
    kel_sn: u128,
    kel_event: &SerializedEvent,
    tel_event: &SerializedEvent,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let src = TelSource::new(Number::new(kel_sn), kel_event.said().clone());
    let wire = tel_event.frame_tel_v1(None, Some(&src), None)?;
    Ok(TelFrameSubmission {
        issuer: issuer.clone(),
        anchoring_kel_sn: SequenceNo::new(kel_sn),
        tel_frame: CesrFrame::new(Bytes::from(wire))?,
    })
}

fn build_v1_recovery_scenario() -> Result<V1RecoveryScenario, Box<dyn Error>> {
    let (active_key, recovery_key, next_key) = (
        controller_key(61)?,
        controller_key(62)?,
        controller_key(63)?,
    );
    let holder = IssuerFixture::incept(b"v1-rec-holder")?;
    let icp = inception(&active_key, &recovery_key, WitnessSet::none())?;
    let issuer = subject_of(&icp);

    let vcp_ser =
        RegistryInceptionBuilder::new(issuer.as_identifier().clone(), salt128_from(b"v1-rec-vcp")?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
    let registry_said = EventSaid::new(vcp_ser.said().clone());

    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let acdc = AcdcBuilder::with_schema_said(issuer.as_identifier().clone(), schema)
        .nonce(salt128_from(b"v1-rec-acdc")?)
        .subject_nonce(salt128_from(b"v1-rec-subj")?)
        .registry(vcp_ser.said().clone())
        .targeted_attributes(holder.identifier(), Some(ORG_ATTRS_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;
    let credential_said = EventSaid::new(acdc.said().clone());
    let iss_ser = IssueBuilder::new(acdc.said().clone(), vcp_ser.said().clone(), DT_ISS).build()?;
    // Identical `rev` body/SAID anchored first by thief at `sn_kel = 3`, then post-recovery at `sn_kel = 4`!
    let rev_ser = RevokeBuilder::new(
        acdc.said().clone(),
        vcp_ser.said().clone(),
        iss_ser.said().clone(),
        DT_REV,
    )
    .build()?;

    let ixn_one = interaction(
        &icp,
        &issuer,
        1,
        vec![tel_event_seal(vcp_ser.said(), 0, vcp_ser.said())],
    )?;
    let ixn_two = interaction(
        &ixn_one,
        &issuer,
        2,
        vec![tel_event_seal(acdc.said(), 0, iss_ser.said())],
    )?;
    let mut stream_sn2 = signed_frame(&icp, &active_key, &[])?.as_bytes().to_vec();
    stream_sn2.extend_from_slice(signed_frame(&ixn_one, &active_key, &[])?.as_bytes());
    stream_sn2.extend_from_slice(signed_frame(&ixn_two, &active_key, &[])?.as_bytes());
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel_at_iss_sn2 = verifier.verify_kel_stream(&stream_sn2)?;

    let thief_ixn_three = interaction(
        &ixn_two,
        &issuer,
        3,
        vec![tel_event_seal(acdc.said(), 1, rev_ser.said())],
    )?;
    let mut stream_thief = stream_sn2.clone();
    stream_thief.extend_from_slice(signed_frame(&thief_ixn_three, &active_key, &[])?.as_bytes());
    let kel_thief_sn3 = verifier.verify_kel_stream(&stream_thief)?;

    let rot_three = rotation(RotationSpec {
        subject: &issuer,
        prior: ixn_two.said(),
        sn: 3,
        revealed: &recovery_key,
        next: &next_key,
        prior_witnesses: Vec::new(),
        removed_witnesses: Vec::new(),
        witness_threshold: 0,
    })?;
    let mut stream_rot3 = stream_sn2;
    stream_rot3.extend_from_slice(signed_frame(&rot_three, &recovery_key, &[])?.as_bytes());
    let kel_recovered_rot3 = verifier.verify_kel_stream(&stream_rot3)?;

    let legit_ixn_four = interaction(
        &rot_three,
        &issuer,
        4,
        vec![tel_event_seal(acdc.said(), 1, rev_ser.said())],
    )?;
    let mut stream_sn4 = stream_rot3;
    stream_sn4.extend_from_slice(signed_frame(&legit_ixn_four, &recovery_key, &[])?.as_bytes());
    let kel_post_rot_rev_sn4 = verifier.verify_kel_stream(&stream_sn4)?;

    Ok(V1RecoveryScenario {
        vcp_sub: frame_v1_at_kel(&issuer, 1, &ixn_one, &vcp_ser)?,
        iss_sub: frame_v1_at_kel(&issuer, 2, &ixn_two, &iss_ser)?,
        thief_rev_sub: frame_v1_at_kel(&issuer, 3, &thief_ixn_three, &rev_ser)?,
        legit_rev_sub: frame_v1_at_kel(&issuer, 4, &legit_ixn_four, &rev_ser)?,
        issuer,
        registry_said,
        credential_said,
        kel_at_iss_sn2,
        kel_thief_sn3,
        kel_recovered_rot3,
        kel_post_rot_rev_sn4,
    })
}

#[tokio::test]
async fn v1_credential_kel_recovery_clears_compromised_rev_and_commits_post_recovery_rev()
-> TestOutcome {
    let hub = RunningTelGuardHub::start(4).await?;
    let sc = build_v1_recovery_scenario()?;
    hub.publish_kel(&sc.issuer, &sc.kel_thief_sn3, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(sc.vcp_sub.clone())).await???;
    within(hub.ingress.submit_tel_frame(sc.iss_sub.clone())).await???;
    let thief_rev = within(hub.ingress.submit_tel_frame(sc.thief_rev_sub.clone())).await???;
    assert_eq!(thief_rev.ilk, TelIlk::Rev);
    let _ = hub.wait_for_outbox_count(1).await?;

    // Lagging shorter KEL (`0..=2` without `rot@3`) CANNOT clear `thief_rev`!
    hub.publish_kel(&sc.issuer, &sc.kel_at_iss_sn2, WitnessTailStatus::Clean)
        .await?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(sc.iss_sub.clone())).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Genuine recovery `rot` at `sn_kel = 3`: re-submitting `iss` clears dead `rev` back to `Iss`!
    Box::pin(verify_v1_clear_and_post_recovery_rev(&hub, &sc)).await?;
    hub.shutdown().await
}

async fn verify_v1_clear_and_post_recovery_rev(
    hub: &RunningTelGuardHub,
    sc: &V1RecoveryScenario,
) -> TestOutcome {
    hub.publish_kel(&sc.issuer, &sc.kel_recovered_rot3, WitnessTailStatus::Clean)
        .await?;
    assert_eq!(
        hub.status(&sc.registry_said, &sc.credential_said).await?,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    let cleared = hub.submit(sc.iss_sub.clone()).await??;
    assert_eq!(cleared.ilk, TelIlk::Iss);
    let issued_status = hub.status(&sc.registry_said, &sc.credential_said).await??;
    assert_eq!(issued_status.head.ilk, TelIlk::Iss);
    assert_eq!(issued_status.issuance_frame, None);

    Box::pin(verify_v1_post_recovery_rev_commits_and_indexes(hub, sc)).await
}

async fn verify_v1_post_recovery_rev_commits_and_indexes(
    hub: &RunningTelGuardHub,
    sc: &V1RecoveryScenario,
) -> TestOutcome {
    hub.publish_kel(
        &sc.issuer,
        &sc.kel_post_rot_rev_sn4,
        WitnessTailStatus::Clean,
    )
    .await?;
    let legit_rev = hub.submit(sc.legit_rev_sub.clone()).await??;
    assert_eq!(legit_rev.ilk, TelIlk::Rev);
    assert_eq!(legit_rev.anchor.sn, SequenceNo::new(4));
    assert_eq!(hub.wait_for_outbox_count(2).await?.len(), 2);

    let range = within(hub.ingress.query_tel_cesr_range(TelCesrRangeQuery {
        registry_said: sc.registry_said.clone(),
        cursor: TelStreamCursor {
            after_stream_version: 0,
        },
        limit: TelRangeLimit::new(32)?,
    }))
    .await???;
    assert!(
        range
            .frames()
            .frames()
            .contains(&sc.legit_rev_sub.tel_frame)
    );
    Ok(())
}

// ============================================================================
// 5. Early `gateway_aids` Check, Millisecond `exn` Freshness & Single-Wake
// ============================================================================

#[derive(Default)]
struct WakeSignalCapture {
    wakes: Vec<RelayWakeSignal>,
}

#[bombay::actor]
impl WakeSignalCapture {
    fn record(&mut self, signal: RelayWakeSignal) {
        self.wakes.push(signal);
    }

    fn count(&self) -> usize {
        self.wakes.len()
    }
}

#[derive(Clone)]
struct RecordingWakeAnnouncer {
    capture: ActorRef<WakeSignalCapture>,
}

impl Service<AnnounceWake, StoreFault> for RecordingWakeAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(announcer: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        match announcer.capture.record(operation.signal.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Clone)]
struct KnownOwnersMap {
    owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for KnownOwnersMap {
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

#[derive(Clone, Copy)]
struct EmptyAllowlists;

impl Service<ReadTrustedSenders, StoreFault> for EmptyAllowlists {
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
struct UnknownSenderDirectory;

impl Service<ResolveSenderVerifiedKel, StoreFault> for UnknownSenderDirectory {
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

struct WitnessedColdSender {
    aid: ControllerAid,
    key: ControllerKey,
    kel_frame: CesrFrame,
}

impl WitnessedColdSender {
    fn incept_witnessed(seed: u8) -> Result<Self, Box<dyn Error>> {
        let witness = witness_key(seed.wrapping_add(90))?;
        let key = controller_key(seed)?;
        let next = controller_key(seed.wrapping_add(40))?;
        let icp = inception(&key, &next, WitnessSet::of(&[&witness], 1))?;
        let aid = subject_of(&icp);
        let kel_frame = signed_frame(&icp, &key, &[witness.receipt(&icp, 0)?])?;
        Ok(Self {
            aid,
            key,
            kel_frame,
        })
    }
}

fn sign_delivery_exn(
    sender: &WitnessedColdSender,
    recipient_owner: &ControllerAid,
    dt: &str,
    tag: &str,
) -> Result<(CesrFrame, CommandSaid), Box<dyn Error>> {
    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let exn = Exn::ipex_apply(
        sender.aid.as_identifier(),
        dt,
        tag,
        &schema,
        &SadBlock::verbatim(Cow::Borrowed("{}")),
        recipient_owner.as_identifier(),
    )?;
    let ser = exn.serialize()?;
    let cmd = CommandSaid::new(ser.said().clone());
    let sig = sender.key.sign_indexed(ser.as_bytes(), 0)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let frame = CesrFrame::new(Bytes::from(ser.frame_v1(&sigs)?))?;
    Ok((frame, cmd))
}

fn make_external_envelope(
    recipient: &DeviceNodeAid,
    sender: &ControllerAid,
    cmd: &CommandSaid,
    tag: u8,
) -> Result<selo_bombay::MailboxEnqueue, Box<dyn Error>> {
    let mut env = mailbox_envelope_from(1, 1, tag)?;
    env.recipient_node = recipient.clone();
    env.sender_aid = SenderAid::from(sender.clone());
    env.command_said = cmd.clone();
    env.envelope_said = EnvelopeSaid::derive(&env.sealed_envelope)?;
    Ok(env)
}

struct GuardedRelayFixture {
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    wakes: ActorRef<WakeSignalCapture>,
    pinned_gateway: InfraNodeAid,
    unpinned_gateway: InfraNodeAid,
    stop: StopFn,
}

impl GuardedRelayFixture {
    async fn start(owners: BTreeMap<DeviceNodeAid, ControllerAid>) -> Result<Self, Box<dyn Error>> {
        let (_, pinned_gateway) = infra_pair(KeyAlgorithm::Ed25519, b"s7-gw-pinned")?;
        let (_, unpinned_gateway) = infra_pair(KeyAlgorithm::Ed25519, b"s7-gw-unpinned")?;
        let policy = MailboxQuotaPolicy {
            owner_reserved_bytes: 120_000,
            trusted_reserved_bytes: 120_000,
            trusted_per_sender_cap_bytes: 120_000,
            open_external_bytes: 120_000,
            open_per_sender_cap_bytes: 120_000,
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
        let capacity = MailboxCapacity::new(8)?;
        let gateway_set = BTreeSet::from([pinned_gateway.clone()]);
        let actor_gateways = Arc::new(gateway_set.clone());
        let min_wit = NonZeroU16::new(1).ok_or("non-zero")?;

        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .actor(WakeSignalCapture::default())
                .actor_with(move |ctx| {
                    let backend = MailboxBackend {
                        owners: FailSafeOwnershipResolver {
                            controllers: KnownOwnersMap { owners },
                            allowlists: EmptyAllowlists,
                        },
                        queue,
                        wakes: RecordingWakeAnnouncer {
                            capture: ctx.actor::<WakeSignalCapture, _>(),
                        },
                    }
                    .with_external(ExnExternalSenderVerifier {
                        directory_kels: UnknownSenderDirectory,
                        gateway_aids: gateway_set,
                        min_external_sender_witnesses: min_wit,
                        max_past_age_s: 300,
                        max_future_drift_s: 0,
                        clock: millis_relay_clock,
                    });
                    MailboxWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || backend.clone())
                })
                .actor_with(move |ctx| {
                    let worker = ctx.actor::<StopOnShutdown<MailboxWorker>, _>();
                    VirtualActorsSpec::<DeviceMailboxActor, DeviceNodeAid, _>::with_factory(
                        VirtualActorPolicy::standard(),
                        move |_device: &DeviceNodeAid| {
                            DeviceMailboxActor::new(worker.clone())
                                .with_gateway_aids(Arc::clone(&actor_gateways))
                        },
                    )
                })
                .start(),
        )
        .await??;

        Ok(Self {
            mailboxes: app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>(),
            wakes: app.actor::<WakeSignalCapture, _>(),
            pinned_gateway,
            unpinned_gateway,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(table_app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }
}

#[tokio::test]
async fn external_mailbox_early_gateway_check_millisecond_freshness_and_single_wake_dedup()
-> TestOutcome {
    // `2026-10-01T00:05:00.850Z` (`1_790_813_100_850` ms), `max_future_drift_s = 0`.
    MILLIS_RELAY_CLOCK.store(1_790_813_100_850, Ordering::Release);
    let owner = WitnessedColdSender::incept_witnessed(11)?;
    let cold = WitnessedColdSender::incept_witnessed(13)?;
    let known_phone = device(1)?;
    let unknown_phone = device(9)?;
    let relay =
        GuardedRelayFixture::start(BTreeMap::from([(known_phone.clone(), owner.aid.clone())]))
            .await?;

    // 1. `B-Medium-4`: Unpinned caller targeting an UNKNOWN `DeviceNodeAid` MUST receive
    //    `UnauthorizedCaller` in `DeviceMailboxActor::enqueue_external` (NEVER `UnknownRecipient`!).
    let unpinned_ctx = call_ctx_of(&relay.unpinned_gateway.to_qb64())?;
    let (probe_exn, probe_cmd) = sign_delivery_exn(
        &cold,
        &owner.aid,
        "2026-10-01T00:05:00.500000+00:00",
        "probe-unknown-device",
    )?;
    let unknown_req = ExternalMailboxEnqueue {
        envelope: make_external_envelope(&unknown_phone, &cold.aid, &probe_cmd, 70)?,
        proof: ExternalSenderProof {
            signed_exn: probe_exn,
            inline_sender_kel: Some(FrameBatch::new(vec![cold.kel_frame.clone()])?),
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(&unknown_phone).enqueue_external(
            unpinned_ctx,
            unknown_phone.clone(),
            unknown_req,
        ))
        .await??,
        Err(RelayRefusal::UnauthorizedCaller)
    );

    // 2. `A-Medium-5` + single-wake dedup (`external_mailbox.rs:413, 438`):
    //    `...00.500000Z` is 350 ms in the past of `...00.850Z` (same whole second, drift=0) -> Enqueued!
    verify_subsecond_freshness_and_single_wake(&relay, &known_phone, &owner.aid, &cold).await?;
    (relay.stop)().await
}

async fn verify_subsecond_freshness_and_single_wake(
    relay: &GuardedRelayFixture,
    known_phone: &DeviceNodeAid,
    owner_aid: &ControllerAid,
    cold: &WitnessedColdSender,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let inline_kel = Some(FrameBatch::new(vec![cold.kel_frame.clone()])?);

    // 50 ms in the future (`...00.900000Z` > `...00.850Z`) with `max_future_drift_s = 0` -> refused!
    let (future_exn, future_cmd) = sign_delivery_exn(
        cold,
        owner_aid,
        "2026-10-01T00:05:00.900000+00:00",
        "subsec-future",
    )?;
    assert_eq!(
        within(relay.mailboxes.for_key(known_phone).enqueue_external(
            gw_ctx.clone(),
            known_phone.clone(),
            ExternalMailboxEnqueue {
                envelope: make_external_envelope(known_phone, &cold.aid, &future_cmd, 71)?,
                proof: ExternalSenderProof {
                    signed_exn: future_exn,
                    inline_sender_kel: inline_kel.clone(),
                },
            },
        ))
        .await??,
        Err(RelayRefusal::StaleOrFutureExternalExn)
    );

    // 350 ms in the past (`...00.500000Z` <= `...00.850Z`) -> Enqueued & emits 1 wake!
    let (fresh_exn, fresh_cmd) = sign_delivery_exn(
        cold,
        owner_aid,
        "2026-10-01T00:05:00.500000+00:00",
        "subsec-past",
    )?;
    let valid_req = ExternalMailboxEnqueue {
        envelope: make_external_envelope(known_phone, &cold.aid, &fresh_cmd, 72)?,
        proof: ExternalSenderProof {
            signed_exn: fresh_exn,
            inline_sender_kel: inline_kel,
        },
    };
    let first: RelayEnqueueReceipt = within(relay.mailboxes.for_key(known_phone).enqueue_external(
        gw_ctx.clone(),
        known_phone.clone(),
        valid_req.clone(),
    ))
    .await???;
    assert_eq!(first.disposition, EnqueueDisposition::Enqueued);
    assert_eq!(within(relay.wakes.count()).await??, 1);

    // Immediate idempotent duplicate retry -> `Deduplicated` and wake count stays `1`!
    let dup: RelayEnqueueReceipt = within(relay.mailboxes.for_key(known_phone).enqueue_external(
        gw_ctx,
        known_phone.clone(),
        valid_req,
    ))
    .await???;
    assert_eq!(dup.disposition, EnqueueDisposition::Deduplicated);
    assert_eq!(within(relay.wakes.count()).await??, 1);
    Ok(())
}

// ============================================================================
// 6. `SeloTopicOutboxTransport` Loopback `TopicPublisher` + `TopicSubscriber`
// ============================================================================

struct PermissiveLoopbackAuthority;

impl MeshAuthority for PermissiveLoopbackAuthority {
    fn responder_authority(&self, _request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        None
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        None
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Ok(())
    }

    fn authorize_topic_subscribe(
        &self,
        _subscriber: &CallerSession,
        _topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }
}

#[derive(Default)]
struct TopicSubAnchor;

#[bombay::actor]
impl TopicSubAnchor {
    const fn ping(&self) -> u8 {
        1
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
enum OutboxProbeEvent {
    Emitted(u32),
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct OutboxProbeCount(u32);

impl AggregateState for OutboxProbeCount {
    type Event = OutboxProbeEvent;

    fn initial() -> Self {
        Self(0)
    }

    fn apply(self, event: &Self::Event) -> Self {
        let OutboxProbeEvent::Emitted(seq) = event;
        Self(*seq)
    }
}

struct EmitProbeDraft(u32);

#[aggregate(state = OutboxProbeCount, error = Infallible, id = String)]
struct OutboxProbeAggregate;

impl Handle<EmitProbeDraft> for OutboxProbeAggregate {
    fn handle(
        _state: &OutboxProbeCount,
        cmd: EmitProbeDraft,
    ) -> Result<Option<Events<OutboxProbeEvent>>, Infallible> {
        Ok(Some(events![OutboxProbeEvent::Emitted(cmd.0)]))
    }
}

#[derive(Default)]
struct RecordedPublishOutcomes {
    outcomes: Vec<PublicationOutcome>,
}

#[bombay::actor]
impl RecordedPublishOutcomes {
    fn record(&mut self, outcome: PublicationOutcome) {
        self.outcomes.push(outcome);
    }

    fn list(&self) -> Vec<PublicationOutcome> {
        self.outcomes.clone()
    }
}

#[derive(Clone)]
struct ForwardingTopicOutbox<Id: MeshIdentity> {
    inner: SeloTopicOutboxTransport<Id>,
    outcomes: ActorRef<RecordedPublishOutcomes>,
    woken: Arc<Notify>,
}

impl<Id: MeshIdentity + 'static> OutboxTransportPort for ForwardingTopicOutbox<Id> {
    type Error = StoreFault;

    async fn publish(&self, dispatch: &OutboxDispatch) -> Result<PublicationOutcome, Self::Error> {
        let outcome = OutboxTransportPort::publish(&self.inner, dispatch).await?;
        self.outcomes
            .record(outcome)
            .await
            .map_err(StoreFault::new)?;
        self.woken.notify_waiters();
        Ok(outcome)
    }
}

type LoopbackMesh = SeloMeshIdentity<
    SoftwareKeyPair,
    Arc<VerifiedKelDirectory>,
    StaticDelegationSource,
    PermissiveLoopbackAuthority,
>;

fn build_loopback_mesh_pair() -> Result<(LoopbackMesh, LoopbackMesh), Box<dyn Error>> {
    let (router_key, router_aid) = infra_pair(KeyAlgorithm::Ed25519, b"s7-topic-router")?;
    let (sub_key, sub_aid) = infra_pair(KeyAlgorithm::Ed25519, b"s7-topic-subscriber")?;
    assert_eq!(bootstrap_infra_node_aid(&router_key)?, router_aid);
    let deployment = DeploymentId::try_from(Box::<str>::from("selo-s7-outbox"))
        .map_err(|err| format!("deployment: {err:?}"))?;
    let tenant = TenantId::try_from(Box::<str>::from("selo-tenant"))
        .map_err(|err| format!("tenant: {err:?}"))?;
    let router_node: NodeAid = router_aid.to_qb64().parse()?;
    let router_principal = PrincipalAid::from(router_node.clone());
    let trusted = BTreeSet::from([router_aid, sub_aid.clone()]);
    let mut directory = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    );
    directory.grant_topic_authority(TopicPublicationGrant {
        deployment: deployment.clone(),
        tenant: tenant.clone(),
        topic: TopicName::try_from(SeloTopic::TelRevoked)?,
        publisher_node: router_node,
        principal: router_principal.clone(),
        controller: router_principal.clone(),
        grant_issuer: router_principal,
        authority_revision: 0,
        expires_at: AuthorityTime(1_000),
    });
    directory.grant_topic_subscriber(SeloTopic::TelRevoked, sub_aid.clone());
    assert_eq!(
        selo_bombay::KeyDirectory::topic_subscriber(&directory, SeloTopic::TelRevoked, &sub_aid)?,
        TopicSubscriberStatus::Authorized
    );

    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let make_endpoints = || ConnectionEndpoints {
        addresses: vec![format!("127.0.0.1:{port}")],
        certificate: CredentialSource::Base64(Box::from(LOOPBACK_CERT_PEM_B64)),
        private_key: CredentialSource::Base64(Box::from(LOOPBACK_KEY_PEM_B64)),
    };
    let router_cfg = SeloMeshConfig {
        deployment: deployment.clone(),
        tenant: tenant.clone(),
        network: Network::router(
            make_endpoints(),
            None,
            CredentialSource::Base64(Box::from(LOOPBACK_CA_PEM_B64)),
        )
        .with_wire_profile(WireProfile::HighAssurance),
        discovery_epoch: DiscoveryEpoch::Volatile,
        discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
        proof_ttl_ticks: NonZeroU64::new(60).ok_or("proof ttl")?,
        wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    };
    let sub_cfg = SeloMeshConfig {
        deployment,
        tenant,
        network: Network::client(
            make_endpoints(),
            CredentialSource::Base64(Box::from(LOOPBACK_CA_PEM_B64)),
        )
        .with_wire_profile(WireProfile::HighAssurance),
        discovery_epoch: DiscoveryEpoch::Volatile,
        discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("ttl")?,
        proof_ttl_ticks: NonZeroU64::new(60).ok_or("proof ttl")?,
        wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    };
    let shared_dir = Arc::new(directory);
    let router_mesh = SeloMeshIdentity::bootstrap_infra(
        router_key,
        Arc::clone(&shared_dir),
        StaticDelegationSource::empty(),
        PermissiveLoopbackAuthority,
        router_cfg,
        &trusted,
    )?;
    let sub_mesh = SeloMeshIdentity::bootstrap_infra(
        sub_key,
        shared_dir,
        StaticDelegationSource::empty(),
        PermissiveLoopbackAuthority,
        sub_cfg,
        &trusted,
    )?;
    Ok((router_mesh, sub_mesh))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selo_topic_outbox_transport_publishes_tel_revoked_and_refuses_unknown_routes()
-> TestOutcome {
    let outcome_app =
        within(App::new().actor(RecordedPublishOutcomes::default()).start()).await??;
    let outcomes = outcome_app.actor::<RecordedPublishOutcomes, _>();
    let woken = Arc::new(Notify::new());
    let woken_for_host = Arc::clone(&woken);
    let outcomes_for_host = outcomes.clone();

    let (router_identity, sub_identity) = build_loopback_mesh_pair()?;
    let topic = TopicName::try_from(SeloTopic::TelRevoked)?;
    let pub_actor = ActorName::try_from(Box::<str>::from("selo-tel-revoked-pub"))
        .map_err(|err| format!("pub actor name: {err:?}"))?;
    let sub_actor = ActorName::try_from(Box::<str>::from("selo-tel-revoked-sub"))
        .map_err(|err| format!("sub actor name: {err:?}"))?;
    let store_cfg =
        StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());

    let router_app = within_step(
        "topic_app_start",
        App::new()
            .identity(router_identity)
            .store(store_cfg)
            .topic_publisher::<TelRevokedNotice>(
                topic.clone(),
                TopicPublisherConfig::standard().with_actor_name(pub_actor),
            )
            .actor_with(move |ctx| {
                let transport =
                    SeloTopicOutboxTransport::new(ctx.topic_publisher::<TelRevokedNotice, _>());
                AggregateHosting::new(OutboxProbeAggregate).with_outbox_target(
                    ForwardingTopicOutbox {
                        inner: transport,
                        outcomes: outcomes_for_host,
                        woken: woken_for_host,
                    },
                )
            })
            .start(),
    )
    .await??;

    let sub_app = within_step(
        "sub_app_start",
        App::new()
            .identity(sub_identity)
            .actor(TopicSubAnchor)
            .start(),
    )
    .await??;
    let mut subscriber = within_step(
        "topic_sub_open",
        sub_app.topic_subscriber::<TopicSubAnchor, TelRevokedNotice, _>(
            topic,
            TopicSubscriberConfig::standard().with_actor_name(sub_actor),
        ),
    )
    .await??;
    let matched = within_step(
        "wait_for_subscribers",
        router_app
            .registered_topic_publisher::<TelRevokedNotice, _>()
            .wait_for_subscribers(Duration::from_secs(5)),
    )
    .await??;
    assert_eq!(matched, TopicSubscriberMatch::Matched);

    let probe = router_app.entity::<OutboxProbeAggregate, _>("probe-1".to_owned());
    exercise_topic_outbox_routes(probe, &mut subscriber, &outcomes, &woken).await?;
    drop(subscriber);
    within_step("sub_app_shutdown", sub_app.shutdown()).await??;
    within_step("topic_app_shutdown", router_app.shutdown()).await??;
    within_step("outcome_app_shutdown", outcome_app.shutdown()).await??;
    Ok(())
}

async fn exercise_topic_outbox_routes(
    probe: EntityRef<OutboxProbeAggregate, InMemoryStore, KelCborCodec>,
    subscriber: &mut bombay::remote::TopicSubscriber<TelRevokedNotice, LoopbackMesh>,
    outcomes: &ActorRef<RecordedPublishOutcomes>,
    woken: &Arc<Notify>,
) -> TestOutcome {
    let issuer = IssuerFixture::incept(b"topic-outbox-issuer")?;
    let registry_id = EventSaid::new(said_from_tag(b"topic-outbox-reg")?);
    let credential_id = EventSaid::new(said_from_tag(b"topic-outbox-cred")?);
    let withdrawal_id = EventSaid::new(said_from_tag(b"topic-outbox-rev")?);
    let notice = TelRevokedNotice::new(
        registry_id,
        credential_id,
        issuer.aid,
        1,
        withdrawal_id,
        DT_REV.to_owned(),
    );
    let cbor_bytes = Cbor.serialize(&notice)?;

    let valid_draft = OutboxDraft::new(
        OwnedOutboxRoute::External {
            destination: TEL_REVOKED_OUTBOX_ROUTE.as_bytes().into(),
            contract: ExternalEffectContract::Idempotent,
        },
        cbor_bytes.clone(),
    );
    let wrong_route_draft = OutboxDraft::new(
        OwnedOutboxRoute::External {
            destination: b"selo/other".as_slice().into(),
            contract: ExternalEffectContract::Idempotent,
        },
        cbor_bytes,
    );
    let malformed_cbor_draft = OutboxDraft::new(
        OwnedOutboxRoute::External {
            destination: TEL_REVOKED_OUTBOX_ROUTE.as_bytes().into(),
            contract: ExternalEffectContract::Idempotent,
        },
        vec![0xFF],
    );
    let durable_route_draft = OutboxDraft::new(
        OwnedOutboxRoute::Durable {
            recipient: OwnedStreamScope::new("selo-s7-outbox", "selo-other", b"e1".as_slice()),
            acknowledgement: PublicationAck::RecipientCommitted,
        },
        vec![0xFF],
    );
    within_step(
        "probe_handle_with_outbox",
        probe.handle_with_outbox(
            EmitProbeDraft(1),
            &[
                valid_draft,
                wrong_route_draft,
                malformed_cbor_draft,
                durable_route_draft,
            ],
        ),
    )
    .await??;

    let observed = within_step(
        "wait_for_publish_outcomes",
        wait_for_publish_outcomes(outcomes, woken, 4),
    )
    .await??;
    assert_eq!(
        observed,
        vec![
            PublicationOutcome::Confirmed(PublicationConfirmation::ExternalEffectConfirmed),
            PublicationOutcome::Refused(PublicationRefusal::RecordedRejection),
            PublicationOutcome::Refused(PublicationRefusal::RecordedRejection),
            PublicationOutcome::Refused(PublicationRefusal::RecordedRejection),
        ]
    );

    let received = within_step("subscriber_recv", subscriber.recv()).await?;
    let TopicRecv::Delivered(delivery) = received else {
        return Err(format!("expected delivered TelRevokedNotice, got {received:?}").into());
    };
    assert_eq!(delivery.payload(), &notice);
    Ok(())
}

async fn wait_for_publish_outcomes(
    outcomes: &ActorRef<RecordedPublishOutcomes>,
    woken: &Arc<Notify>,
    expected: usize,
) -> Result<Vec<PublicationOutcome>, Box<dyn Error>> {
    within(async {
        loop {
            let notified = woken.notified();
            let current = outcomes.list().await?;
            if current.len() >= expected {
                return Ok::<_, Box<dyn Error>>(current);
            }
            notified.await;
        }
    })
    .await?
}

// ============================================================================
// 7. Targeted `selo-actors` Mutant Killers & Redacted Debug (`B-Low-8`)
// ============================================================================

#[derive(Clone)]
struct HonestRawCustody {
    pair: Arc<SoftwareKeyPair>,
}

impl Service<SignEventBody, Infallible> for HonestRawCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        custody: Self,
        operation: SignEventBody,
    ) -> impl Future<Output = Outcome<SignEventBody, Infallible>> + Send + 'static {
        let outcome = match custody.pair.sign_unindexed(&operation.body) {
            Ok(cigar) => Outcome::Completed(cigar.raw().to_vec()),
            Err(err) => Outcome::Rejected {
                operation,
                reason: WitnessSigningRefusal::Custody(selo_actors::SigningFault::new(err)),
            },
        };
        ready(outcome)
    }
}

async fn commit_kel_proof(
    app: &KelOnlyApp,
    witness: &InfraNodeAid,
    subject: &ControllerAid,
    frame: &CesrFrame,
) -> Result<CommittedKelProof, Box<dyn Error>> {
    let mut gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.clone(),
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    );
    let outcome = within(<KelCommitGate<_> as Service<CommitKelEvent, _>>::run(
        gate.prepare(),
        CommitKelEvent {
            subject: subject.clone(),
            frame: frame.clone(),
        },
    ))
    .await?;
    match outcome {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => Err(format!("rejected: {reason:?}").into()),
        Outcome::Uncertain { reason, .. } => Err(format!("uncertain: {reason:?}").into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn targeted_mutant_killers_principal_witness_limits_worker_bounds_and_redacted_debug()
-> TestOutcome {
    // 1. `principal_of_controller` (`mesh_directory_store.rs:207`) & ticket `.number()` getters.
    let issuer = IssuerFixture::incept(b"mutant-principal")?;
    let principal = principal_of_controller(&issuer.aid).ok_or("expected PrincipalAid")?;
    assert_eq!(principal.to_qb64(), issuer.aid.to_qb64());
    assert_eq!(TelRegistryTicket::new(7).number(), 7);
    assert_eq!(MailboxTicket::new(9).number(), 9);

    // 2. `WitnessActor::max_signable_body_bytes` (`witness_actor.rs:130`).
    let cap = MailboxCapacity::new(4)?;
    let configured = WitnessActor::new(cap).with_max_signable_body_bytes(65_536);
    assert_eq!(configured.max_signable_body_bytes(), 65_536);

    // 3. `RedeemAuthCodeOnce` `Debug` redaction (`B-Low-8`).
    let secret_verifier = "super-secret-pkce-code-verifier-value-42";
    let redeem = RedeemAuthCodeOnce {
        redemption_id: command_said_from_tag(b"redact-redeem")?,
        code_hash_b64: "code-hash-1".to_owned(),
        client_id: "selo-web".to_owned(),
        redirect_uri: "https://app.selo.example/cb".to_owned(),
        pkce_code_verifier: secret_verifier.to_owned(),
        evaluated_at_unix_s: 1_790_000_000,
    };
    let debug_text = format!("{redeem:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains(secret_verifier));

    // 4. `RemoteCustodyWitnessSigner` exact `body.len() == max_body_bytes` boundary (`> -> >=`).
    verify_remote_signer_exact_body_boundary().await?;

    // 5. `TelRegistryWorker::new(1)` & `OAuthGrantWorker::new(1)` in-flight saturation (`< -> <=`).
    verify_tel_worker_one_slot_saturation().await?;
    verify_oauth_worker_one_slot_saturation().await
}

async fn verify_remote_signer_exact_body_boundary() -> TestOutcome {
    let (wit_pair, wit_aid) = infra_pair(KeyAlgorithm::Ed25519, b"exact-limit-wit")?;
    let vk = wit_pair.verifying_key();
    let (current, next) = (controller_key(75)?, controller_key(76)?);
    let icp = inception(
        &current,
        &next,
        WitnessSet {
            witnesses: vec![wit_aid.as_basic_prefix().clone()],
            threshold: 1,
        },
    )?;
    let subject = subject_of(&icp);
    let frame = signed_frame(&icp, &current, &[])?;
    let exact_body_len = Verifier::new(VerificationPolicy::standard())
        .parse_event_frame(frame.shared().clone())?
        .body()
        .len();

    let store_cfg =
        StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let app: KelOnlyApp = within(App::new().store(store_cfg).actor(KelEntity).start()).await??;
    let proof_exact = commit_kel_proof(&app, &wit_aid, &subject, &frame).await?;
    let proof_over = commit_kel_proof(&app, &wit_aid, &subject, &frame).await?;
    assert_exact_and_over_remote_signer(
        wit_pair,
        &wit_aid,
        vk,
        exact_body_len,
        proof_exact,
        proof_over,
    )
    .await?;
    within(app.shutdown()).await??;
    Ok(())
}

async fn assert_exact_and_over_remote_signer(
    wit_pair: SoftwareKeyPair,
    wit_aid: &InfraNodeAid,
    vk: keri_events::VerifyingKey<'static>,
    exact_body_len: usize,
    proof_exact: CommittedKelProof,
    proof_over: CommittedKelProof,
) -> TestOutcome {
    let custody = HonestRawCustody {
        pair: Arc::new(wit_pair),
    };
    let mut exact_signer =
        RemoteCustodyWitnessSigner::new(custody.clone(), vk.clone(), exact_body_len)?;
    assert_eq!(exact_signer.witness(), wit_aid);
    assert_eq!(exact_signer.verifying_key(), &vk);
    assert_eq!(exact_signer.max_body_bytes(), exact_body_len);
    assert_ne!(DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, exact_body_len);

    // Exact `body.len() == max_body_bytes` MUST succeed!
    let exact_out = within(<RemoteCustodyWitnessSigner<_> as Service<_, _>>::run(
        exact_signer.prepare(),
        SignWitnessReceipt { proof: proof_exact },
    ))
    .await?;
    assert!(matches!(exact_out, Outcome::Completed(_)));

    // `max_body_bytes = exact_body_len - 1` MUST fail with `PayloadTooLarge`!
    let mut under_signer = RemoteCustodyWitnessSigner::new(custody, vk, exact_body_len - 1)?;
    let over_out = within(<RemoteCustodyWitnessSigner<_> as Service<_, _>>::run(
        under_signer.prepare(),
        SignWitnessReceipt { proof: proof_over },
    ))
    .await?;
    assert!(matches!(
        over_out,
        Outcome::Rejected {
            reason: WitnessSigningRefusal::PayloadTooLarge { body_bytes, max_body_bytes },
            ..
        } if body_bytes == exact_body_len && max_body_bytes == exact_body_len - 1
    ));
    Ok(())
}

async fn verify_tel_worker_one_slot_saturation() -> TestOutcome {
    // `MailboxCapacity::new(1)` rounds up to Bombay's power-of-two floor of 2 slots.
    let min_cap = MailboxCapacity::new(1)?;
    assert_eq!(min_cap.get(), 2);
    let CapabilityHost {
        sender,
        mut requests,
    } = capability_host::<TelRegistryOperation, Infallible>(min_cap);
    let app = within(
        App::new()
            .mailbox_capacity(min_cap)
            .actor(
                TelRegistryWorker::new(min_cap)
                    .stop_on_shutdown()
                    .with_interpreter(move || sender.clone()),
            )
            .start(),
    )
    .await??;
    let worker = app.actor::<StopOnShutdown<TelRegistryWorker>, _>();
    let reg = EventSaid::new(said_from_tag(b"one-slot-tel")?);
    let query = TelStatusQuery {
        registry_said: reg.clone(),
        subject_said: reg,
    };

    let spawn_query = |target: ActorRef<StopOnShutdown<TelRegistryWorker>>, q: TelStatusQuery| {
        tokio::spawn(async move {
            ActorRef::local(&target)
                .call_method(|reply| TelRegistryCommand::QueryStatus { query: q, reply })
                .await
        })
    };
    let first_call = spawn_query(worker.clone(), query.clone());
    let held_zero = within_step("tel_recv_0", requests.recv())
        .await?
        .ok_or("tel worker dropped capability host")?;
    let second_call = spawn_query(worker.clone(), query.clone());
    let held_one = within_step("tel_recv_1", requests.recv())
        .await?
        .ok_or("tel worker dropped capability host")?;
    assert_eq!(held_zero.operation().ticket, TelRegistryTicket::new(0));
    assert_eq!(held_one.operation().ticket, TelRegistryTicket::new(1));

    // At `awaiting.len() == in_flight.get() == 2`, the next concurrent call MUST return `Unavailable`!
    let third = within_step("tel_third_refused", spawn_query(worker, query)).await???;
    assert_eq!(third, Err(TelRegistryRefusal::Unavailable));

    for held in [held_zero, held_one] {
        let ticket = held.operation().ticket;
        held.complete(TelRegistrySettlement {
            ticket,
            outcome: TelRegistryOutcome::StatusRead(Box::new(Err(TelRegistryRefusal::NotFound))),
        })
        .map_err(|_unread| "tel worker dropped settlement")?;
    }
    assert_eq!(
        within_step("tel_first_join", first_call).await???,
        Err(TelRegistryRefusal::NotFound)
    );
    assert_eq!(
        within_step("tel_second_join", second_call).await???,
        Err(TelRegistryRefusal::NotFound)
    );
    within_step("tel_shutdown", app.shutdown()).await??;
    Ok(())
}

async fn verify_oauth_worker_one_slot_saturation() -> TestOutcome {
    let min_cap = MailboxCapacity::new(1)?;
    assert_eq!(min_cap.get(), 2);
    let CapabilityHost {
        sender,
        mut requests,
    } = capability_host::<OAuthGrantOperation, Infallible>(min_cap);
    let app = within(
        App::new()
            .mailbox_capacity(min_cap)
            .actor(
                OAuthGrantWorker::new(min_cap)
                    .stop_on_shutdown()
                    .with_interpreter(move || sender.clone()),
            )
            .start(),
    )
    .await??;
    let worker = app.actor::<StopOnShutdown<OAuthGrantWorker>, _>();
    let req = ConsumeParRpcRequest {
        request_uri: "urn:par:one-slot".to_owned(),
        client_id: "selo-web".to_owned(),
    };

    let spawn_par = |target: ActorRef<StopOnShutdown<OAuthGrantWorker>>,
                     r: ConsumeParRpcRequest| {
        tokio::spawn(async move {
            ActorRef::local(&target)
                .call_method(|reply| OAuthGrantCommand::ConsumePar { request: r, reply })
                .await
        })
    };
    let first_call = spawn_par(worker.clone(), req.clone());
    let held_zero = within_step("oauth_recv_0", requests.recv())
        .await?
        .ok_or("oauth worker dropped capability host")?;
    let second_call = spawn_par(worker.clone(), req.clone());
    let held_one = within_step("oauth_recv_1", requests.recv())
        .await?
        .ok_or("oauth worker dropped capability host")?;

    // At `awaiting.len() == in_flight.get() == 2`, the next concurrent call MUST return `Unavailable`!
    let third = within_step("oauth_third_refused", spawn_par(worker, req)).await???;
    assert_eq!(third, Err(OAuthGrantRpcRefusal::Unavailable));

    for held in [held_zero, held_one] {
        let ticket = held.operation().ticket;
        held.complete(OAuthGrantSettlement {
            ticket,
            outcome: OAuthGrantOutcome::ParConsumed(Err(OAuthGrantRpcRefusal::NotFoundOrExpired)),
        })
        .map_err(|_unread| "oauth worker dropped settlement")?;
    }
    assert_eq!(
        within_step("oauth_first_join", first_call).await???,
        Err(OAuthGrantRpcRefusal::NotFoundOrExpired)
    );
    assert_eq!(
        within_step("oauth_second_join", second_call).await???,
        Err(OAuthGrantRpcRefusal::NotFoundOrExpired)
    );
    within_step("oauth_shutdown", app.shutdown()).await??;
    Ok(())
}
