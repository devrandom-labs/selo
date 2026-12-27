//! Wave `S4-B1` Red-Team security & defect-inversion adversarial suite for `selo-actors`:
//! 1. `H2` & `H4`: `RemoteCustodyWitnessSigner<C>` across `Ed25519N`, `ECDSA256r1N` (low-S pass,
//!    high-S `n - s` fail-closed), and `MlDsa65N` (`2,608`-byte witness `InfraNodeAid`) for placed
//!    (`-B`) and unplaced (`-C`) receipts, corrupted signature / custody fault / `PayloadTooLarge`
//!    refusals, plus `WitnessActor::with_max_signable_body_bytes` pre-commit guard leaving zero
//!    records in `KelEntity`.
//! 2. `H7`, `R5` & `B2`: Dual-TEL (`vcp -> iss -> rev` and `rip -> bup -> upd`) on `InMemoryStore`
//!    with `O(1)` snapshots and outbox `TelRevokedNotice`, per-issuer creation quota saturation,
//!    `vrt` refusal, `>= 65`-event KEL `O(1)` `TelStatusAnswer`, `PendingTail` and live KEL
//!    supersession refusals, monotonic `stream_version` pagination across concurrent issuance, and
//!    idempotent two-aggregate crash repair.
//! 3. `H5`: `OAuthGrantIngress` pinned gateway authorization, Hub-stamped wall-clock TTL expiry,
//!    idempotent `redemption_id` single-winner auth-code burn, and `OAuthGrantSweepActor`.
//! 4. `H6`, `B3` & `RegistrarCutNotice`: `DeviceMailboxActor::enqueue_external` gateway & owner-slice
//!    barriers, two-ciphertext `exn` replay rejection across `ack_up_to`, cold witnessed vs 0-witness
//!    `inline_sender_kel` rules, freshness window enforcement, allowlisted-sender refusal to fall
//!    back to pre-rotation `inline_sender_kel`, and `RegistrarBackend::with_cut_announcer`.

mod directory_fixtures;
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{
    AggregateHosting, BackendSnapshots, ConfiguredStore, Decision, Entities, StoreConfig,
};
use bombay::ports::identity::{
    CallContext, CallerSession, OperationPermission, PrincipalAid, ProtocolName, RuntimeSessionId,
};
use bombay::ports::outbox::{
    OutboxDispatch, OutboxTransportPort, OwnedOutboxRoute, PublicationConfirmation,
    PublicationOutcome,
};
use bombay::prelude::{ActorExt as _, AppLifecycle, MethodCalls as _, StopOnShutdown};
use bombay::{
    ActorRef, App, HostedAggregate, MailboxCapacity, RunningApp, VirtualActorPolicy, VirtualActors,
    VirtualActorsSpec,
};
use bytes::Bytes;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::{Labeler, Noncer, Number};
use cesr::crypto::{Secp256r1, SignatureError, VerificationError, digest};
use cesr_stream::group::{
    BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple, BoundStateSextuples,
    ControllerIdxSigs,
};
use directory_fixtures::{ADD, CUT, KeptDirectory, RootController};
use kel_fixtures::{
    WitnessKey, WitnessSet, controller_key, digest_seal, inception, interaction, signed_frame,
    subject_of, witness_key, witness_pair,
};
use keri::KeyStateSnapshot;
use keri_codec::{
    BlidCommitment as _, Deserialize as _, Exn, InceptionBuilder, RegistryRotationBuilder,
    Serialize as _, SerializedEvent,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BasicPrefix, BlidAttributeBlock, ConfigTrait, Identifier, KeyStateBinding, Said, Seal,
    SigningThreshold, TelEvent, TransactionDisclosure, TransactionState,
};
use mnesis::Version;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use mnesis_store::state::{Hydrated, SnapshotStore};
use selo_actors::{
    AnnounceRegistrarCut, AnnounceWake, BadaDirectoryEntity, ClockFault, CommitCredentialFrame,
    CommitKelEvent, CommittedKelProof, CredentialStatusEntity,
    DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, DeviceMailboxActor, DirectoryEntryLimit, EscrowLimits,
    ExnExternalSenderVerifier, FailSafeOwnershipResolver,
    GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES, HandleEntity, InMemoryEscrowStore,
    InMemoryEscrowTable, InMemoryOAuthGrantStore, InMemoryOAuthGrantTable, InMemoryReceiptStore,
    InMemoryReceiptTable, InMemoryRelayQueue, InMemoryRelayTable, InceptTelRegistry,
    IndexCredentialFrame, IssuerTelQuotaEntity, KelCborCodec, KelCommitGate, KelCommitUncertainty,
    KelEntity, KelEventLimit, MailboxBackend, MailboxOwnerRefusal, MailboxQuotaPolicy,
    MailboxWorker, OAuthGrantBackend, OAuthGrantIngress, OAuthGrantLimits, OAuthGrantSweepActor,
    OAuthGrantSweepCounters, OAuthGrantWorker, ReadTrustedSenders, RecordDeviceWithdrawal,
    RegistrarBackend, RegistrarIngress, RegistrarWorker, RemoteCustodyWitnessSigner,
    ResolveControllerKeyState, ResolveDeviceController, ResolveIssuerVerifiedKel,
    ResolveSenderVerifiedKel, ResolvedControllerState, ResolvedIssuerKel, ResolvedSenderKel,
    SignEventBody, SignWitnessReceipt, SignedWitnessReceipt, SigningFault, SoftwareWitnessSigner,
    StoreFault, StoreInstant, TEL_CREDENTIAL_STREAM_FAMILY, TEL_QUOTA_STREAM_FAMILY,
    TEL_REGISTRY_STREAM_FAMILY, TEL_REVOKED_OUTBOX_ROUTE, TelCredentialAggregateId,
    TelRegistryAggregateId, TelRegistryBackend, TelRegistryEntity, TelRegistryIngress,
    TelRegistryState, TelRegistryWorker, WithdrawalEnforcement, WitnessActor,
    WitnessAdmissionPolicy, WitnessCommitTerms, WitnessIngress, WitnessReceipting,
    WitnessSigningRefusal, WitnessTailStatus,
};
use selo_bombay::{
    BadaRevisionReceipt, ConsumeParRpcRequest, DEVICE_DIRECTORY_ROLE, DeviceDirectoryPublication,
    EnqueueDisposition, ExternalMailboxEnqueue, ExternalSenderProof, FrameBatch,
    IssueAuthCodeRpcRequest, MAX_FRAME_BATCH_ITEMS, MailboxCursor, MailboxEnqueue, MailboxFetch,
    MailboxFetchLimit, MailboxSeq, OAuthGrantRpcRefusal, RedeemAuthCodeRpcRequest,
    RegistrarCutNotice, RelayAckReceipt, RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal,
    StageParRpcRequest, TRUSTED_MAILBOX_SENDER_ROLE, TelCesrRangeQuery, TelCommittedRecord,
    TelFrameSubmission, TelIlk, TelRangeCompleteness, TelRangeLimit, TelRegistryRefusal,
    TelRevokedNotice, TelStatusAnswer, TelStatusQuery, TelStreamCursor, WitnessAck, WitnessRefusal,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindableTelBatchItem,
    BlindedStateUpdateBuilder, BoundStateUpdateBuilder, CesrFrame, CommandSaid, ControllerAid,
    ControllerLedger, CustodyError, DeviceNodeAid, EnvelopeSaid, EventSaid,
    HIGH_ASSURANCE_MAX_FRAME_BYTES, InceptionConfig, InfraNodeAid, IssueBuilder, KeyAlgorithm,
    KeyTransferability, RegistryInceptionBuilder, RevokeBuilder, SecretSeed, SenderAid, SequenceNo,
    Signer, SoftwareCustody, SoftwareKeyPair, StagedV1TelEvent, incept, pq_pre_rotation_commitment,
    stage_blindable_tel_batch, stage_v1_tel_event,
};
use selo_store_conformance::{device, mailbox_envelope_from};
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, SELO_ORGANIZATION_SCHEMA_SAID, VerificationPolicy, VerifiedKel,
    VerifiedReceipt, Verifier,
};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Barrier, Notify};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;
type StopHandleFn = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = TestOutcome>>>>;

type KelOnlyApp = RunningApp<
    (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

const DT_TEL_ISS: &str = "2026-04-01T10:03:00.000000+00:00";
const DT_TEL_REV: &str = "2026-04-02T12:00:00.000000+00:00";
const ORG_ATTRS_JSON: &str = "{\"display_name\":\"Selo Lab\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"selo-lab\",\"primary_domain\":\"selo.example\"}";

/// `2026-10-01T00:05:00.000000+00:00` in Unix milliseconds (`1_790_813_100` seconds).
const RELAY_CLOCK_UNIX_MS: u64 = 1_790_813_100_000;
const DT_EXN_FRESH: &str = "2026-10-01T00:05:00.000000+00:00";
const DT_EXN_STALE: &str = "2026-09-30T23:59:59.000000+00:00";
const DT_EXN_FUTURE: &str = "2026-10-01T00:06:01.000000+00:00";

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_WRONG_VERIFIER: &str = "aBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

const ENVELOPE_SLICE_BYTES: u32 = 60_000;

const TIGHT_EXTERNAL_POLICY: MailboxQuotaPolicy = MailboxQuotaPolicy {
    owner_reserved_bytes: ENVELOPE_SLICE_BYTES,
    trusted_reserved_bytes: ENVELOPE_SLICE_BYTES,
    trusted_per_sender_cap_bytes: ENVELOPE_SLICE_BYTES,
    open_external_bytes: ENVELOPE_SLICE_BYTES,
    open_per_sender_cap_bytes: ENVELOPE_SLICE_BYTES,
};

/// NIST P-256 subgroup order `n` (big-endian) for computing malleable high-S `n - s` twins.
const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

static OAUTH_HUB_CLOCK_MS: AtomicU64 = AtomicU64::new(1_790_812_800_000);

fn oauth_hub_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(OAUTH_HUB_CLOCK_MS.load(Ordering::Acquire)))
}

fn fixed_relay_clock() -> Result<StoreInstant, ClockFault> {
    StoreInstant::at(UNIX_EPOCH + Duration::from_millis(RELAY_CLOCK_UNIX_MS))
}

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), Box::pin(work)).await?)
}

async fn settle_service<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Result<Outcome<Operation, Uncertainty>, Box<dyn Error>>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    within(Backend::run(backend.prepare(), operation)).await
}

fn seed_from_tag(domain: &[u8], index: u8) -> Result<SecretSeed, CustodyError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[index]);
    let mut raw = *hasher.finalize().as_bytes();
    SecretSeed::from_bytes(&mut raw)
}

fn infra_witness_pair(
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
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("s4b-red-test"))
        .map_err(|err| format!("runtime session id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
}

// ============================================================================
// 1. `H2` & `H4`: `RemoteCustodyWitnessSigner<C>` + Pre-Commit `WitnessActor`
// ============================================================================

#[derive(Clone, Copy)]
enum RemoteSigningMode {
    Honest,
    FlippedP256HighS,
    CorruptedByte,
    TruncatedBytes,
    CustodyFailure,
}

#[derive(Clone)]
struct ScriptedRemoteCustody {
    pair: Arc<SoftwareKeyPair>,
    mode: RemoteSigningMode,
    calls: Arc<AtomicUsize>,
}

impl ScriptedRemoteCustody {
    fn new(pair: SoftwareKeyPair, mode: RemoteSigningMode) -> Self {
        Self {
            pair: Arc::new(pair),
            mode,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl Service<SignEventBody, Infallible> for ScriptedRemoteCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        custody: Self,
        operation: SignEventBody,
    ) -> impl Future<Output = Outcome<SignEventBody, Infallible>> + Send + 'static {
        custody.calls.fetch_add(1, Ordering::AcqRel);
        let outcome = match custody.sign_raw(&operation.body) {
            Ok(raw) => Outcome::Completed(raw),
            Err(reason) => Outcome::Rejected { operation, reason },
        };
        ready(outcome)
    }
}

impl ScriptedRemoteCustody {
    fn sign_raw(&self, body: &[u8]) -> Result<Vec<u8>, WitnessSigningRefusal> {
        if matches!(self.mode, RemoteSigningMode::CustodyFailure) {
            return Err(WitnessSigningRefusal::Custody(SigningFault::new(
                CustodyError::ActiveKeyUnavailable,
            )));
        }
        let cigar = self
            .pair
            .sign_unindexed(body)
            .map_err(|err| WitnessSigningRefusal::Custody(SigningFault::new(err)))?;
        let mut raw = cigar.raw().to_vec();
        match self.mode {
            RemoteSigningMode::Honest => Ok(raw),
            RemoteSigningMode::FlippedP256HighS => Ok(flip_p256_low_s_to_high_s(&raw).to_vec()),
            RemoteSigningMode::CorruptedByte => {
                if let Some(byte) = raw.last_mut() {
                    *byte ^= 0x01;
                }
                Ok(raw)
            }
            RemoteSigningMode::TruncatedBytes => {
                raw.truncate(16);
                Ok(raw)
            }
            RemoteSigningMode::CustodyFailure => Err(WitnessSigningRefusal::Custody(
                SigningFault::new(CustodyError::ActiveKeyUnavailable),
            )),
        }
    }
}

/// Subtract `s = low_s_raw[32..64]` from NIST P-256 order `n`, yielding `(r, n - s)`.
fn flip_p256_low_s_to_high_s(low_s_raw: &[u8]) -> [u8; 64] {
    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&low_s_raw[..32]);
    let mut borrow = 0_u16;
    for idx in (0..32).rev() {
        let lhs = u16::from(P256_ORDER_N[idx]);
        let rhs = u16::from(low_s_raw[32 + idx]) + borrow;
        if lhs >= rhs {
            out[32 + idx] = u8::try_from(lhs - rhs).unwrap_or(0);
            borrow = 0;
        } else {
            out[32 + idx] = u8::try_from((lhs + 256) - rhs).unwrap_or(0);
            borrow = 1;
        }
    }
    out
}

async fn start_kel_only_app() -> Result<KelOnlyApp, Box<dyn Error>> {
    let config = StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    Ok(within(App::new().store(config).actor(KelEntity).start()).await??)
}

async fn commit_for_witness(
    app: &KelOnlyApp,
    witness: &InfraNodeAid,
    admission: WitnessAdmissionPolicy,
    subject: &ControllerAid,
    frame: &CesrFrame,
) -> Result<CommittedKelProof, Box<dyn Error>> {
    let mut gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.clone(),
            admission,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    );
    let outcome: Outcome<CommitKelEvent, KelCommitUncertainty> = settle_service(
        &mut gate,
        CommitKelEvent {
            subject: subject.clone(),
            frame: frame.clone(),
        },
    )
    .await?;
    match outcome {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => Err(format!("commit refused: {reason:?}").into()),
        Outcome::Uncertain { reason, .. } => Err(format!("commit uncertain: {reason:?}").into()),
    }
}

fn receipt_signature_group(receipt: &CesrFrame) -> Result<&str, Box<dyn Error>> {
    let wire = receipt.as_bytes();
    let body_end = wire
        .iter()
        .position(|byte| *byte == b'}')
        .ok_or("receipt missing closing brace")?;
    let start = body_end
        .checked_add(5)
        .ok_or("receipt body offset overflow")?;
    let end = start
        .checked_add(4)
        .ok_or("receipt counter offset overflow")?;
    let slice = wire
        .get(start..end)
        .ok_or("receipt missing signature group")?;
    Ok(std::str::from_utf8(slice)?)
}

fn verify_detached_against_inception(
    receipted_icp: &CesrFrame,
    receipt: &CesrFrame,
) -> Result<VerifiedReceipt, Box<dyn Error>> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let log = verifier.verify_kel_stream(receipted_icp.as_bytes())?;
    let icp_event = log.event_at(0).ok_or("missing sn=0 event")?;
    Ok(verifier.verify_detached_receipt(icp_event, receipt.as_bytes())?)
}

struct AlgorithmReceiptFixture {
    subject: ControllerAid,
    first_seen: CesrFrame,
    receipted: CesrFrame,
    witness_prefix: BasicPrefix<'static>,
    witness_aid: InfraNodeAid,
    witness_pair: SoftwareKeyPair,
}

fn build_algorithm_fixture(
    algorithm: KeyAlgorithm,
    tag: &[u8],
) -> Result<AlgorithmReceiptFixture, Box<dyn Error>> {
    let ed_anchor = witness_key(40)?;
    let (witness_pair, witness_aid) = infra_witness_pair(algorithm, tag)?;
    let witness_prefix = witness_aid.as_basic_prefix().clone();
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witnesses = WitnessSet {
        witnesses: vec![ed_anchor.prefix(), witness_prefix.clone()],
        threshold: 1,
    };
    let icp = inception(&current, &next, witnesses)?;
    Ok(AlgorithmReceiptFixture {
        subject: subject_of(&icp),
        first_seen: signed_frame(&icp, &current, &[])?,
        receipted: signed_frame(&icp, &current, &[ed_anchor.receipt(&icp, 0)?])?,
        witness_prefix,
        witness_aid,
        witness_pair,
    })
}

async fn expect_signed_receipt(
    signer: &mut RemoteCustodyWitnessSigner<ScriptedRemoteCustody>,
    proof: CommittedKelProof,
) -> Result<SignedWitnessReceipt, Box<dyn Error>> {
    match settle_service(signer, SignWitnessReceipt { proof }).await? {
        Outcome::Completed(completed_receipt) => Ok(completed_receipt),
        Outcome::Rejected { reason, .. } => Err(format!("expected receipt, got {reason:?}").into()),
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

async fn expect_signing_refusal(
    signer: &mut RemoteCustodyWitnessSigner<ScriptedRemoteCustody>,
    proof: CommittedKelProof,
) -> Result<WitnessSigningRefusal, Box<dyn Error>> {
    match settle_service(signer, SignWitnessReceipt { proof }).await? {
        Outcome::Rejected { reason, .. } => Ok(reason),
        Outcome::Completed(completed_receipt) => {
            Err(format!("expected refusal, got receipt {completed_receipt:?}").into())
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

async fn verify_remote_algorithm_placed_and_unplaced(
    app: &KelOnlyApp,
    algorithm: KeyAlgorithm,
    max_body_bytes: usize,
    tag: &[u8],
) -> Result<InfraNodeAid, Box<dyn Error>> {
    let fixture = build_algorithm_fixture(algorithm, tag)?;
    let vk = fixture.witness_pair.verifying_key();
    let custody = ScriptedRemoteCustody::new(fixture.witness_pair, RemoteSigningMode::Honest);
    let mut signer = RemoteCustodyWitnessSigner::new(custody.clone(), vk, max_body_bytes)?;
    assert_eq!(signer.witness(), &fixture.witness_aid);
    assert_eq!(signer.max_body_bytes(), max_body_bytes);

    let placed_proof = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    assert_eq!(placed_proof.witness_index(), Some(1));
    let placed = expect_signed_receipt(&mut signer, placed_proof).await?;
    assert_eq!(receipt_signature_group(&placed.receipt)?, "-BAB");
    let verified_placed = verify_detached_against_inception(&fixture.receipted, &placed.receipt)?;
    assert_eq!(
        verified_placed.witness_aids(),
        std::slice::from_ref(&fixture.witness_prefix)
    );

    let (outsider_pair, outsider_aid) =
        infra_witness_pair(algorithm, &[tag, b"-outsider"].concat())?;
    let outsider_prefix = outsider_aid.as_basic_prefix().clone();
    let outsider_vk = outsider_pair.verifying_key();
    let outsider_custody = ScriptedRemoteCustody::new(outsider_pair, RemoteSigningMode::Honest);
    let mut outsider_signer =
        RemoteCustodyWitnessSigner::new(outsider_custody, outsider_vk, max_body_bytes)?;
    let unplaced_proof = commit_for_witness(
        app,
        &outsider_aid,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
        &fixture.subject,
        &fixture.receipted,
    )
    .await?;
    assert_eq!(unplaced_proof.witness_index(), None);
    let unplaced = expect_signed_receipt(&mut outsider_signer, unplaced_proof).await?;
    assert_eq!(receipt_signature_group(&unplaced.receipt)?, "-CAB");
    let verified_unplaced =
        verify_detached_against_inception(&fixture.receipted, &unplaced.receipt)?;
    assert_eq!(verified_unplaced.non_witness_endorsers(), [outsider_prefix]);
    Ok(fixture.witness_aid)
}

#[tokio::test]
async fn remote_custody_witness_signer_signs_placed_and_unplaced_across_ed25519_p256_and_mldsa65()
-> TestOutcome {
    let app = start_kel_only_app().await?;
    let _ed_aid = Box::pin(verify_remote_algorithm_placed_and_unplaced(
        &app,
        KeyAlgorithm::Ed25519,
        DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
        b"remote-ed25519",
    ))
    .await?;
    let _p256_aid = Box::pin(verify_remote_algorithm_placed_and_unplaced(
        &app,
        KeyAlgorithm::Secp256r1,
        DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
        b"remote-p256",
    ))
    .await?;
    let mldsa_aid = Box::pin(verify_remote_algorithm_placed_and_unplaced(
        &app,
        KeyAlgorithm::MlDsa65,
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
        b"remote-mldsa65",
    ))
    .await?;
    assert_eq!(mldsa_aid.to_qb64().len(), 2_608);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn remote_custody_witness_signer_rejects_p256_high_s_corrupted_bytes_fault_and_oversize()
-> TestOutcome {
    let app = start_kel_only_app().await?;
    Box::pin(verify_p256_high_s_rejected_fail_closed(&app)).await?;
    Box::pin(verify_corrupted_fault_and_oversize_refusals(&app)).await?;
    within(app.shutdown()).await??;
    Ok(())
}

async fn verify_p256_high_s_rejected_fail_closed(app: &KelOnlyApp) -> TestOutcome {
    let fixture = build_algorithm_fixture(KeyAlgorithm::Secp256r1, b"p256-high-s")?;
    let sample_low = fixture.witness_pair.sign_unindexed(b"p256-low-s-probe")?;
    let flipped = flip_p256_low_s_to_high_s(sample_low.raw());
    assert_ne!(&flipped[..], sample_low.raw());
    let normalized = Secp256r1::normalize_signature_low_s(&flipped)?;
    assert_eq!(&normalized[..], sample_low.raw());

    let vk = fixture.witness_pair.verifying_key();
    let custody =
        ScriptedRemoteCustody::new(fixture.witness_pair, RemoteSigningMode::FlippedP256HighS);
    let mut signer =
        RemoteCustodyWitnessSigner::new(custody, vk, DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES)?;

    let placed_proof = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let placed_refusal = expect_signing_refusal(&mut signer, placed_proof).await?;
    assert!(matches!(
        placed_refusal,
        WitnessSigningRefusal::UnverifiedSignature(VerificationError::Signature(
            SignatureError::HighS
        ))
    ));

    let (outsider_pair, outsider_aid) =
        infra_witness_pair(KeyAlgorithm::Secp256r1, b"p256-high-s-outsider")?;
    let outsider_vk = outsider_pair.verifying_key();
    let mut outsider_signer = RemoteCustodyWitnessSigner::new(
        ScriptedRemoteCustody::new(outsider_pair, RemoteSigningMode::FlippedP256HighS),
        outsider_vk,
        DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
    )?;
    let unplaced_proof = commit_for_witness(
        app,
        &outsider_aid,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
        &fixture.subject,
        &fixture.receipted,
    )
    .await?;
    let unplaced_refusal = expect_signing_refusal(&mut outsider_signer, unplaced_proof).await?;
    assert!(matches!(
        unplaced_refusal,
        WitnessSigningRefusal::UnverifiedSignature(VerificationError::Signature(
            SignatureError::HighS
        ))
    ));
    Ok(())
}

async fn verify_corrupted_fault_and_oversize_refusals(app: &KelOnlyApp) -> TestOutcome {
    let fixture = build_algorithm_fixture(KeyAlgorithm::MlDsa65, b"mldsa-faults")?;
    let proof = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let vk = fixture.witness_pair.verifying_key();

    let (corrupt_pair, _) = infra_witness_pair(KeyAlgorithm::MlDsa65, b"mldsa-faults")?;
    let mut corrupt_signer = RemoteCustodyWitnessSigner::new(
        ScriptedRemoteCustody::new(corrupt_pair, RemoteSigningMode::CorruptedByte),
        vk.clone(),
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
    )?;
    let corrupt_refusal = expect_signing_refusal(&mut corrupt_signer, proof).await?;
    assert!(matches!(
        corrupt_refusal,
        WitnessSigningRefusal::UnverifiedSignature(_)
    ));

    let proof_two = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let (trunc_pair, _) = infra_witness_pair(KeyAlgorithm::MlDsa65, b"mldsa-faults")?;
    let mut trunc_signer = RemoteCustodyWitnessSigner::new(
        ScriptedRemoteCustody::new(trunc_pair, RemoteSigningMode::TruncatedBytes),
        vk.clone(),
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
    )?;
    let trunc_refusal = expect_signing_refusal(&mut trunc_signer, proof_two).await?;
    assert!(matches!(
        trunc_refusal,
        WitnessSigningRefusal::UnverifiedSignature(VerificationError::Signature(
            SignatureError::InvalidSignatureLength {
                expected: 3_309,
                actual: 16,
            }
        ))
    ));

    Box::pin(verify_custody_failure_and_payload_limit(app, &fixture, vk)).await
}

async fn verify_custody_failure_and_payload_limit(
    app: &KelOnlyApp,
    fixture: &AlgorithmReceiptFixture,
    vk: keri_events::VerifyingKey<'static>,
) -> TestOutcome {
    let proof_fault = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let (fault_pair, _) = infra_witness_pair(KeyAlgorithm::MlDsa65, b"mldsa-faults")?;
    let mut fault_signer = RemoteCustodyWitnessSigner::new(
        ScriptedRemoteCustody::new(fault_pair, RemoteSigningMode::CustodyFailure),
        vk.clone(),
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
    )?;
    let fault_refusal = expect_signing_refusal(&mut fault_signer, proof_fault).await?;
    assert!(matches!(fault_refusal, WitnessSigningRefusal::Custody(_)));

    let proof_large = commit_for_witness(
        app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let (honest_pair, _) = infra_witness_pair(KeyAlgorithm::MlDsa65, b"mldsa-faults")?;
    let counted_custody = ScriptedRemoteCustody::new(honest_pair, RemoteSigningMode::Honest);
    let mut tiny_signer = RemoteCustodyWitnessSigner::new(counted_custody.clone(), vk, 64)?;
    let large_refusal = expect_signing_refusal(&mut tiny_signer, proof_large).await?;
    assert!(matches!(
        large_refusal,
        WitnessSigningRefusal::PayloadTooLarge {
            body_bytes,
            max_body_bytes: 64,
        } if body_bytes > 64
    ));
    assert_eq!(counted_custody.call_count(), 0);
    Ok(())
}

fn build_oversized_ixn_frame(
    icp: &SerializedEvent,
    subject: &ControllerAid,
    signer: &kel_fixtures::ControllerKey,
    seal_count: usize,
) -> Result<CesrFrame, Box<dyn Error>> {
    let mut seals = Vec::with_capacity(seal_count);
    for idx in 0..seal_count {
        seals.push(digest_seal(&idx.to_le_bytes())?);
    }
    let ixn = interaction(icp, subject, 1, seals)?;
    signed_frame(&ixn, signer, &[])
}

struct RunningWitnessApp {
    ingress: ActorRef<WitnessIngress>,
    logs: Entities<KelEntity, InMemoryStore, KelCborCodec>,
    custody: ScriptedRemoteCustody,
    witness_prefix: BasicPrefix<'static>,
    stop: StopHandleFn,
}

impl RunningWitnessApp {
    async fn start(
        witness_tag: &[u8],
        max_signable_body_bytes: usize,
    ) -> Result<Self, Box<dyn Error>> {
        let (witness_pair, witness_aid) = infra_witness_pair(KeyAlgorithm::MlDsa65, witness_tag)?;
        let witness_prefix = witness_aid.as_basic_prefix().clone();
        let vk = witness_pair.verifying_key();
        let custody = ScriptedRemoteCustody::new(witness_pair, RemoteSigningMode::Honest);
        let signer = RemoteCustodyWitnessSigner::new(custody.clone(), vk, max_signable_body_bytes)?;

        let limits = EscrowLimits {
            per_controller: NonZeroU32::new(4).ok_or("non-zero quota")?,
            total: NonZeroU32::new(16).ok_or("non-zero total")?,
            time_to_live: Duration::from_secs(60),
        };
        let tables = within(
            App::new()
                .actor(InMemoryReceiptTable::default().stop_on_shutdown())
                .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
                .start(),
        )
        .await??;
        let receipts = InMemoryReceiptStore::new(
            tables
                .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
                .ok_or("missing receipt endpoint")?,
        );
        let escrow = InMemoryEscrowStore::new(
            tables
                .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
                .ok_or("missing escrow endpoint")?,
        );
        let terms = WitnessCommitTerms {
            witness: witness_aid,
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        };
        let capacity = MailboxCapacity::new(8)?;
        let store_cfg =
            StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .store(store_cfg)
                .actor(KelEntity)
                .actor_with(move |ctx| {
                    let pipeline = WitnessReceipting {
                        gate: KelCommitGate::new(ctx.entities::<KelEntity, _>(), terms),
                        signer,
                        receipts,
                        escrow,
                    };
                    WitnessActor::new(capacity)
                        .with_max_signable_body_bytes(max_signable_body_bytes)
                        .stop_on_shutdown()
                        .with_interpreter(move || pipeline.clone())
                })
                .actor_with(|ctx| {
                    WitnessIngress::new(
                        ctx.actor::<StopOnShutdown<WitnessActor>, _>(),
                        fixed_relay_clock,
                    )
                })
                .start(),
        )
        .await??;

        Ok(Self {
            ingress: app.actor::<WitnessIngress, _>(),
            logs: app.entities::<KelEntity, _>(),
            custody,
            witness_prefix,
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(tables.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

#[tokio::test]
async fn h4_pre_commit_witness_actor_max_signable_body_bytes_writes_zero_kel_events() -> TestOutcome
{
    let witness =
        RunningWitnessApp::start(b"h4-mldsa65", GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES).await?;
    assert_oversized_ixn_leaves_kel_untouched(
        &witness.ingress,
        &witness.logs,
        &witness.custody,
        witness.witness_prefix.clone(),
    )
    .await?;
    witness.shutdown().await
}

async fn assert_oversized_ixn_leaves_kel_untouched(
    ingress: &ActorRef<WitnessIngress>,
    logs: &Entities<KelEntity, InMemoryStore, KelCborCodec>,
    custody: &ScriptedRemoteCustody,
    witness_prefix: BasicPrefix<'static>,
) -> TestOutcome {
    let (current, next) = (controller_key(11)?, controller_key(12)?);
    let witnesses = WitnessSet {
        witnesses: vec![witness_prefix],
        threshold: 1,
    };
    let icp = inception(&current, &next, witnesses)?;
    let subject = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &current, &[])?;

    let icp_ack = within(ingress.submit(icp_frame)).await??;
    assert!(matches!(icp_ack, Ok(WitnessAck::Receipted { .. })));
    assert_eq!(within(logs.get(subject.clone()).state()).await??.len(), 1);
    let calls_after_icp = custody.call_count();

    // 1,350 Blake3-256 digest seals yields ~73 KiB body: > 64 KiB ML-DSA-65 limit, <= 128 KiB wire limit.
    let oversized_ixn = build_oversized_ixn_frame(&icp, &subject, &current, 1_350)?;
    assert!(oversized_ixn.as_bytes().len() > GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES);
    assert!(oversized_ixn.as_bytes().len() <= HIGH_ASSURANCE_MAX_FRAME_BYTES);

    let refused = within(ingress.submit(oversized_ixn)).await??;
    assert_eq!(refused, Err(WitnessRefusal::InvalidEvent));

    // H4 Defect-Inversion: KelEntity MUST still contain ONLY sn=0 (`len() == 1`), zero sn=1 write!
    let log_after = within(logs.get(subject).state()).await??;
    assert_eq!(log_after.len(), 1);
    assert_eq!(custody.call_count(), calls_after_icp);
    Ok(())
}

// ============================================================================
// 2. `H7`, `R5` & `B2`: Dual-TEL `TelRegistryIngress`, Outbox & Crash Repair
// ============================================================================

struct IssuerControllerFixture {
    aid: ControllerAid,
    custody: SoftwareCustody,
    ledger: ControllerLedger,
    kel_stream: Vec<u8>,
    kel: VerifiedKel,
}

impl IssuerControllerFixture {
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

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordedOutboxNotice {
    destination: String,
    notice: TelRevokedNotice,
}

#[derive(Default)]
struct TelOutboxCapture {
    notices: Vec<RecordedOutboxNotice>,
}

#[bombay::actor]
impl TelOutboxCapture {
    fn record(&mut self, item: RecordedOutboxNotice) {
        self.notices.push(item);
    }

    fn notices(&self) -> Vec<RecordedOutboxNotice> {
        self.notices.clone()
    }
}

#[derive(Clone)]
struct TelOutboxRecorder {
    capture: ActorRef<TelOutboxCapture>,
    woken: Arc<Notify>,
}

impl OutboxTransportPort for TelOutboxRecorder {
    type Error = StoreFault;

    async fn publish(&self, dispatch: &OutboxDispatch) -> Result<PublicationOutcome, Self::Error> {
        let OwnedOutboxRoute::External { destination, .. } = dispatch.intent().route() else {
            return Err(StoreFault::new(io::Error::other(
                "expected external outbox route",
            )));
        };
        let route_text = std::str::from_utf8(destination)
            .map_err(|err| StoreFault::new(io::Error::other(err)))?
            .to_owned();
        let notice: TelRevokedNotice = ciborium::de::from_reader(dispatch.intent().payload())
            .map_err(|err| StoreFault::new(io::Error::other(err)))?;
        self.capture
            .record(RecordedOutboxNotice {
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
struct IssuerKelCatalog {
    kels: BTreeMap<ControllerAid, ResolvedIssuerKel>,
}

#[bombay::actor]
impl IssuerKelCatalog {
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
struct LiveIssuerKelLookup {
    catalog: ActorRef<IssuerKelCatalog>,
    fault: Arc<AtomicBool>,
}

impl Service<ResolveIssuerVerifiedKel, StoreFault> for LiveIssuerKelLookup {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        lookup: Self,
        operation: ResolveIssuerVerifiedKel,
    ) -> Outcome<ResolveIssuerVerifiedKel, StoreFault> {
        if lookup.fault.load(Ordering::Acquire) {
            return Outcome::Rejected {
                operation,
                reason: StoreFault::new(io::Error::other("simulated KEL lookup store fault")),
            };
        }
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
    kels: ActorRef<IssuerKelCatalog>,
    kel_lookup_fault: Arc<AtomicBool>,
    outbox: ActorRef<TelOutboxCapture>,
    outbox_notify: Arc<Notify>,
    credentials: Entities<CredentialStatusEntity, InMemoryStore, KelCborCodec>,
    stop: StopHandleFn,
}

impl RunningTelHub {
    async fn start(max_registries: u32) -> Result<Self, Box<dyn Error>> {
        let outbox_notify = Arc::new(Notify::new());
        let kel_lookup_fault = Arc::new(AtomicBool::new(false));
        let fault_for_worker = Arc::clone(&kel_lookup_fault);
        let capture_app = within(App::new().actor(TelOutboxCapture::default()).start()).await??;
        let outbox = capture_app.actor::<TelOutboxCapture, _>();
        let recorder = TelOutboxRecorder {
            capture: outbox.clone(),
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
                .actor(IssuerKelCatalog::default())
                .actor_with(move |ctx| {
                    let backend = TelRegistryBackend {
                        quotas: ctx.entities::<IssuerTelQuotaEntity, _>(),
                        credentials: ctx.entities::<CredentialStatusEntity, _>(),
                        registries: ctx.entities::<TelRegistryEntity, _>(),
                        events,
                        key_states: LiveIssuerKelLookup {
                            catalog: ctx.actor::<IssuerKelCatalog, _>(),
                            fault: fault_for_worker,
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
            kels: app.actor::<IssuerKelCatalog, _>(),
            kel_lookup_fault,
            outbox,
            outbox_notify,
            credentials: app.entities::<CredentialStatusEntity, _>(),
            stop: Box::new(move || {
                Box::pin(async move {
                    within(app.shutdown()).await??;
                    within(capture_app.shutdown()).await??;
                    Ok(())
                })
            }),
        })
    }

    fn set_kel_lookup_fault(&self, faulted: bool) {
        self.kel_lookup_fault.store(faulted, Ordering::Release);
    }

    async fn publish_issuer_kel(
        &self,
        issuer: &IssuerControllerFixture,
        tail: WitnessTailStatus,
    ) -> TestOutcome {
        within(
            self.kels
                .put(issuer.aid.clone(), Box::new(issuer.kel.clone()), tail),
        )
        .await??;
        Ok(())
    }

    async fn wait_for_outbox_count(
        &self,
        expected: usize,
    ) -> Result<Vec<RecordedOutboxNotice>, Box<dyn Error>> {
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

fn stage_v1_vcp(
    issuer: &mut IssuerControllerFixture,
    nonce_tag: &[u8],
) -> Result<(EventSaid, TelFrameSubmission, StagedV1TelEvent), Box<dyn Error>> {
    let vcp_ser = RegistryInceptionBuilder::new(issuer.identifier(), salt128_from(nonce_tag)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let reg_said = EventSaid::new(vcp_ser.said().clone());
    let tel = TelEvent::deserialize(vcp_ser.as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)?;
    let staged = stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &tel)?;
    issuer.append_interaction(&staged.anchored_interaction.interaction_frame)?;
    let submission = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: staged.anchored_interaction.sn,
        tel_frame: staged.tel_frame.clone(),
    };
    Ok((reg_said, submission, staged))
}

struct StagedV1CredentialPair {
    credential_said: EventSaid,
    iss_said: EventSaid,
    iss_submission: TelFrameSubmission,
    rev_said: EventSaid,
    rev_submission: TelFrameSubmission,
}

fn stage_v1_iss_only(
    issuer: &mut IssuerControllerFixture,
    registry_said: &EventSaid,
    holder: &Identifier<'static>,
    nonce_tag: &[u8],
) -> Result<(EventSaid, EventSaid, TelFrameSubmission), Box<dyn Error>> {
    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let acdc = AcdcBuilder::with_schema_said(issuer.identifier(), schema)
        .nonce(salt128_from(&[nonce_tag, b"-acdc"].concat())?)
        .subject_nonce(salt128_from(&[nonce_tag, b"-subj"].concat())?)
        .registry(registry_said.as_said().clone())
        .targeted_attributes(holder.clone(), Some(ORG_ATTRS_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;
    let cred_said = EventSaid::new(acdc.said().clone());
    let iss_ser = IssueBuilder::new(
        acdc.said().clone(),
        registry_said.as_said().clone(),
        DT_TEL_ISS,
    )
    .build()?;
    let iss_said = EventSaid::new(iss_ser.said().clone());
    let tel = TelEvent::deserialize(iss_ser.as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)?;
    let staged = stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &tel)?;
    issuer.append_interaction(&staged.anchored_interaction.interaction_frame)?;
    let submission = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: staged.anchored_interaction.sn,
        tel_frame: staged.tel_frame,
    };
    Ok((cred_said, iss_said, submission))
}

fn stage_v1_rev_for(
    issuer: &mut IssuerControllerFixture,
    registry_said: &EventSaid,
    credential_said: &EventSaid,
    iss_said: &EventSaid,
) -> Result<(EventSaid, TelFrameSubmission), Box<dyn Error>> {
    let rev_ser = RevokeBuilder::new(
        credential_said.as_said().clone(),
        registry_said.as_said().clone(),
        iss_said.as_said().clone(),
        DT_TEL_REV,
    )
    .build()?;
    let rev_said = EventSaid::new(rev_ser.said().clone());
    let tel = TelEvent::deserialize(rev_ser.as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)?;
    let staged = stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &tel)?;
    issuer.append_interaction(&staged.anchored_interaction.interaction_frame)?;
    let submission = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: staged.anchored_interaction.sn,
        tel_frame: staged.tel_frame,
    };
    Ok((rev_said, submission))
}

fn stage_v1_iss_and_rev(
    issuer: &mut IssuerControllerFixture,
    registry_said: &EventSaid,
    holder: &Identifier<'static>,
    nonce_tag: &[u8],
) -> Result<StagedV1CredentialPair, Box<dyn Error>> {
    let (credential_said, iss_said, iss_submission) =
        stage_v1_iss_only(issuer, registry_said, holder, nonce_tag)?;
    let (rev_said, rev_submission) =
        stage_v1_rev_for(issuer, registry_said, &credential_said, &iss_said)?;
    Ok(StagedV1CredentialPair {
        credential_said,
        iss_said,
        iss_submission,
        rev_said,
        rev_submission,
    })
}

struct StagedBlindableLifecycle {
    registry_said: EventSaid,
    acdc_said: EventSaid,
    rip_submission: TelFrameSubmission,
    bup_submission: TelFrameSubmission,
    upd_said: EventSaid,
    upd_submission: TelFrameSubmission,
}

fn stage_blindable_rip_bup_upd(
    issuer: &mut IssuerControllerFixture,
    holder_icp_said: &Said<'static>,
    tag: &[u8],
) -> Result<StagedBlindableLifecycle, Box<dyn Error>> {
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_from(&[tag, b"-rip"].concat())?,
        DT_TEL_ISS,
    )
    .build()?;
    let registry_said = EventSaid::new(rip.said().clone());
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
    let rip_submission = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: rip_batch.anchored_interaction.sn,
        tel_frame: rip_batch.tel_frames[0].clone(),
    };

    let acdc_raw = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let acdc_said = EventSaid::new(acdc_raw.clone());
    let bup_submission = stage_blindable_bup_step(issuer, &rip, &acdc_raw, tag)?;
    let (upd_said, upd_submission) = stage_blindable_upd_revoked_step(
        issuer,
        &rip,
        &bup_submission,
        &acdc_raw,
        holder_icp_said,
        tag,
    )?;
    Ok(StagedBlindableLifecycle {
        registry_said,
        acdc_said,
        rip_submission,
        bup_submission,
        upd_said,
        upd_submission,
    })
}

fn stage_blindable_bup_step(
    issuer: &mut IssuerControllerFixture,
    rip: &selo_core::SerializedBlindableEvent,
    acdc_raw: &Said<'static>,
    tag: &[u8],
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let bup_uuid = salt256_from(&[tag, b"-bup"].concat())?;
    let blid = BlidAttributeBlock {
        uuid: bup_uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_raw.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let bup = BlindedStateUpdateBuilder::new(
        rip.said().clone(),
        1,
        rip.said().clone(),
        DT_TEL_ISS,
        blid.clone(),
    )
    .build()?;
    let quad = BlindedStateQuadruple {
        blid: blid.as_matter().clone(),
        uuid: bup_uuid,
        acdc: said_as_noncer(acdc_raw)?,
        state: Labeler::from_text("issued")?,
    };
    let quads = BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&quad))?;
    let batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event: &bup,
            blinded: Some(&quads),
            bound: None,
        }],
    )?;
    issuer.append_interaction(&batch.anchored_interaction.interaction_frame)?;
    Ok(TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: batch.anchored_interaction.sn,
        tel_frame: batch.tel_frames[0].clone(),
    })
}

fn stage_blindable_upd_revoked_step(
    issuer: &mut IssuerControllerFixture,
    rip: &selo_core::SerializedBlindableEvent,
    bup_submission: &TelFrameSubmission,
    acdc_raw: &Said<'static>,
    holder_icp_said: &Said<'static>,
    tag: &[u8],
) -> Result<(EventSaid, TelFrameSubmission), Box<dyn Error>> {
    let (bup_msg, _) = keri_codec::BlindableTelMessage::parse_with_genus(
        bup_submission.tel_frame.as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS,
        cesr::core::version::CesrVersion::V2,
    )?;
    let bup_said = bup_msg.event().said().clone();
    let upd_uuid = salt256_from(&[tag, b"-upd"].concat())?;
    let bound_blid = BlidAttributeBlock {
        uuid: upd_uuid.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_raw.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
        },
        binding: Some(KeyStateBinding::Event {
            sn: Number::new(0),
            said: holder_icp_said.clone(),
        }),
    }
    .blid(DigestCode::Blake3_256)?;
    let upd = BoundStateUpdateBuilder::new(rip.said().clone(), 2, bup_said, DT_TEL_REV)
        .acdc(acdc_raw.clone())
        .state(TransactionState::new(Cow::Borrowed("revoked"))?)
        .build()?;
    let upd_said = EventSaid::new(upd.said().clone());
    let sextuple = BoundStateSextuple {
        blid: bound_blid.as_matter().clone(),
        uuid: upd_uuid,
        acdc: said_as_noncer(acdc_raw)?,
        state: Labeler::from_text("revoked")?,
        bound_sn: Number::new(0),
        bound_said: said_as_noncer(holder_icp_said)?,
    };
    let sextuples = BoundStateSextuples::from_sextuples(std::slice::from_ref(&sextuple))?;
    let batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event: &upd,
            blinded: None,
            bound: Some(&sextuples),
        }],
    )?;
    issuer.append_interaction(&batch.anchored_interaction.interaction_frame)?;
    Ok((
        upd_said,
        TelFrameSubmission {
            issuer: issuer.aid.clone(),
            anchoring_kel_sn: batch.anchored_interaction.sn,
            tel_frame: batch.tel_frames[0].clone(),
        },
    ))
}

#[tokio::test]
async fn dual_tel_lifecycle_quota_saturation_vrt_refusal_and_outbox_revocation_notices()
-> TestOutcome {
    let hub = RunningTelHub::start(2).await?;
    let mut issuer = IssuerControllerFixture::incept(b"dual-tel-issuer")?;
    let holder = IssuerControllerFixture::incept(b"dual-tel-holder")?;
    let holder_id = holder.identifier();
    let holder_icp_said = holder.kel.state().latest_said().clone().into_static();

    let (v1_reg, vcp_sub, _) = stage_v1_vcp(&mut issuer, b"v1-reg-1")?;
    let v1_cred = stage_v1_iss_and_rev(&mut issuer, &v1_reg, &holder_id, b"v1-cred-1")?;
    let blind = stage_blindable_rip_bup_upd(&mut issuer, &holder_icp_said, b"blind-reg-2")?;
    let (_, extra_vcp_sub, _) = stage_v1_vcp(&mut issuer, b"v1-over-quota-3")?;
    let extra_blind = stage_blindable_rip_bup_upd(&mut issuer, &holder_icp_said, b"blind-over-4")?;
    let vrt_sub = stage_unsupported_vrt(&mut issuer)?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;

    verify_quota_saturation_and_vrt_refusal(
        &hub,
        &vcp_sub,
        &blind.rip_submission,
        &extra_vcp_sub,
        &extra_blind.rip_submission,
        &vrt_sub,
    )
    .await?;
    verify_v1_and_blindable_advances_plus_outbox(&hub, &issuer, &v1_reg, &v1_cred, &blind).await?;
    hub.shutdown().await
}

fn stage_unsupported_vrt(
    issuer: &mut IssuerControllerFixture,
) -> Result<TelFrameSubmission, Box<dyn Error>> {
    let backed_vcp =
        RegistryInceptionBuilder::new(issuer.identifier(), salt128_from(b"vrt-vcp")?).build()?;
    let vrt_ser = RegistryRotationBuilder::new(
        backed_vcp.said().clone(),
        backed_vcp.said().clone(),
        vec![],
        1,
    )
    .build()?;
    let tel = TelEvent::deserialize(vrt_ser.as_bytes(), DEFAULT_CESR_FRAME_LIMITS.json)?;
    let staged = stage_v1_tel_event(&mut issuer.ledger, &issuer.custody, &issuer.kel, &tel)?;
    issuer.append_interaction(&staged.anchored_interaction.interaction_frame)?;
    Ok(TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: staged.anchored_interaction.sn,
        tel_frame: staged.tel_frame,
    })
}

async fn verify_quota_saturation_and_vrt_refusal(
    hub: &RunningTelHub,
    vcp_sub: &TelFrameSubmission,
    rip_sub: &TelFrameSubmission,
    extra_vcp_sub: &TelFrameSubmission,
    extra_rip_sub: &TelFrameSubmission,
    vrt_sub: &TelFrameSubmission,
) -> TestOutcome {
    let vcp_rec = within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await???;
    assert_eq!(vcp_rec.ilk, TelIlk::Vcp);
    assert_eq!(vcp_rec.tel_sn, 0);

    let rip_rec = within(hub.ingress.submit_tel_frame(rip_sub.clone())).await???;
    assert_eq!(rip_rec.ilk, TelIlk::Rip);
    assert_eq!(rip_rec.tel_sn, 0);

    // 3rd registry creation (`vcp` or `rip`) exceeds `max_registries_per_issuer = 2`.
    let over_vcp = within(hub.ingress.submit_tel_frame(extra_vcp_sub.clone())).await??;
    assert_eq!(over_vcp, Err(TelRegistryRefusal::QuotaExceeded));
    let over_rip = within(hub.ingress.submit_tel_frame(extra_rip_sub.clone())).await??;
    assert_eq!(over_rip, Err(TelRegistryRefusal::QuotaExceeded));

    // Unsupported `vrt` frame is refused cleanly with `UnsupportedTelIlk`.
    let vrt_refused = within(hub.ingress.submit_tel_frame(vrt_sub.clone())).await??;
    assert_eq!(vrt_refused, Err(TelRegistryRefusal::UnsupportedTelIlk));
    Ok(())
}

async fn verify_v1_and_blindable_advances_plus_outbox(
    hub: &RunningTelHub,
    issuer: &IssuerControllerFixture,
    v1_reg: &EventSaid,
    v1_cred: &StagedV1CredentialPair,
    blind: &StagedBlindableLifecycle,
) -> TestOutcome {
    // At quota saturation (2/2 registries), `iss`, `rev`, `bup`, and `upd` still succeed!
    let iss_rec = within(hub.ingress.submit_tel_frame(v1_cred.iss_submission.clone())).await???;
    assert_eq!(iss_rec.ilk, TelIlk::Iss);
    assert_eq!(iss_rec.tel_event_said, v1_cred.iss_said);
    let rev_rec = within(hub.ingress.submit_tel_frame(v1_cred.rev_submission.clone())).await???;
    assert_eq!(rev_rec.ilk, TelIlk::Rev);
    assert_eq!(rev_rec.tel_sn, 1);

    let status = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: v1_reg.clone(),
        subject_said: v1_cred.credential_said.clone(),
    }))
    .await???;
    verify_revoked_v1_status_cryptographically(&status, &issuer.kel)?;

    let bup_rec = within(hub.ingress.submit_tel_frame(blind.bup_submission.clone())).await???;
    assert_eq!(bup_rec.ilk, TelIlk::Bup);
    let upd_rec = within(hub.ingress.submit_tel_frame(blind.upd_submission.clone())).await???;
    assert_eq!(upd_rec.ilk, TelIlk::Upd);
    assert_eq!(upd_rec.tel_sn, 2);

    let notices = hub.wait_for_outbox_count(2).await?;
    assert_outbox_revocation_notices(&notices, issuer, v1_reg, v1_cred, blind);
    Ok(())
}

fn verify_revoked_v1_status_cryptographically(
    answer: &TelStatusAnswer,
    issuer_kel: &VerifiedKel,
) -> TestOutcome {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let reg = verifier
        .incept_credential_registry(answer.registry_inception_frame.as_bytes(), issuer_kel)?;
    let iss_frame = answer
        .issuance_frame
        .as_ref()
        .ok_or("revoked TelStatusAnswer must carry issuance_frame")?;
    let issued = verifier.issue_credential(&reg, iss_frame.as_bytes(), issuer_kel)?;
    let revoked =
        verifier.revoke_credential(&reg, &issued, answer.head.tel_frame.as_bytes(), issuer_kel)?;
    assert_eq!(revoked.status(), keri::CredentialStatus::Revoked);
    Ok(())
}

fn assert_outbox_revocation_notices(
    notices: &[RecordedOutboxNotice],
    issuer: &IssuerControllerFixture,
    v1_reg: &EventSaid,
    v1_cred: &StagedV1CredentialPair,
    blind: &StagedBlindableLifecycle,
) {
    assert_eq!(notices.len(), 2);
    assert!(
        notices
            .iter()
            .all(|item| item.destination == TEL_REVOKED_OUTBOX_ROUTE)
    );
    let expected_v1 = TelRevokedNotice::new(
        v1_reg.clone(),
        v1_cred.credential_said.clone(),
        issuer.aid.clone(),
        1,
        v1_cred.rev_said.clone(),
        DT_TEL_REV.to_owned(),
    );
    assert!(notices.iter().any(|item| item.notice == expected_v1));

    let blind_by_acdc = TelRevokedNotice::new(
        blind.registry_said.clone(),
        blind.acdc_said.clone(),
        issuer.aid.clone(),
        2,
        blind.upd_said.clone(),
        DT_TEL_REV.to_owned(),
    );
    assert!(notices.iter().any(|item| item.notice == blind_by_acdc));
}

#[tokio::test]
async fn h7_large_kel_over_65_events_and_o1_tel_registry_snapshot_size() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let mut issuer = IssuerControllerFixture::incept(b"h7-large-kel-issuer")?;
    let holder = IssuerControllerFixture::incept(b"h7-large-kel-holder")?;

    // Append 65 dummy interactions (`icp` + 65 `ixn`s = 66 events > `MAX_FRAME_BATCH_ITEMS = 64`).
    for step in 0_u32..65 {
        let seal = digest_seal(&step.to_le_bytes())?;
        let anchored =
            selo_core::interact(&mut issuer.ledger, &issuer.custody, &issuer.kel, vec![seal])?;
        issuer.append_interaction(&anchored.interaction_frame)?;
    }
    assert!(issuer.kel.events().len() > MAX_FRAME_BATCH_ITEMS);

    let (reg_said, vcp_sub, staged_vcp) = stage_v1_vcp(&mut issuer, b"h7-vcp")?;
    let (cred_said, iss_said, iss_sub) =
        stage_v1_iss_only(&mut issuer, &reg_said, &holder.identifier(), b"h7-iss")?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await???;
    let committed_iss = within(hub.ingress.submit_tel_frame(iss_sub)).await???;

    let answer = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: reg_said.clone(),
        subject_said: cred_said,
    }))
    .await???;
    assert_eq!(answer.head.tel_event_said, iss_said);
    assert_eq!(answer.registry_inception_frame, staged_vcp.tel_frame);
    let verifier = Verifier::new(VerificationPolicy::standard());
    let reg_state = verifier
        .incept_credential_registry(answer.registry_inception_frame.as_bytes(), &issuer.kel)?;
    let cred_state =
        verifier.issue_credential(&reg_state, answer.head.tel_frame.as_bytes(), &issuer.kel)?;
    assert_eq!(cred_state.status(), keri::CredentialStatus::Issued);
    hub.shutdown().await?;

    verify_tel_registry_snapshot_stays_o1(&issuer, &reg_said, &vcp_sub, &committed_iss).await
}

async fn verify_tel_registry_snapshot_stays_o1(
    issuer: &IssuerControllerFixture,
    reg_said: &EventSaid,
    vcp_sub: &TelFrameSubmission,
    sample_record: &TelCommittedRecord,
) -> TestOutcome {
    let raw_store = Store::new(InMemoryStore::new());
    let store_cfg = StoreConfig::new(raw_store.clone()).codec(KelCborCodec::default());
    let snap_app = within(
        App::new()
            .store(store_cfg)
            .actor(AggregateHosting::new(TelRegistryEntity).snapshot_every(NonZeroU64::MIN))
            .start(),
    )
    .await??;

    let reg_id = TelRegistryAggregateId::from(reg_said.clone());
    let entity = snap_app.entity::<TelRegistryEntity, _>(reg_id.clone());
    let incept_decision = within(entity.handle(InceptTelRegistry {
        submission: vcp_sub.clone(),
        issuer_kel: Box::new(issuer.kel.clone()),
    }))
    .await??;
    assert!(matches!(
        incept_decision,
        Decision::Changed(TelRegistryState::Hosted(_))
    ));
    let snap_initial = read_snapshot_bytes(&raw_store, &reg_id).await?;

    let entities = snap_app.entities::<TelRegistryEntity, _>();
    index_eight_synthetic_credentials(&entities, &reg_id, sample_record).await?;
    verify_index_credential_frame_rejects_mismatched_saids(&entities, &reg_id, sample_record)
        .await?;

    let snap_after_eight = read_snapshot_bytes(&raw_store, &reg_id).await?;
    assert_eq!(snap_after_eight.len(), snap_initial.len());

    within(snap_app.entities::<TelRegistryEntity, _>().retire(&reg_id)).await??;
    let reloaded = within(snap_app.entity::<TelRegistryEntity, _>(reg_id).state()).await??;
    assert!(matches!(reloaded, TelRegistryState::Hosted(_)));
    within(snap_app.shutdown()).await??;
    Ok(())
}

async fn index_eight_synthetic_credentials(
    entities: &Entities<
        TelRegistryEntity,
        InMemoryStore,
        KelCborCodec,
        Infallible,
        BackendSnapshots,
    >,
    reg_id: &TelRegistryAggregateId,
    sample_record: &TelCommittedRecord,
) -> TestOutcome {
    let entity = entities.get(reg_id.clone());
    for idx in 0_u8..8 {
        let mut synthetic = sample_record.clone();
        let digest_bytes = *blake3::hash(&[b"cred-idx-".as_slice(), &[idx]].concat()).as_bytes();
        let said_matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(digest_bytes.to_vec())?
            .build()?
            .into_static();
        let cred = EventSaid::new(Said::from_matter(said_matter));
        synthetic.subject_said = cred.clone();
        within(entity.handle(IndexCredentialFrame {
            credential_said: cred,
            record: Box::new(synthetic),
        }))
        .await??;
    }
    Ok(())
}

async fn verify_index_credential_frame_rejects_mismatched_saids(
    entities: &Entities<
        TelRegistryEntity,
        InMemoryStore,
        KelCborCodec,
        Infallible,
        BackendSnapshots,
    >,
    reg_id: &TelRegistryAggregateId,
    sample_record: &TelCommittedRecord,
) -> TestOutcome {
    let entity = entities.get(reg_id.clone());
    let wrong_said_bytes = *blake3::hash(b"wrong-index-said").as_bytes();
    let wrong_said = EventSaid::new(Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(wrong_said_bytes.to_vec())?
            .build()?
            .into_static(),
    ));

    let mut bad_registry = sample_record.clone();
    bad_registry.registry_said = wrong_said.clone();
    let bad_registry_cred = bad_registry.subject_said.clone();
    let bad_registry_decision = within(entity.handle(IndexCredentialFrame {
        credential_said: bad_registry_cred,
        record: Box::new(bad_registry),
    }))
    .await??;
    assert!(
        matches!(
            bad_registry_decision,
            Decision::Rejected(TelRegistryRefusal::InvalidTelFrame)
        ),
        "mismatched record.registry_said must be rejected, got {bad_registry_decision:?}"
    );

    let bad_subject_decision = within(entity.handle(IndexCredentialFrame {
        credential_said: wrong_said,
        record: Box::new(sample_record.clone()),
    }))
    .await??;
    assert!(
        matches!(
            bad_subject_decision,
            Decision::Rejected(TelRegistryRefusal::InvalidTelFrame)
        ),
        "mismatched record.subject_said must be rejected, got {bad_subject_decision:?}"
    );
    Ok(())
}

async fn read_snapshot_bytes(
    store: &Store<InMemoryStore>,
    id: &TelRegistryAggregateId,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let hydrated: Hydrated<Vec<u8>, Version> =
        SnapshotStore::<Vec<u8>, Version>::hydrate(store.raw(), id, NonZeroU32::MIN).await?;
    match hydrated {
        Hydrated::Found { state, .. } => Ok(state),
        Hydrated::Absent | Hydrated::Stale { .. } => Err("expected persisted snapshot".into()),
    }
}

#[tokio::test]
async fn r5_tel_pending_tail_and_live_kel_supersession_fail_closed() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let mut issuer = IssuerControllerFixture::incept(b"r5-issuer")?;
    let holder = IssuerControllerFixture::incept(b"r5-holder")?;
    let holder_id = holder.identifier();
    let holder_icp_said = holder.kel.state().latest_said().clone().into_static();

    let (v1_reg, vcp_sub, _) = stage_v1_vcp(&mut issuer, b"r5-v1")?;
    let (cred_said, iss_said, iss_sub) =
        stage_v1_iss_only(&mut issuer, &v1_reg, &holder_id, b"r5-cred")?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;
    within(hub.ingress.submit_tel_frame(vcp_sub)).await???;
    within(hub.ingress.submit_tel_frame(iss_sub.clone())).await???;

    // 1. `WitnessTailStatus::PendingTail` fails closed on both submit and status query!
    hub.publish_issuer_kel(
        &issuer,
        WitnessTailStatus::PendingTail {
            highest_seen_sn: SequenceNo::new(99),
        },
    )
    .await?;
    assert_eq!(
        within(hub.ingress.submit_tel_frame(iss_sub)).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );
    assert_eq!(
        within(hub.ingress.query_tel_status(TelStatusQuery {
            registry_said: v1_reg.clone(),
            subject_said: cred_said.clone(),
        }))
        .await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // 2. Live KEL seals V1 `rev` (`sn = 1`) not yet submitted -> `Superseded`!
    let (rev_said, rev_sub) = stage_v1_rev_for(&mut issuer, &v1_reg, &cred_said, &iss_said)?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;
    assert_eq!(
        within(hub.ingress.query_tel_status(TelStatusQuery {
            registry_said: v1_reg.clone(),
            subject_said: cred_said.clone(),
        }))
        .await??,
        Err(TelRegistryRefusal::Superseded {
            head_sn: 1,
            head_said: rev_said,
        })
    );
    within(hub.ingress.submit_tel_frame(rev_sub)).await???;

    // 3. Blindable live KEL seals `upd` (`sn = 2`) while Hub holds `bup` (`sn = 1`) -> `Superseded`!
    Box::pin(verify_blindable_r5_supersession(
        &hub,
        &mut issuer,
        &holder_icp_said,
    ))
    .await?;
    hub.shutdown().await
}

async fn verify_blindable_r5_supersession(
    hub: &RunningTelHub,
    issuer: &mut IssuerControllerFixture,
    holder_icp_said: &Said<'static>,
) -> TestOutcome {
    let blind = stage_blindable_rip_bup_upd(issuer, holder_icp_said, b"r5-blind")?;
    hub.publish_issuer_kel(issuer, WitnessTailStatus::Clean)
        .await?;
    within(hub.ingress.submit_tel_frame(blind.rip_submission)).await???;
    within(hub.ingress.submit_tel_frame(blind.bup_submission)).await???;

    let superseded = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: blind.registry_said.clone(),
        subject_said: blind.registry_said,
    }))
    .await??;
    assert_eq!(
        superseded,
        Err(TelRegistryRefusal::Superseded {
            head_sn: 2,
            head_said: blind.upd_said,
        })
    );
    Ok(())
}

#[tokio::test]
async fn b2_stream_version_pagination_and_two_aggregate_crash_repair() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let mut issuer = IssuerControllerFixture::incept(b"b2-issuer")?;
    let holder = IssuerControllerFixture::incept(b"b2-holder")?;
    let holder_id = holder.identifier();

    let (reg_said, vcp_sub, _) = stage_v1_vcp(&mut issuer, b"b2-vcp")?;
    let (_, _, iss_a) = stage_v1_iss_only(&mut issuer, &reg_said, &holder_id, b"b2-cred-a")?;
    let (_, _, iss_b) = stage_v1_iss_only(&mut issuer, &reg_said, &holder_id, b"b2-cred-b")?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await???;
    within(hub.ingress.submit_tel_frame(iss_a.clone())).await???;
    within(hub.ingress.submit_tel_frame(iss_b.clone())).await???;

    // Page 1 (`limit = 2`) yields `[vcp, iss_a]` and `More { after_stream_version: 2 }`.
    let q1 = TelCesrRangeQuery {
        registry_said: reg_said.clone(),
        cursor: TelStreamCursor {
            after_stream_version: 0,
        },
        limit: TelRangeLimit::new(2)?,
    };
    let page_1 = within(hub.ingress.query_tel_cesr_range(q1.clone())).await???;
    assert_eq!(
        page_1.frames().frames(),
        &[vcp_sub.tel_frame, iss_a.tel_frame]
    );
    assert!(matches!(
        page_1.completeness(),
        TelRangeCompleteness::More { .. }
    ));

    // Concurrent V1 issuance between page 1 and page 2!
    let (_, _, iss_c) = stage_v1_iss_only(&mut issuer, &reg_said, &holder_id, b"b2-cred-c")?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;
    within(hub.ingress.submit_tel_frame(iss_c.clone())).await???;

    let q2 = page_1.next_query(&q1)?.ok_or("expected page 2 query")?;
    let page_2 = within(hub.ingress.query_tel_cesr_range(q2.clone())).await???;
    assert_eq!(
        page_2.frames().frames(),
        &[iss_b.tel_frame, iss_c.tel_frame]
    );
    assert_eq!(page_2.completeness(), TelRangeCompleteness::Complete);
    assert_eq!(page_2.next_query(&q2)?, None);

    Box::pin(verify_two_write_crash_repairs(
        &hub,
        &mut issuer,
        &holder_id,
    ))
    .await?;
    hub.shutdown().await
}

async fn verify_two_write_crash_repairs(
    hub: &RunningTelHub,
    issuer: &mut IssuerControllerFixture,
    holder_id: &Identifier<'static>,
) -> TestOutcome {
    let (repair_reg, vcp_sub, _) = stage_v1_vcp(issuer, b"b2-repair-reg")?;
    let (cred_d, _, iss_d) = stage_v1_iss_only(issuer, &repair_reg, holder_id, b"b2-cred-d")?;
    let pair_e = stage_v1_iss_and_rev(issuer, &repair_reg, holder_id, b"b2-cred-e")?;
    hub.publish_issuer_kel(issuer, WitnessTailStatus::Clean)
        .await?;
    within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await???;
    let reg_state = Verifier::new(VerificationPolicy::standard())
        .incept_credential_registry(vcp_sub.tel_frame.as_bytes(), &issuer.kel)?;

    // (i) Direct commit to CredentialStatusEntity without indexing, then retry `iss` twice.
    commit_unindexed_credential(hub, &repair_reg, &cred_d, &iss_d, &issuer.kel, &reg_state).await?;
    assert_eq!(
        count_frame_in_range(hub, &repair_reg, &iss_d.tel_frame).await?,
        0
    );
    within(hub.ingress.submit_tel_frame(iss_d.clone())).await???;
    within(hub.ingress.submit_tel_frame(iss_d.clone())).await???;
    assert_eq!(
        count_frame_in_range(hub, &repair_reg, &iss_d.tel_frame).await?,
        1
    );

    verify_second_credential_iss_plus_rev_repair(hub, &repair_reg, &pair_e, &issuer.kel, &reg_state)
        .await
}

async fn verify_second_credential_iss_plus_rev_repair(
    hub: &RunningTelHub,
    repair_reg: &EventSaid,
    pair_e: &StagedV1CredentialPair,
    issuer_kel: &VerifiedKel,
    reg_state: &keri::RegistryState,
) -> TestOutcome {
    // (ii) Direct commit of `iss_e` without indexing, then submit `rev_e` -> BOTH indexed!
    commit_unindexed_credential(
        hub,
        repair_reg,
        &pair_e.credential_said,
        &pair_e.iss_submission,
        issuer_kel,
        reg_state,
    )
    .await?;
    within(hub.ingress.submit_tel_frame(pair_e.rev_submission.clone())).await???;
    assert_eq!(
        count_frame_in_range(hub, repair_reg, &pair_e.iss_submission.tel_frame).await?,
        1
    );
    assert_eq!(
        count_frame_in_range(hub, repair_reg, &pair_e.rev_submission.tel_frame).await?,
        1
    );
    Ok(())
}

async fn commit_unindexed_credential(
    hub: &RunningTelHub,
    reg_said: &EventSaid,
    cred_said: &EventSaid,
    submission: &TelFrameSubmission,
    issuer_kel: &VerifiedKel,
    reg_state: &keri::RegistryState,
) -> TestOutcome {
    let id = TelCredentialAggregateId::new(reg_said.clone(), cred_said.clone());
    let decision = within(hub.credentials.get(id).handle(CommitCredentialFrame {
        submission: submission.clone(),
        issuer_kel: Box::new(issuer_kel.clone()),
        registry: Box::new(reg_state.clone()),
    }))
    .await??;
    assert!(matches!(decision, Decision::Changed(_)));
    Ok(())
}

async fn count_frame_in_range(
    hub: &RunningTelHub,
    reg_said: &EventSaid,
    needle: &CesrFrame,
) -> Result<usize, Box<dyn Error>> {
    let range = within(hub.ingress.query_tel_cesr_range(TelCesrRangeQuery {
        registry_said: reg_said.clone(),
        cursor: TelStreamCursor {
            after_stream_version: 0,
        },
        limit: TelRangeLimit::new(64)?,
    }))
    .await???;
    Ok(range
        .frames()
        .frames()
        .iter()
        .filter(|frame| *frame == needle)
        .count())
}

// ============================================================================
// 3. `H5`: `OAuthGrantIngress` Hub-Stamped Wall Clock, Caller Auth & Sweeper
// ============================================================================

struct RunningOAuthHub {
    ingress: ActorRef<OAuthGrantIngress>,
    sweeper: ActorRef<OAuthGrantSweepActor<InMemoryOAuthGrantStore>>,
    pinned_gateway: InfraNodeAid,
    unpinned_gateway: InfraNodeAid,
    stop: StopHandleFn,
}

impl RunningOAuthHub {
    async fn start() -> Result<Self, Box<dyn Error>> {
        Self::start_with_clock(oauth_hub_clock).await
    }

    async fn start_with_clock(
        clock: fn() -> Result<StoreInstant, ClockFault>,
    ) -> Result<Self, Box<dyn Error>> {
        let (_, pinned_gateway) = infra_witness_pair(KeyAlgorithm::Ed25519, b"oauth-gw-pinned")?;
        let (_, unpinned_gateway) =
            infra_witness_pair(KeyAlgorithm::Ed25519, b"oauth-gw-unpinned")?;
        let nz = NonZeroU32::new(16).ok_or("non-zero")?;
        let limits = OAuthGrantLimits {
            max_par_requests: nz,
            max_auth_codes: nz,
            max_consumed_challenges: nz,
            max_dpop_jtis: nz,
            max_device_flows: nz,
            max_vlei_presentations: nz,
            max_active_per_client: nz,
        };
        let capacity = MailboxCapacity::new(32)?;
        let table_app = within(
            App::new()
                .mailbox_capacity(capacity)
                .actor(InMemoryOAuthGrantTable::new(limits).stop_on_shutdown())
                .start(),
        )
        .await??;
        let endpoint = table_app
            .endpoint::<StopOnShutdown<InMemoryOAuthGrantTable>, _>()
            .ok_or("missing oauth table endpoint")?;
        let store = InMemoryOAuthGrantStore::new(endpoint);
        let store_for_sweep = store.clone();
        let gateway_set = BTreeSet::from([pinned_gateway.clone()]);

        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .actor(
                    OAuthGrantWorker::new(capacity)
                        .stop_on_shutdown()
                        .with_interpreter(move || OAuthGrantBackend::new(store.clone(), clock)),
                )
                .actor_with(move |ctx| {
                    OAuthGrantIngress::new(
                        ctx.actor::<StopOnShutdown<OAuthGrantWorker>, _>(),
                        gateway_set,
                    )
                })
                .actor(OAuthGrantSweepActor::new(clock, store_for_sweep).supervise())
                .start(),
        )
        .await??;

        Ok(Self {
            ingress: app.actor::<OAuthGrantIngress, _>(),
            sweeper: app.actor::<OAuthGrantSweepActor<InMemoryOAuthGrantStore>, _>(),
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

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

fn sample_par_request(uri: &str, ttl_secs: u32) -> StageParRpcRequest {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(PKCE_VERIFIER.as_bytes()));
    StageParRpcRequest {
        request_uri: uri.to_owned(),
        client_id: "selo-enterprise-web".to_owned(),
        redirect_uri: "https://app.selo.example/cb".to_owned(),
        pkce_s256_challenge: challenge,
        scope: Some("openid vlei".to_owned()),
        state: Some("state-1".to_owned()),
        rar_authorization_details_json: None,
        dpop_jkt: None,
        ttl_secs,
    }
}

fn sample_auth_code_request(
    code_hash: &str,
    subject: &ControllerAid,
    key_state_said: &EventSaid,
    ttl_secs: u32,
) -> IssueAuthCodeRpcRequest {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(PKCE_VERIFIER.as_bytes()));
    IssueAuthCodeRpcRequest {
        code_hash_b64: code_hash.to_owned(),
        client_id: "selo-enterprise-web".to_owned(),
        redirect_uri: "https://app.selo.example/cb".to_owned(),
        subject: subject.clone(),
        key_state_said: key_state_said.clone(),
        delegated_actor: None,
        pkce_s256_challenge: challenge,
        rar_caveat_json: None,
        authority_chain_saids: vec![],
        dpop_jkt: None,
        ttl_secs,
    }
}

fn command_said_from_tag(tag: &[u8]) -> Result<CommandSaid, Box<dyn Error>> {
    let raw = *blake3::hash(tag).as_bytes();
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(raw.to_vec())?
        .build()?
        .into_static();
    Ok(CommandSaid::new(Said::from_matter(matter)))
}

#[tokio::test]
async fn h5_oauth_grant_ingress_enforces_gateway_auth_hub_clock_expiry_and_sweeper() -> TestOutcome
{
    OAUTH_HUB_CLOCK_MS.store(1_790_812_800_000, Ordering::Release);
    let hub = RunningOAuthHub::start().await?;
    let controller = RootController::incept(81)?;
    let key_said = EventSaid::new(
        controller
            .key_state()?
            .view()
            .latest_said()
            .clone()
            .into_static(),
    );

    verify_oauth_unpinned_callers_refused(&hub, &controller.aid).await?;
    verify_oauth_par_and_auth_code_hub_clock(&hub, &controller.aid, &key_said).await?;
    verify_oauth_sweeper_evicts_expired(&hub).await?;
    hub.shutdown().await
}

async fn verify_oauth_unpinned_callers_refused(
    hub: &RunningOAuthHub,
    controller: &ControllerAid,
) -> TestOutcome {
    let unpinned_ctx = call_ctx_of(&hub.unpinned_gateway.to_qb64())?;
    let controller_ctx = call_ctx_of(&controller.to_qb64())?;
    assert_eq!(
        within(
            hub.ingress
                .stage_par(unpinned_ctx, sample_par_request("urn:par:0", 60))
        )
        .await??,
        Err(OAuthGrantRpcRefusal::UnauthorizedCaller)
    );
    assert_eq!(
        within(
            hub.ingress
                .stage_par(controller_ctx, sample_par_request("urn:par:0", 60))
        )
        .await??,
        Err(OAuthGrantRpcRefusal::UnauthorizedCaller)
    );
    Ok(())
}

async fn verify_oauth_par_and_auth_code_hub_clock(
    hub: &RunningOAuthHub,
    subject: &ControllerAid,
    key_said: &EventSaid,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&hub.pinned_gateway.to_qb64())?;
    within(
        hub.ingress
            .stage_par(gw_ctx.clone(), sample_par_request("urn:par:1", 60)),
    )
    .await???;
    let consumed = within(hub.ingress.consume_par(
        gw_ctx.clone(),
        ConsumeParRpcRequest {
            request_uri: "urn:par:1".to_owned(),
            client_id: "selo-enterprise-web".to_owned(),
        },
    ))
    .await???;
    assert_eq!(consumed.expires_at_unix_s, 1_790_812_860);

    // Stage PAR #2 with ttl=30s and advance Hub clock to `t + 30s` -> NotFoundOrExpired!
    within(
        hub.ingress
            .stage_par(gw_ctx.clone(), sample_par_request("urn:par:2", 30)),
    )
    .await???;
    OAUTH_HUB_CLOCK_MS.store(1_790_812_830_000, Ordering::Release);
    assert_eq!(
        within(hub.ingress.consume_par(
            gw_ctx.clone(),
            ConsumeParRpcRequest {
                request_uri: "urn:par:2".to_owned(),
                client_id: "selo-enterprise-web".to_owned(),
            },
        ))
        .await??,
        Err(OAuthGrantRpcRefusal::NotFoundOrExpired)
    );

    verify_oauth_auth_code_redemption_and_expiry(hub, &gw_ctx, subject, key_said).await
}

async fn verify_oauth_auth_code_redemption_and_expiry(
    hub: &RunningOAuthHub,
    gw_ctx: &CallContext,
    subject: &ControllerAid,
    key_said: &EventSaid,
) -> TestOutcome {
    within(hub.ingress.issue_auth_code(
        gw_ctx.clone(),
        sample_auth_code_request("code-hash-live", subject, key_said, 120),
    ))
    .await???;
    let win_id = command_said_from_tag(b"oauth-redeem-winner")?;
    let replay_id = command_said_from_tag(b"oauth-redeem-replay")?;

    // Wrong PKCE refuses without burning the code.
    assert_eq!(
        within(hub.ingress.redeem_auth_code(
            gw_ctx.clone(),
            RedeemAuthCodeRpcRequest {
                redemption_id: win_id.clone(),
                code_hash_b64: "code-hash-live".to_owned(),
                client_id: "selo-enterprise-web".to_owned(),
                redirect_uri: "https://app.selo.example/cb".to_owned(),
                pkce_code_verifier: PKCE_WRONG_VERIFIER.to_owned(),
            },
        ))
        .await??,
        Err(OAuthGrantRpcRefusal::PkceVerificationFailed)
    );

    let grant = within(hub.ingress.redeem_auth_code(
        gw_ctx.clone(),
        RedeemAuthCodeRpcRequest {
            redemption_id: win_id.clone(),
            code_hash_b64: "code-hash-live".to_owned(),
            client_id: "selo-enterprise-web".to_owned(),
            redirect_uri: "https://app.selo.example/cb".to_owned(),
            pkce_code_verifier: PKCE_VERIFIER.to_owned(),
        },
    ))
    .await???;
    assert_eq!(grant.expires_at_unix_s, 1_790_812_950);

    // Retrying with the exact same winning `redemption_id` returns the identical grant.
    let retried = within(hub.ingress.redeem_auth_code(
        gw_ctx.clone(),
        RedeemAuthCodeRpcRequest {
            redemption_id: win_id,
            code_hash_b64: "code-hash-live".to_owned(),
            client_id: "selo-enterprise-web".to_owned(),
            redirect_uri: "https://app.selo.example/cb".to_owned(),
            pkce_code_verifier: PKCE_VERIFIER.to_owned(),
        },
    ))
    .await???;
    assert_eq!(retried, grant);

    // Distinct redemption_id fails AlreadyRedeemed.
    assert_eq!(
        within(hub.ingress.redeem_auth_code(
            gw_ctx.clone(),
            RedeemAuthCodeRpcRequest {
                redemption_id: replay_id,
                code_hash_b64: "code-hash-live".to_owned(),
                client_id: "selo-enterprise-web".to_owned(),
                redirect_uri: "https://app.selo.example/cb".to_owned(),
                pkce_code_verifier: PKCE_VERIFIER.to_owned(),
            },
        ))
        .await??,
        Err(OAuthGrantRpcRefusal::AlreadyRedeemed)
    );

    // Issue code #2 with ttl=45s, advance Hub clock past `now + 140s` -> NotFoundOrExpired!
    within(hub.ingress.issue_auth_code(
        gw_ctx.clone(),
        sample_auth_code_request("code-hash-expiring", subject, key_said, 45),
    ))
    .await???;
    OAUTH_HUB_CLOCK_MS.store(1_790_812_970_000, Ordering::Release);
    assert_eq!(
        within(hub.ingress.redeem_auth_code(
            gw_ctx.clone(),
            RedeemAuthCodeRpcRequest {
                redemption_id: command_said_from_tag(b"oauth-redeem-late")?,
                code_hash_b64: "code-hash-expiring".to_owned(),
                client_id: "selo-enterprise-web".to_owned(),
                redirect_uri: "https://app.selo.example/cb".to_owned(),
                pkce_code_verifier: PKCE_VERIFIER.to_owned(),
            },
        ))
        .await??,
        Err(OAuthGrantRpcRefusal::NotFoundOrExpired)
    );
    Ok(())
}

async fn verify_oauth_sweeper_evicts_expired(hub: &RunningOAuthHub) -> TestOutcome {
    let before: OAuthGrantSweepCounters = within(hub.sweeper.counters()).await??;
    assert_eq!(before.completed_sweeps, 0);

    let after: OAuthGrantSweepCounters = within(hub.sweeper.sweep_now()).await??;
    assert_eq!(after.completed_sweeps, 1);
    assert_eq!(after.failed_sweeps, 0);
    // Expired PAR #1 + expired PAR #2 + expired consumed code #1 + expired unredeemed code #2 = 4.
    assert_eq!(after.evicted_records, 4);
    Ok(())
}

// ============================================================================
// 4. `H6`, `B3` & `RegistrarCutNotice`: External Mailbox & Registrar Cut
// ============================================================================

#[derive(Clone)]
struct KnownDeviceOwners {
    owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for KnownDeviceOwners {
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
struct AllowlistBoard {
    by_owner: BTreeMap<ControllerAid, selo_actors::TrustedMailboxSenders>,
}

#[bombay::actor]
impl AllowlistBoard {
    fn put(&mut self, owner: ControllerAid, senders: selo_actors::TrustedMailboxSenders) {
        self.by_owner.insert(owner, senders);
    }

    fn read(&self, owner: ControllerAid) -> selo_actors::TrustedMailboxSenders {
        self.by_owner
            .get(&owner)
            .cloned()
            .unwrap_or_else(selo_actors::TrustedMailboxSenders::empty)
    }
}

#[derive(Clone)]
struct LiveAllowlistReader {
    board: ActorRef<AllowlistBoard>,
}

impl Service<ReadTrustedSenders, StoreFault> for LiveAllowlistReader {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        reader: Self,
        operation: ReadTrustedSenders,
    ) -> Outcome<ReadTrustedSenders, StoreFault> {
        match reader.board.read(operation.controller.clone()).await {
            Ok(senders) => Outcome::Completed(senders),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Default)]
struct WakeLog {
    wakes: Vec<RelayWakeSignal>,
}

#[bombay::actor]
impl WakeLog {
    fn push(&mut self, wake: RelayWakeSignal) {
        self.wakes.push(wake);
    }
}

#[derive(Clone)]
struct WakeSink {
    log: ActorRef<WakeLog>,
}

impl Service<AnnounceWake, StoreFault> for WakeSink {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(sink: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        match sink.log.push(operation.signal.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Default)]
struct SenderKelCatalog {
    entries: BTreeMap<ControllerAid, ResolvedSenderKel>,
}

#[bombay::actor]
impl SenderKelCatalog {
    fn put(
        &mut self,
        sender: ControllerAid,
        kel: Box<VerifiedKel>,
        tail_status: WitnessTailStatus,
    ) {
        self.entries.insert(
            sender,
            ResolvedSenderKel {
                verified: *kel,
                tail_status,
            },
        );
    }

    fn remove(&mut self, sender: ControllerAid) {
        self.entries.remove(&sender);
    }

    fn lookup(&self, sender: ControllerAid) -> Option<Box<ResolvedSenderKel>> {
        self.entries.get(&sender).cloned().map(Box::new)
    }
}

#[derive(Clone)]
struct LiveSenderKelLookup {
    catalog: ActorRef<SenderKelCatalog>,
}

impl Service<ResolveSenderVerifiedKel, StoreFault> for LiveSenderKelLookup {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        lookup: Self,
        operation: ResolveSenderVerifiedKel,
    ) -> Outcome<ResolveSenderVerifiedKel, StoreFault> {
        match lookup.catalog.lookup(operation.sender.clone()).await {
            Ok(resolved) => Outcome::Completed(resolved.map(|boxed| *boxed)),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

struct RunningExternalRelay {
    mailboxes: VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    allowlists: ActorRef<AllowlistBoard>,
    directory_kels: ActorRef<SenderKelCatalog>,
    pinned_gateway: InfraNodeAid,
    unpinned_gateway: InfraNodeAid,
    stop: StopHandleFn,
}

impl RunningExternalRelay {
    async fn start(owners: BTreeMap<DeviceNodeAid, ControllerAid>) -> Result<Self, Box<dyn Error>> {
        let (_, pinned_gateway) = infra_witness_pair(KeyAlgorithm::Ed25519, b"relay-gw-pinned")?;
        let (_, unpinned_gateway) =
            infra_witness_pair(KeyAlgorithm::Ed25519, b"relay-gw-unpinned")?;
        let gateway_aids = BTreeSet::from([pinned_gateway.clone()]);
        let min_witnesses = NonZeroU16::new(1).ok_or("non-zero witness floor")?;

        let table_app = within(
            App::new()
                .actor(InMemoryRelayTable::new(TIGHT_EXTERNAL_POLICY).stop_on_shutdown())
                .start(),
        )
        .await??;
        let relay_table = table_app
            .endpoint::<StopOnShutdown<InMemoryRelayTable>, _>()
            .ok_or("missing relay table endpoint")?;
        let capacity = MailboxCapacity::new(8)?;

        let app = within(
            App::new()
                .mailbox_capacity(capacity)
                .actor(AllowlistBoard::default())
                .actor(WakeLog::default())
                .actor(SenderKelCatalog::default())
                .actor_with(move |ctx| {
                    let verifier: ExnExternalSenderVerifier<LiveSenderKelLookup> =
                        ExnExternalSenderVerifier {
                            directory_kels: LiveSenderKelLookup {
                                catalog: ctx.actor::<SenderKelCatalog, _>(),
                            },
                            gateway_aids,
                            min_external_sender_witnesses: min_witnesses,
                            max_past_age_s: 300,
                            max_future_drift_s: 60,
                            clock: fixed_relay_clock,
                        };
                    let backend = MailboxBackend {
                        owners: FailSafeOwnershipResolver {
                            controllers: KnownDeviceOwners { owners },
                            allowlists: LiveAllowlistReader {
                                board: ctx.actor::<AllowlistBoard, _>(),
                            },
                        },
                        queue: InMemoryRelayQueue::new(relay_table),
                        wakes: WakeSink {
                            log: ctx.actor::<WakeLog, _>(),
                        },
                    }
                    .with_external(verifier);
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

        Ok(Self {
            mailboxes: app.virtual_actors::<DeviceMailboxActor, DeviceNodeAid, _>(),
            allowlists: app.actor::<AllowlistBoard, _>(),
            directory_kels: app.actor::<SenderKelCatalog, _>(),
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

    async fn shutdown(self) -> TestOutcome {
        (self.stop)().await
    }
}

struct WitnessedExternalSender {
    aid: ControllerAid,
    current_key: kel_fixtures::ControllerKey,
    next_key: kel_fixtures::ControllerKey,
    icp_event: SerializedEvent,
    witness: WitnessKey,
    kel_frame: CesrFrame,
    kel: VerifiedKel,
}

impl WitnessedExternalSender {
    fn incept_witnessed(seed_base: u8) -> Result<Self, Box<dyn Error>> {
        let witness = witness_key(40)?;
        let current_key = controller_key(seed_base)?;
        let next_key = controller_key(seed_base.wrapping_add(1))?;
        let icp_event = inception(&current_key, &next_key, WitnessSet::of(&[&witness], 1))?;
        let aid = subject_of(&icp_event);
        let kel_frame = signed_frame(&icp_event, &current_key, &[witness.receipt(&icp_event, 0)?])?;
        let kel = Verifier::new(VerificationPolicy::standard().min_witnesses(1))
            .verify_kel_stream(kel_frame.as_bytes())?;
        Ok(Self {
            aid,
            current_key,
            next_key,
            icp_event,
            witness,
            kel_frame,
            kel,
        })
    }

    fn incept_unwitnessed(seed_base: u8) -> Result<Self, Box<dyn Error>> {
        let witness = witness_key(40)?;
        let current_key = controller_key(seed_base)?;
        let next_key = controller_key(seed_base.wrapping_add(1))?;
        let icp_event = inception(&current_key, &next_key, WitnessSet::none())?;
        let aid = subject_of(&icp_event);
        let kel_frame = signed_frame(&icp_event, &current_key, &[])?;
        let kel = Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(kel_frame.as_bytes())?;
        Ok(Self {
            aid,
            current_key,
            next_key,
            icp_event,
            witness,
            kel_frame,
            kel,
        })
    }

    fn rotated_kel(
        &self,
        reserve_seed: u8,
    ) -> Result<(kel_fixtures::ControllerKey, VerifiedKel), Box<dyn Error>> {
        let third = controller_key(reserve_seed)?;
        let rot = kel_fixtures::rotation(kel_fixtures::RotationSpec {
            subject: &self.aid,
            prior: self.icp_event.said(),
            sn: 1,
            revealed: &self.next_key,
            next: &third,
            prior_witnesses: vec![self.witness.prefix()],
            removed_witnesses: vec![],
            witness_threshold: 1,
        })?;
        let rot_frame = signed_frame(&rot, &self.next_key, &[self.witness.receipt(&rot, 0)?])?;
        let stream = [self.kel_frame.as_bytes(), rot_frame.as_bytes()].concat();
        let kel = Verifier::new(VerificationPolicy::standard().min_witnesses(1))
            .verify_kel_stream(&stream)?;
        Ok((self.next_key.clone_like(reserve_seed.wrapping_sub(1))?, kel))
    }
}

trait CloneControllerKey {
    fn clone_like(&self, seed_byte: u8) -> Result<kel_fixtures::ControllerKey, Box<dyn Error>>;
}

impl CloneControllerKey for kel_fixtures::ControllerKey {
    fn clone_like(&self, seed_byte: u8) -> Result<kel_fixtures::ControllerKey, Box<dyn Error>> {
        controller_key(seed_byte)
    }
}

fn sign_external_delivery_exn(
    sender_aid: &ControllerAid,
    signer_key: &kel_fixtures::ControllerKey,
    owner_aid: &ControllerAid,
    datetime: &str,
    note: &str,
) -> Result<(CesrFrame, CommandSaid), Box<dyn Error>> {
    let schema = parse_said_qb64_str(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let exn = Exn::ipex_apply(
        sender_aid.as_identifier(),
        datetime,
        note,
        &schema,
        &SadBlock::verbatim(Cow::Borrowed("{}")),
        owner_aid.as_identifier(),
    )?;
    let serialized = exn.serialize()?;
    let command_said = CommandSaid::new(serialized.said().clone());
    let sig = signer_key.sign_indexed(serialized.as_bytes(), 0)?;
    let group = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let frame = CesrFrame::new(Bytes::from(serialized.frame_v1(&group)?))?;
    Ok((frame, command_said))
}

fn external_envelope(
    recipient: &DeviceNodeAid,
    sender: &ControllerAid,
    command_said: &CommandSaid,
    ciphertext_tag: u8,
) -> Result<MailboxEnqueue, Box<dyn Error>> {
    let mut env = mailbox_envelope_from(1, 1, ciphertext_tag)?;
    env.recipient_node = recipient.clone();
    env.sender_aid = SenderAid::from(sender.clone());
    env.command_said = command_said.clone();
    env.envelope_said = EnvelopeSaid::derive(&env.sealed_envelope)?;
    Ok(env)
}

#[tokio::test]
async fn h6_external_mailbox_gateway_auth_owner_slice_barrier_and_two_ciphertext_replay_across_ack()
-> TestOutcome {
    let owner = WitnessedExternalSender::incept_witnessed(21)?;
    let cold_sender = WitnessedExternalSender::incept_witnessed(31)?;
    let phone = device(1)?;
    let relay =
        RunningExternalRelay::start(BTreeMap::from([(phone.clone(), owner.aid.clone())])).await?;

    let (signed_exn, cmd_said) = sign_external_delivery_exn(
        &cold_sender.aid,
        &cold_sender.current_key,
        &owner.aid,
        DT_EXN_FRESH,
        "invite-1",
    )?;
    let inline_kel = Some(FrameBatch::new(vec![cold_sender.kel_frame.clone()])?);
    let env_1 = external_envelope(&phone, &cold_sender.aid, &cmd_said, 10)?;
    let env_2 = external_envelope(&phone, &cold_sender.aid, &cmd_said, 11)?;
    assert_ne!(env_1.envelope_said, env_2.envelope_said);

    verify_unpinned_and_owner_external_refusals(
        &relay,
        &phone,
        &owner,
        &env_1,
        &signed_exn,
        inline_kel.as_ref(),
    )
    .await?;
    verify_dedup_ack_and_two_ciphertext_replay_refusal(
        &relay,
        &phone,
        &env_1,
        &env_2,
        &signed_exn,
        inline_kel,
    )
    .await?;
    relay.shutdown().await
}

async fn verify_unpinned_and_owner_external_refusals(
    relay: &RunningExternalRelay,
    phone: &DeviceNodeAid,
    owner: &WitnessedExternalSender,
    env_1: &MailboxEnqueue,
    signed_exn: &CesrFrame,
    inline_kel: Option<&FrameBatch>,
) -> TestOutcome {
    let unpinned_ctx = call_ctx_of(&relay.unpinned_gateway.to_qb64())?;
    let req = ExternalMailboxEnqueue {
        envelope: env_1.clone(),
        proof: ExternalSenderProof {
            signed_exn: signed_exn.clone(),
            inline_sender_kel: inline_kel.cloned(),
        },
    };
    assert_eq!(
        within(
            relay
                .mailboxes
                .for_key(phone)
                .enqueue_external(unpinned_ctx, phone.clone(), req)
        )
        .await??,
        Err(RelayRefusal::UnauthorizedCaller)
    );

    // Owner controller signed `exn` submitted via `enqueue_external` is refused so OwnerController slice stays untouched.
    let (owner_exn, owner_cmd) = sign_external_delivery_exn(
        &owner.aid,
        &owner.current_key,
        &owner.aid,
        DT_EXN_FRESH,
        "owner-via-plane-b",
    )?;
    let owner_req = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &owner.aid, &owner_cmd, 12)?,
        proof: ExternalSenderProof {
            signed_exn: owner_exn,
            inline_sender_kel: Some(FrameBatch::new(vec![owner.kel_frame.clone()])?),
        },
    };
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let owner_answer = within(relay.mailboxes.for_key(phone).enqueue_external(
        gw_ctx,
        phone.clone(),
        owner_req,
    ))
    .await??;
    assert_eq!(owner_answer, Err(RelayRefusal::UnauthorizedCaller));
    Ok(())
}

async fn verify_dedup_ack_and_two_ciphertext_replay_refusal(
    relay: &RunningExternalRelay,
    phone: &DeviceNodeAid,
    env_1: &MailboxEnqueue,
    env_2: &MailboxEnqueue,
    signed_exn: &CesrFrame,
    inline_kel: Option<FrameBatch>,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let req_1 = ExternalMailboxEnqueue {
        envelope: env_1.clone(),
        proof: ExternalSenderProof {
            signed_exn: signed_exn.clone(),
            inline_sender_kel: inline_kel.clone(),
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            req_1.clone()
        ))
        .await??,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Enqueued,
        })
    );
    // Retrying exact same `envelope_1` while queued returns `Deduplicated`.
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            req_1
        ))
        .await??,
        Ok(RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Deduplicated,
        })
    );

    // Device fetches & ACKs `envelope_1`, deleting it from the mailbox.
    let phone_ctx = call_ctx_of(&phone.to_qb64())?;
    let fetch = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(8)?,
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).ack_up_to(
            phone_ctx.clone(),
            phone.clone(),
            MailboxSeq::FIRST
        ))
        .await??,
        Ok(RelayAckReceipt {
            acked_through: MailboxSeq::FIRST,
        })
    );

    // H6 Defect-Inversion: `envelope_2` (distinct ciphertext & SAID) reusing the same `signed_exn` MUST fail closed!
    let req_2 = ExternalMailboxEnqueue {
        envelope: env_2.clone(),
        proof: ExternalSenderProof {
            signed_exn: signed_exn.clone(),
            inline_sender_kel: inline_kel,
        },
    };
    assert_eq!(
        within(
            relay
                .mailboxes
                .for_key(phone)
                .enqueue_external(gw_ctx, phone.clone(), req_2)
        )
        .await??,
        Err(RelayRefusal::ReplayedExternalExn)
    );
    let batch = within(
        relay
            .mailboxes
            .for_key(phone)
            .fetch_batch(phone_ctx, phone.clone(), fetch),
    )
    .await???;
    assert_eq!(batch.items(), []);
    Ok(())
}

#[tokio::test]
async fn b3_cold_vs_allowlisted_external_sender_kel_and_freshness_rules() -> TestOutcome {
    let owner_root = RootController::incept(51)?;
    let trusted_partner = WitnessedExternalSender::incept_witnessed(61)?;
    let phone = device(2)?;

    let mut directory = KeptDirectory::of(&owner_root);
    let add_partner = owner_root.replies(
        ADD,
        TRUSTED_MAILBOX_SENDER_ROLE,
        trusted_partner.aid.as_identifier(),
        1,
    )?;
    directory.publish(&add_partner, owner_root.key_state()?)?;

    let relay =
        RunningExternalRelay::start(BTreeMap::from([(phone.clone(), owner_root.aid.clone())]))
            .await?;
    within(relay.allowlists.put(
        owner_root.aid.clone(),
        directory.state.trusted_mailbox_senders(),
    ))
    .await??;

    Box::pin(verify_cold_zero_witness_and_bad_timestamps(
        &relay,
        &phone,
        &owner_root.aid,
    ))
    .await?;
    Box::pin(verify_valid_cold_sender_charges_open_external_quota(
        &relay,
        &phone,
        &owner_root.aid,
    ))
    .await?;
    Box::pin(
        verify_allowlisted_refuses_inline_fallback_and_uses_trusted_slice(
            &relay,
            &phone,
            &owner_root.aid,
            &trusted_partner,
        ),
    )
    .await?;
    relay.shutdown().await
}

async fn verify_cold_zero_witness_and_bad_timestamps(
    relay: &RunningExternalRelay,
    phone: &DeviceNodeAid,
    owner_aid: &ControllerAid,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;

    // (b) 0-witness self-minted `inline_sender_kel` is refused with `InvalidExternalSenderProof` and 0 quota charged!
    let sybil = WitnessedExternalSender::incept_unwitnessed(71)?;
    let (sybil_exn, sybil_cmd) = sign_external_delivery_exn(
        &sybil.aid,
        &sybil.current_key,
        owner_aid,
        DT_EXN_FRESH,
        "sybil",
    )?;
    let sybil_req = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &sybil.aid, &sybil_cmd, 20)?,
        proof: ExternalSenderProof {
            signed_exn: sybil_exn,
            inline_sender_kel: Some(FrameBatch::new(vec![sybil.kel_frame])?),
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            sybil_req
        ))
        .await??,
        Err(RelayRefusal::InvalidExternalSenderProof)
    );

    // (c) Stale and far-future `exn` timestamps outside `[now - 300s, now + 60s]` fail `StaleOrFutureExternalExn`.
    let cold_a = WitnessedExternalSender::incept_witnessed(75)?;
    let cold_a_kel = Some(FrameBatch::new(vec![cold_a.kel_frame.clone()])?);
    for (bad_dt, tag) in [(DT_EXN_STALE, 21_u8), (DT_EXN_FUTURE, 22_u8)] {
        let (bad_exn, bad_cmd) = sign_external_delivery_exn(
            &cold_a.aid,
            &cold_a.current_key,
            owner_aid,
            bad_dt,
            "clock",
        )?;
        let bad_req = ExternalMailboxEnqueue {
            envelope: external_envelope(phone, &cold_a.aid, &bad_cmd, tag)?,
            proof: ExternalSenderProof {
                signed_exn: bad_exn,
                inline_sender_kel: cold_a_kel.clone(),
            },
        };
        assert_eq!(
            within(relay.mailboxes.for_key(phone).enqueue_external(
                gw_ctx.clone(),
                phone.clone(),
                bad_req
            ))
            .await??,
            Err(RelayRefusal::StaleOrFutureExternalExn)
        );
    }
    Ok(())
}

async fn verify_valid_cold_sender_charges_open_external_quota(
    relay: &RunningExternalRelay,
    phone: &DeviceNodeAid,
    owner_aid: &ControllerAid,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let cold_a = WitnessedExternalSender::incept_witnessed(75)?;
    let cold_a_kel = Some(FrameBatch::new(vec![cold_a.kel_frame.clone()])?);

    // (a) Valid witnessed cold external sender succeeds and fills the 1-envelope `OpenExternal` slice!
    let (ok_exn, ok_cmd) = sign_external_delivery_exn(
        &cold_a.aid,
        &cold_a.current_key,
        owner_aid,
        DT_EXN_FRESH,
        "cold-ok",
    )?;
    let ok_req = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &cold_a.aid, &ok_cmd, 23)?,
        proof: ExternalSenderProof {
            signed_exn: ok_exn,
            inline_sender_kel: cold_a_kel,
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            ok_req
        ))
        .await??
        .map(|r| r.disposition),
        Ok(EnqueueDisposition::Enqueued)
    );

    // Second cold sender proves `OpenExternal` quota was charged (`ExternalQuotaExceeded`).
    let cold_b = WitnessedExternalSender::incept_witnessed(79)?;
    let (b_exn, b_cmd) = sign_external_delivery_exn(
        &cold_b.aid,
        &cold_b.current_key,
        owner_aid,
        DT_EXN_FRESH,
        "cold-2",
    )?;
    let b_req = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &cold_b.aid, &b_cmd, 24)?,
        proof: ExternalSenderProof {
            signed_exn: b_exn,
            inline_sender_kel: Some(FrameBatch::new(vec![cold_b.kel_frame])?),
        },
    };
    assert_eq!(
        within(
            relay
                .mailboxes
                .for_key(phone)
                .enqueue_external(gw_ctx, phone.clone(), b_req)
        )
        .await??,
        Err(RelayRefusal::ExternalQuotaExceeded)
    );
    Ok(())
}

async fn verify_allowlisted_refuses_inline_fallback_and_uses_trusted_slice(
    relay: &RunningExternalRelay,
    phone: &DeviceNodeAid,
    owner_aid: &ControllerAid,
    partner: &WitnessedExternalSender,
) -> TestOutcome {
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let (active_rot_key, updated_log) = partner.rotated_kel(63)?;

    // (d1) Allowlisted sender absent from `directory_kels`, presenting pre-rotation `sn=0` `inline_sender_kel` -> REFUSED!
    let (retired_exn, retired_cmd) = sign_external_delivery_exn(
        &partner.aid,
        &partner.current_key,
        owner_aid,
        DT_EXN_FRESH,
        "pre-rotation-attack",
    )?;
    let inline_attack = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &partner.aid, &retired_cmd, 30)?,
        proof: ExternalSenderProof {
            signed_exn: retired_exn.clone(),
            inline_sender_kel: Some(FrameBatch::new(vec![partner.kel_frame.clone()])?),
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            inline_attack.clone()
        ))
        .await??,
        Err(RelayRefusal::SenderKeyStateUnavailable)
    );

    // (d2) `directory_kels` present with `WitnessTailStatus::PendingTail` -> REFUSED `SenderKeyStateUnavailable`!
    within(relay.directory_kels.put(
        partner.aid.clone(),
        Box::new(partner.kel.clone()),
        WitnessTailStatus::PendingTail {
            highest_seen_sn: SequenceNo::new(1),
        },
    ))
    .await??;
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            inline_attack
        ))
        .await??,
        Err(RelayRefusal::SenderKeyStateUnavailable)
    );

    // (d3) `directory_kels` updated to rotated `sn=1` `Clean`: retired `sn=0` sig fails, `sn=1` sig reaches `TrustedAllowlisted`!
    within(relay.directory_kels.put(
        partner.aid.clone(),
        Box::new(updated_log),
        WitnessTailStatus::Clean,
    ))
    .await??;
    let stale_after_rot = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &partner.aid, &retired_cmd, 30)?,
        proof: ExternalSenderProof {
            signed_exn: retired_exn,
            inline_sender_kel: None,
        },
    };
    assert_eq!(
        within(relay.mailboxes.for_key(phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            stale_after_rot
        ))
        .await??,
        Err(RelayRefusal::InvalidExternalSenderProof)
    );
    let (fresh_rot_exn, fresh_rot_cmd) = sign_external_delivery_exn(
        &partner.aid,
        &active_rot_key,
        owner_aid,
        DT_EXN_FRESH,
        "rotated-partner-ok",
    )?;
    let trusted_ok = ExternalMailboxEnqueue {
        envelope: external_envelope(phone, &partner.aid, &fresh_rot_cmd, 31)?,
        proof: ExternalSenderProof {
            signed_exn: fresh_rot_exn,
            inline_sender_kel: None,
        },
    };
    assert_eq!(
        within(
            relay
                .mailboxes
                .for_key(phone)
                .enqueue_external(gw_ctx, phone.clone(), trusted_ok)
        )
        .await??
        .map(|r| r.disposition),
        Ok(EnqueueDisposition::Enqueued)
    );
    within(relay.directory_kels.remove(partner.aid.clone())).await??;
    Ok(())
}

#[derive(Default)]
struct WithdrawalLog {
    recorded: Vec<RecordDeviceWithdrawal>,
}

#[bombay::actor]
impl WithdrawalLog {
    fn push(&mut self, item: RecordDeviceWithdrawal) {
        self.recorded.push(item);
    }

    fn all(&self) -> Vec<RecordDeviceWithdrawal> {
        self.recorded.clone()
    }
}

#[derive(Clone)]
struct WithdrawalRecorder {
    log: ActorRef<WithdrawalLog>,
    enforcement: WithdrawalEnforcement,
}

impl Service<RecordDeviceWithdrawal, StoreFault> for WithdrawalRecorder {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        recorder: Self,
        operation: RecordDeviceWithdrawal,
    ) -> Outcome<RecordDeviceWithdrawal, StoreFault> {
        match recorder.log.push(operation.clone()).await {
            Ok(()) => Outcome::Completed(recorder.enforcement),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Default)]
struct CutNoticeLog {
    notices: Vec<RegistrarCutNotice>,
}

#[bombay::actor]
impl CutNoticeLog {
    fn push(&mut self, notice: RegistrarCutNotice) {
        self.notices.push(notice);
    }

    fn all(&self) -> Vec<RegistrarCutNotice> {
        self.notices.clone()
    }
}

#[derive(Clone)]
struct CutNoticeRecorder {
    log: ActorRef<CutNoticeLog>,
}

impl Service<AnnounceRegistrarCut, StoreFault> for CutNoticeRecorder {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        recorder: Self,
        operation: AnnounceRegistrarCut,
    ) -> Outcome<AnnounceRegistrarCut, StoreFault> {
        match recorder.log.push(operation.notice.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

#[derive(Clone)]
struct SingleControllerKeyState {
    controller: ControllerAid,
    snapshot: KeyStateSnapshot,
}

impl Service<ResolveControllerKeyState, StoreFault> for SingleControllerKeyState {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        known: Self,
        operation: ResolveControllerKeyState,
    ) -> impl Future<Output = Outcome<ResolveControllerKeyState, StoreFault>> + Send + 'static {
        ready(if operation.controller == known.controller {
            Outcome::Completed(ResolvedControllerState::clean(known.snapshot))
        } else {
            Outcome::Rejected {
                operation,
                reason: StoreFault::new(io::Error::other("unknown controller")),
            }
        })
    }
}

/// A registrar over in-memory hosting whose revocation sink reports `enforcement` for every
/// withdrawal, recording withdrawals and announced cuts.
async fn start_cut_registrar(
    controller: &RootController,
    enforcement: WithdrawalEnforcement,
) -> Result<RunningCutRegistrar, Box<dyn Error>> {
    let capacity = MailboxCapacity::new(8)?;
    let store_cfg =
        StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let limit = DirectoryEntryLimit::new(NonZeroU32::new(32).ok_or("non-zero")?);
    let handle_family = protocol_family("selo-handle")?;
    let dir_family = protocol_family("selo-bada-directory")?;
    let key_states = SingleControllerKeyState {
        controller: controller.aid.clone(),
        snapshot: controller.key_state()?,
    };

    let app = within(
        App::new()
            .mailbox_capacity(capacity)
            .store(store_cfg)
            .actor(AggregateHosting::new(HandleEntity).family(handle_family))
            .actor(AggregateHosting::new(BadaDirectoryEntity).family(dir_family))
            .actor(WithdrawalLog::default())
            .actor(CutNoticeLog::default())
            .actor_with(move |ctx| {
                let backend = RegistrarBackend::new(
                    ctx.entities::<HandleEntity, _>(),
                    ctx.entities::<BadaDirectoryEntity, _>(),
                    key_states,
                    limit,
                )
                .with_revocations(WithdrawalRecorder {
                    log: ctx.actor::<WithdrawalLog, _>(),
                    enforcement,
                })
                .with_cut_announcer(CutNoticeRecorder {
                    log: ctx.actor::<CutNoticeLog, _>(),
                });
                RegistrarWorker::new(capacity)
                    .stop_on_shutdown()
                    .with_interpreter(move || backend.clone())
            })
            .actor_with(|ctx| {
                RegistrarIngress::new(ctx.actor::<StopOnShutdown<RegistrarWorker>, _>())
            })
            .start(),
    )
    .await??;
    Ok(RunningCutRegistrar {
        ingress: app.actor::<RegistrarIngress, _>(),
        withdrawals: app.actor::<WithdrawalLog, _>(),
        cuts: app.actor::<CutNoticeLog, _>(),
        app: app.into_lifecycle(),
    })
}

struct RunningCutRegistrar {
    app: AppLifecycle<()>,
    ingress: ActorRef<RegistrarIngress>,
    withdrawals: ActorRef<WithdrawalLog>,
    cuts: ActorRef<CutNoticeLog>,
}

#[tokio::test]
async fn registrar_backend_with_cut_announcer_records_withdrawal_and_announces_cut_notice()
-> TestOutcome {
    let mut alice = RootController::incept(91)?;
    alice.rotate()?;
    let device_holder = RootController::incept(95)?;
    let withdrawn_device = DeviceNodeAid::new(device_holder.identifier())?;
    let registrar = start_cut_registrar(&alice, WithdrawalEnforcement::Withdrawn).await?;

    verify_add_then_cut_announces_registrar_cut_notice(
        &registrar.ingress,
        &registrar.withdrawals,
        &registrar.cuts,
        &alice,
        &withdrawn_device,
    )
    .await?;
    within(registrar.app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn registrar_never_announces_a_cut_its_revocation_sink_did_not_withdraw() -> TestOutcome {
    for enforcement in [
        WithdrawalEnforcement::ForeignDevice,
        WithdrawalEnforcement::Unverified,
    ] {
        let mut alice = RootController::incept(91)?;
        alice.rotate()?;
        let device_holder = RootController::incept(95)?;
        let device = DeviceNodeAid::new(device_holder.identifier())?;
        let registrar = start_cut_registrar(&alice, enforcement).await?;

        for (route, second) in [(ADD, 1), (CUT, 2)] {
            let reply =
                alice.replies(route, DEVICE_DIRECTORY_ROLE, device.as_identifier(), second)?;
            within(
                registrar
                    .ingress
                    .publish_directory(DeviceDirectoryPublication {
                        controller: alice.aid.clone(),
                        root_signed_reply: reply,
                    }),
            )
            .await???;
        }
        assert_eq!(
            within(registrar.withdrawals.all()).await??,
            [RecordDeviceWithdrawal {
                controller: alice.aid.clone(),
                device: device.clone(),
            }],
            "{enforcement:?}: the cut must still reach the revocation sink"
        );
        assert_eq!(
            within(registrar.cuts.all()).await??,
            [],
            "{enforcement:?}: a cut the sink did not withdraw must not be announced"
        );
        within(registrar.app.shutdown()).await??;
    }
    Ok(())
}

async fn verify_add_then_cut_announces_registrar_cut_notice(
    ingress: &ActorRef<RegistrarIngress>,
    withdrawals: &ActorRef<WithdrawalLog>,
    cuts: &ActorRef<CutNoticeLog>,
    alice: &RootController,
    withdrawn_device: &DeviceNodeAid,
) -> TestOutcome {
    let add_reply = alice.replies(
        ADD,
        DEVICE_DIRECTORY_ROLE,
        withdrawn_device.as_identifier(),
        1,
    )?;
    within(ingress.publish_directory(DeviceDirectoryPublication {
        controller: alice.aid.clone(),
        root_signed_reply: add_reply,
    }))
    .await???;
    assert_eq!(within(withdrawals.all()).await??, []);
    assert_eq!(within(cuts.all()).await??, []);

    let cut_reply = alice.replies(
        CUT,
        DEVICE_DIRECTORY_ROLE,
        withdrawn_device.as_identifier(),
        2,
    )?;
    let receipt = within(ingress.publish_directory(DeviceDirectoryPublication {
        controller: alice.aid.clone(),
        root_signed_reply: cut_reply,
    }))
    .await???;
    assert_eq!(
        receipt,
        BadaRevisionReceipt {
            controller: alice.aid.clone(),
            kel_sn: SequenceNo::new(1),
        }
    );
    assert_eq!(
        within(withdrawals.all()).await??,
        [RecordDeviceWithdrawal {
            controller: alice.aid.clone(),
            device: withdrawn_device.clone(),
        }]
    );
    assert_eq!(
        within(cuts.all()).await??,
        [RegistrarCutNotice::new(
            alice.aid.clone(),
            withdrawn_device.clone(),
            SequenceNo::new(1),
        )]
    );
    Ok(())
}

#[tokio::test]
async fn software_witness_signer_admits_mldsa65n_witness_and_verifies_receipts() -> TestOutcome {
    let app = start_kel_only_app().await?;
    let fixture = build_algorithm_fixture(KeyAlgorithm::MlDsa65, b"software-mldsa65n")?;
    let mut signer = SoftwareWitnessSigner::new(fixture.witness_pair)?;
    assert_eq!(signer.witness(), &fixture.witness_aid);
    assert_eq!(signer.witness().to_qb64().len(), 2_608);

    let proof = commit_for_witness(
        &app,
        &fixture.witness_aid,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &fixture.subject,
        &fixture.first_seen,
    )
    .await?;
    let outcome = settle_service(&mut signer, SignWitnessReceipt { proof }).await?;
    let completed_receipt = match outcome {
        Outcome::Completed(item) => item,
        Outcome::Rejected { reason, .. } => {
            return Err(format!("expected ML-DSA-65 receipt, got {reason:?}").into());
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    };
    let verified =
        verify_detached_against_inception(&fixture.receipted, &completed_receipt.receipt)?;
    assert_eq!(
        verified.witness_aids(),
        std::slice::from_ref(&fixture.witness_prefix)
    );
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn h4_pre_commit_witness_actor_4kib_guard_refuses_oversized_ixn_with_zero_kel_write()
-> TestOutcome {
    let witness = witness_key(40)?;
    let signer = SoftwareWitnessSigner::new(witness_pair(40)?)?;
    let limits = EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("non-zero quota")?,
        total: NonZeroU32::new(16).ok_or("non-zero total")?,
        time_to_live: Duration::from_secs(60),
    };
    let tables = within(
        App::new()
            .actor(InMemoryReceiptTable::default().stop_on_shutdown())
            .actor(InMemoryEscrowTable::new(limits).stop_on_shutdown())
            .start(),
    )
    .await??;
    let receipts = InMemoryReceiptStore::new(
        tables
            .endpoint::<StopOnShutdown<InMemoryReceiptTable>, _>()
            .ok_or("missing receipt endpoint")?,
    );
    let escrow = InMemoryEscrowStore::new(
        tables
            .endpoint::<StopOnShutdown<InMemoryEscrowTable>, _>()
            .ok_or("missing escrow endpoint")?,
    );
    let terms = WitnessCommitTerms {
        witness: witness.aid.clone(),
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: KelEventLimit::new(NonZeroU32::MAX),
    };
    let capacity = MailboxCapacity::new(8)?;
    let store_cfg =
        StoreConfig::new(Store::new(InMemoryStore::new())).codec(KelCborCodec::default());
    let app = within(
        App::new()
            .mailbox_capacity(capacity)
            .store(store_cfg)
            .actor(KelEntity)
            .actor_with(move |ctx| {
                let pipeline = WitnessReceipting {
                    gate: KelCommitGate::new(ctx.entities::<KelEntity, _>(), terms),
                    signer,
                    receipts,
                    escrow,
                };
                WitnessActor::new(capacity)
                    .with_max_signable_body_bytes(4_096)
                    .stop_on_shutdown()
                    .with_interpreter(move || pipeline.clone())
            })
            .actor_with(|ctx| {
                WitnessIngress::new(
                    ctx.actor::<StopOnShutdown<WitnessActor>, _>(),
                    fixed_relay_clock,
                )
            })
            .start(),
    )
    .await??;

    verify_4kib_guard_leaves_kel_at_sn0(
        &app.actor::<WitnessIngress, _>(),
        &app.entities::<KelEntity, _>(),
        &witness,
    )
    .await?;
    within(app.shutdown()).await??;
    within(tables.shutdown()).await??;
    Ok(())
}

async fn verify_4kib_guard_leaves_kel_at_sn0(
    ingress: &ActorRef<WitnessIngress>,
    logs: &Entities<KelEntity, InMemoryStore, KelCborCodec>,
    witness: &WitnessKey,
) -> TestOutcome {
    let (current, next) = (controller_key(15)?, controller_key(16)?);
    let icp = inception(&current, &next, WitnessSet::of(&[witness], 1))?;
    let subject = subject_of(&icp);
    let icp_frame = signed_frame(&icp, &current, &[])?;

    let icp_ack = within(ingress.submit(icp_frame)).await??;
    assert!(matches!(icp_ack, Ok(WitnessAck::Receipted { .. })));

    let big_ixn = build_oversized_ixn_frame(&icp, &subject, &current, 120)?;
    assert!(big_ixn.as_bytes().len() > 4_096);
    let refused = within(ingress.submit(big_ixn)).await??;
    assert_eq!(refused, Err(WitnessRefusal::InvalidEvent));
    assert_eq!(within(logs.get(subject).state()).await??.len(), 1);
    Ok(())
}

#[tokio::test]
async fn tel_registry_refuses_not_found_unanchored_sn_and_rollback_or_fork() -> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let mut issuer = IssuerControllerFixture::incept(b"tel-refusals-issuer")?;
    let holder = IssuerControllerFixture::incept(b"tel-refusals-holder")?;
    let (reg_said, vcp_sub, _) = stage_v1_vcp(&mut issuer, b"tel-refusal-reg")?;
    let pair = stage_v1_iss_and_rev(&mut issuer, &reg_said, &holder.identifier(), b"tel-fork")?;
    // Unknown issuer (`Outcome::Completed(None)`) returns `UnanchoredOrPendingKel`.
    assert_eq!(
        within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    // Store fault (`Outcome::Rejected`) on issuer KEL lookup maps to `Unavailable`.
    hub.set_kel_lookup_fault(true);
    assert_eq!(
        within(hub.ingress.submit_tel_frame(vcp_sub.clone())).await??,
        Err(TelRegistryRefusal::Unavailable)
    );
    hub.set_kel_lookup_fault(false);

    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;

    // Unknown registry returns NotFound.
    assert_eq!(
        within(hub.ingress.query_tel_status(TelStatusQuery {
            registry_said: reg_said.clone(),
            subject_said: pair.credential_said.clone(),
        }))
        .await??,
        Err(TelRegistryRefusal::NotFound)
    );

    // Wrong `anchoring_kel_sn` (pointing at `icp` sn=0 instead of sealing `ixn`) fails closed.
    let mut wrong_anchor = vcp_sub.clone();
    wrong_anchor.anchoring_kel_sn = SequenceNo::new(0);
    assert_eq!(
        within(hub.ingress.submit_tel_frame(wrong_anchor)).await??,
        Err(TelRegistryRefusal::UnanchoredOrPendingKel)
    );

    within(hub.ingress.submit_tel_frame(vcp_sub)).await???;
    // Submitting `rev` (`sn = 1`) before `iss` (`sn = 0`) is refused with `RollbackOrFork`.
    assert_eq!(
        within(hub.ingress.submit_tel_frame(pair.rev_submission)).await??,
        Err(TelRegistryRefusal::RollbackOrFork)
    );

    // Store fault during status lookup on an already-hosted registry also maps to `Unavailable`.
    hub.set_kel_lookup_fault(true);
    assert_eq!(
        within(hub.ingress.query_tel_status(TelStatusQuery {
            registry_said: reg_said,
            subject_said: pair.credential_said,
        }))
        .await??,
        Err(TelRegistryRefusal::Unavailable)
    );
    hub.set_kel_lookup_fault(false);
    hub.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h5_oauth_grant_ingress_sixteen_concurrent_redemptions_yield_single_winner() -> TestOutcome
{
    let hub = RunningOAuthHub::start_with_clock(fixed_relay_clock).await?;
    let controller = RootController::incept(83)?;
    let key_said = EventSaid::new(
        controller
            .key_state()?
            .view()
            .latest_said()
            .clone()
            .into_static(),
    );
    let gw_ctx = call_ctx_of(&hub.pinned_gateway.to_qb64())?;
    within(hub.ingress.issue_auth_code(
        gw_ctx.clone(),
        sample_auth_code_request("race-16-code", &controller.aid, &key_said, 120),
    ))
    .await???;

    let barrier = Arc::new(Barrier::new(16));
    let mut tasks = Vec::with_capacity(16);
    for worker_idx in 0_u8..16 {
        let ingress = hub.ingress.clone();
        let ctx = gw_ctx.clone();
        let gate = Arc::clone(&barrier);
        let red_id = command_said_from_tag(&[b"race-16-".as_slice(), &[worker_idx]].concat())?;
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            let outcome = ingress
                .redeem_auth_code(
                    ctx,
                    RedeemAuthCodeRpcRequest {
                        redemption_id: red_id.clone(),
                        code_hash_b64: "race-16-code".to_owned(),
                        client_id: "selo-enterprise-web".to_owned(),
                        redirect_uri: "https://app.selo.example/cb".to_owned(),
                        pkce_code_verifier: PKCE_VERIFIER.to_owned(),
                    },
                )
                .await;
            (red_id, outcome)
        }));
    }

    assert_sixteen_redemption_outcomes(&hub, &gw_ctx, tasks).await?;
    hub.shutdown().await
}

async fn assert_sixteen_redemption_outcomes(
    hub: &RunningOAuthHub,
    gw_ctx: &CallContext,
    tasks: Vec<
        tokio::task::JoinHandle<(
            CommandSaid,
            Result<selo_actors::AuthCodeRedemptionAnswer, bombay::prelude::LocalCallError>,
        )>,
    >,
) -> TestOutcome {
    let mut winners = Vec::new();
    let mut already_redeemed = 0_usize;
    for handle in tasks {
        let (red_id, res) = within(handle).await??;
        match res? {
            Ok(grant) => winners.push((red_id, grant)),
            Err(OAuthGrantRpcRefusal::AlreadyRedeemed) => already_redeemed += 1,
            Err(other) => return Err(format!("unexpected race refusal: {other:?}").into()),
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(already_redeemed, 15);
    let (win_id, win_grant) = &winners[0];
    let retried = within(hub.ingress.redeem_auth_code(
        gw_ctx.clone(),
        RedeemAuthCodeRpcRequest {
            redemption_id: win_id.clone(),
            code_hash_b64: "race-16-code".to_owned(),
            client_id: "selo-enterprise-web".to_owned(),
            redirect_uri: "https://app.selo.example/cb".to_owned(),
            pkce_code_verifier: PKCE_VERIFIER.to_owned(),
        },
    ))
    .await???;
    assert_eq!(&retried, win_grant);
    Ok(())
}

#[tokio::test]
async fn b3_external_mailbox_rejects_missing_inline_kel_wrong_owner_and_mismatched_command_said()
-> TestOutcome {
    let owner = WitnessedExternalSender::incept_witnessed(41)?;
    let bystander = WitnessedExternalSender::incept_witnessed(43)?;
    let cold = WitnessedExternalSender::incept_witnessed(45)?;
    let phone = device(4)?;
    let relay =
        RunningExternalRelay::start(BTreeMap::from([(phone.clone(), owner.aid.clone())])).await?;
    let gw_ctx = call_ctx_of(&relay.pinned_gateway.to_qb64())?;
    let inline_kel = Some(FrameBatch::new(vec![cold.kel_frame.clone()])?);

    // 1. Unknown cold sender with `inline_sender_kel: None` -> `SenderKeyStateUnavailable`.
    let (ok_exn, ok_cmd) = sign_external_delivery_exn(
        &cold.aid,
        &cold.current_key,
        &owner.aid,
        DT_EXN_FRESH,
        "no-kel",
    )?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            ExternalMailboxEnqueue {
                envelope: external_envelope(&phone, &cold.aid, &ok_cmd, 40)?,
                proof: ExternalSenderProof {
                    signed_exn: ok_exn.clone(),
                    inline_sender_kel: None,
                },
            },
        ))
        .await??,
        Err(RelayRefusal::SenderKeyStateUnavailable)
    );

    // 2. `exn.said != envelope.command_said` -> `InvalidExternalSenderProof`.
    let mismatched_cmd = command_said_from_tag(b"forged-command-said")?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue_external(
            gw_ctx.clone(),
            phone.clone(),
            ExternalMailboxEnqueue {
                envelope: external_envelope(&phone, &cold.aid, &mismatched_cmd, 41)?,
                proof: ExternalSenderProof {
                    signed_exn: ok_exn,
                    inline_sender_kel: inline_kel.clone(),
                },
            },
        ))
        .await??,
        Err(RelayRefusal::InvalidExternalSenderProof)
    );

    // 3. `exn` `a.i` names `bystander` instead of `owner` -> `InvalidExternalSenderProof`.
    let (wrong_owner_exn, wrong_owner_cmd) = sign_external_delivery_exn(
        &cold.aid,
        &cold.current_key,
        &bystander.aid,
        DT_EXN_FRESH,
        "wrong-recipient-owner",
    )?;
    assert_eq!(
        within(relay.mailboxes.for_key(&phone).enqueue_external(
            gw_ctx,
            phone.clone(),
            ExternalMailboxEnqueue {
                envelope: external_envelope(&phone, &cold.aid, &wrong_owner_cmd, 42)?,
                proof: ExternalSenderProof {
                    signed_exn: wrong_owner_exn,
                    inline_sender_kel: inline_kel,
                },
            },
        ))
        .await??,
        Err(RelayRefusal::InvalidExternalSenderProof)
    );
    relay.shutdown().await
}

struct StagedHistoricalBlidSequence {
    registry_said: EventSaid,
    blid_1: EventSaid,
    blid_2: EventSaid,
    head_said: EventSaid,
    rip_submission: TelFrameSubmission,
    upd_1_submission: TelFrameSubmission,
    bup_2_submission: TelFrameSubmission,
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

fn stage_blindable_upd_disclosing_blid(
    issuer: &mut IssuerControllerFixture,
    rip_said: &Said<'static>,
    tag: &[u8],
) -> Result<(Said<'static>, EventSaid, TelFrameSubmission), Box<dyn Error>> {
    let acdc_1 = said_from_tag(&[tag, b"-acdc-1"].concat())?;
    let uuid_1 = salt256_from(&[tag, b"-uuid-1"].concat())?;
    let blid_1_raw = BlidAttributeBlock {
        uuid: uuid_1.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_1.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let upd_1 = BoundStateUpdateBuilder::new(rip_said.clone(), 1, rip_said.clone(), DT_TEL_ISS)
        .acdc(acdc_1.clone())
        .state(TransactionState::new(Cow::Borrowed("issued"))?)
        .build()?;
    let upd_1_said = upd_1.said().clone();
    let single_quad = BlindedStateQuadruple {
        blid: blid_1_raw.as_matter().clone(),
        uuid: uuid_1,
        acdc: said_as_noncer(&acdc_1)?,
        state: Labeler::from_text("issued")?,
    };
    let opening_group =
        BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&single_quad))?;
    let batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event: &upd_1,
            blinded: Some(&opening_group),
            bound: None,
        }],
    )?;
    issuer.append_interaction(&batch.anchored_interaction.interaction_frame)?;
    Ok((
        upd_1_said,
        EventSaid::new(blid_1_raw),
        TelFrameSubmission {
            issuer: issuer.aid.clone(),
            anchoring_kel_sn: batch.anchored_interaction.sn,
            tel_frame: batch.tel_frames[0].clone(),
        },
    ))
}

fn stage_blindable_bup_at_sn2(
    issuer: &mut IssuerControllerFixture,
    rip_said: &Said<'static>,
    prior_said: &Said<'static>,
    tag: &[u8],
) -> Result<(EventSaid, EventSaid, TelFrameSubmission), Box<dyn Error>> {
    let acdc_2 = said_from_tag(&[tag, b"-acdc-2"].concat())?;
    let uuid_2 = salt256_from(&[tag, b"-uuid-2"].concat())?;
    let blid_2_raw = BlidAttributeBlock {
        uuid: uuid_2.clone(),
        disclosure: TransactionDisclosure {
            acdc: Some(acdc_2.clone()),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    }
    .blid(DigestCode::Blake3_256)?;
    let bup_2 = BlindedStateUpdateBuilder::new(
        rip_said.clone(),
        2,
        prior_said.clone(),
        DT_TEL_REV,
        blid_2_raw.clone(),
    )
    .build()?;
    let head_said = EventSaid::new(bup_2.said().clone());
    let single_quad = BlindedStateQuadruple {
        blid: blid_2_raw.as_matter().clone(),
        uuid: uuid_2,
        acdc: said_as_noncer(&acdc_2)?,
        state: Labeler::from_text("issued")?,
    };
    let opening_group =
        BlindedStateQuadruples::from_quadruples(std::slice::from_ref(&single_quad))?;
    let batch = stage_blindable_tel_batch(
        &mut issuer.ledger,
        &issuer.custody,
        &issuer.kel,
        &[BlindableTelBatchItem {
            event: &bup_2,
            blinded: Some(&opening_group),
            bound: None,
        }],
    )?;
    issuer.append_interaction(&batch.anchored_interaction.interaction_frame)?;
    Ok((
        EventSaid::new(blid_2_raw),
        head_said,
        TelFrameSubmission {
            issuer: issuer.aid.clone(),
            anchoring_kel_sn: batch.anchored_interaction.sn,
            tel_frame: batch.tel_frames[0].clone(),
        },
    ))
}

fn stage_blindable_rip_upd_bup_two_blids(
    issuer: &mut IssuerControllerFixture,
    tag: &[u8],
) -> Result<StagedHistoricalBlidSequence, Box<dyn Error>> {
    let rip = BlindableRegistryInceptionBuilder::new(
        issuer.identifier(),
        salt128_from(&[tag, b"-rip"].concat())?,
        DT_TEL_ISS,
    )
    .build()?;
    let registry_said = EventSaid::new(rip.said().clone());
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
    let rip_submission = TelFrameSubmission {
        issuer: issuer.aid.clone(),
        anchoring_kel_sn: rip_batch.anchored_interaction.sn,
        tel_frame: rip_batch.tel_frames[0].clone(),
    };

    let (upd_1_said, blid_1, upd_1_submission) =
        stage_blindable_upd_disclosing_blid(issuer, rip.said(), tag)?;
    let (blid_2, head_said, bup_2_submission) =
        stage_blindable_bup_at_sn2(issuer, rip.said(), &upd_1_said, tag)?;
    Ok(StagedHistoricalBlidSequence {
        registry_said,
        blid_1,
        blid_2,
        head_said,
        rip_submission,
        upd_1_submission,
        bup_2_submission,
    })
}

#[tokio::test]
async fn r5_blindable_historical_superseded_blid_returns_superseded_while_unknown_blid_returns_not_found()
-> TestOutcome {
    let hub = RunningTelHub::start(4).await?;
    let mut issuer = IssuerControllerFixture::incept(b"r5-hist-blid-issuer")?;
    let seq = stage_blindable_rip_upd_bup_two_blids(&mut issuer, b"r5-hist-blid")?;
    hub.publish_issuer_kel(&issuer, WitnessTailStatus::Clean)
        .await?;

    within(hub.ingress.submit_tel_frame(seq.rip_submission)).await???;
    within(hub.ingress.submit_tel_frame(seq.upd_1_submission)).await???;
    let head_rec = within(hub.ingress.submit_tel_frame(seq.bup_2_submission)).await???;
    assert_eq!(head_rec.tel_sn, 2);
    assert_eq!(head_rec.tel_event_said, seq.head_said);

    let active = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: seq.registry_said.clone(),
        subject_said: seq.blid_2,
    }))
    .await???;
    assert_eq!(active.head.tel_sn, 2);
    assert_eq!(active.head.tel_event_said, seq.head_said);

    let never_disclosed_said = EventSaid::new(said_from_tag(b"r5-never-disclosed-blid")?);
    assert_eq!(
        within(hub.ingress.query_tel_status(TelStatusQuery {
            registry_said: seq.registry_said.clone(),
            subject_said: never_disclosed_said,
        }))
        .await??,
        Err(TelRegistryRefusal::NotFound)
    );

    let superseded = within(hub.ingress.query_tel_status(TelStatusQuery {
        registry_said: seq.registry_said,
        subject_said: seq.blid_1,
    }))
    .await??;
    assert_eq!(
        superseded,
        Err(TelRegistryRefusal::Superseded {
            head_sn: 2,
            head_said: seq.head_said,
        })
    );
    hub.shutdown().await
}

fn sign_mldsa65_controller_frame(
    event: &SerializedEvent,
    signer: &SoftwareKeyPair,
) -> Result<CesrFrame, Box<dyn Error>> {
    let sig = signer.sign_indexed(event.as_bytes(), 0, Some(0))?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let raw = event.frame_v1(&sigs, None)?;
    Ok(CesrFrame::new(Bytes::from(raw))?)
}

fn digest512_seal(bytes: &[u8]) -> Result<Seal<'static>, Box<dyn Error>> {
    let matter = digest(DigestCode::Blake3_512, bytes)?.into_static();
    Ok(Seal::Digest {
        d: Said::from_matter(matter),
    })
}

fn build_mldsa65_icp_and_63kib_ixn(
    witness_prefix: BasicPrefix<'static>,
) -> Result<(ControllerAid, CesrFrame, CesrFrame), Box<dyn Error>> {
    let current =
        SoftwareKeyPair::from_seed(KeyAlgorithm::MlDsa65, seed_from_tag(b"h4-mldsa-ctrl", 0)?)?;
    let next =
        SoftwareKeyPair::from_seed(KeyAlgorithm::MlDsa65, seed_from_tag(b"h4-mldsa-ctrl", 1)?)?;
    let icp = InceptionBuilder::new()
        .keys(vec![current.verifying_key()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![pq_pre_rotation_commitment(&next.verifying_key())?])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![witness_prefix])
        .witness_threshold(1)
        .build()?;
    let subject = subject_of(&icp);
    let icp_frame = sign_mldsa65_controller_frame(&icp, &current)?;

    let mut seals = Vec::with_capacity(660);
    for idx in 0_usize..660 {
        seals.push(digest512_seal(&idx.to_le_bytes())?);
    }
    let ixn = interaction(&icp, &subject, 1, seals)?;
    let ixn_frame = sign_mldsa65_controller_frame(&ixn, &current)?;
    Ok((subject, icp_frame, ixn_frame))
}

#[tokio::test]
async fn h4_witness_actor_body_limit_admits_63kib_body_with_mldsa65_attachment_crossing_64kib_frame()
-> TestOutcome {
    let witness = RunningWitnessApp::start(
        b"h4-mldsa65-boundary",
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
    )
    .await?;
    let (subject, icp_frame, ixn_frame) =
        build_mldsa65_icp_and_63kib_ixn(witness.witness_prefix.clone())?;

    let icp_ack = within(witness.ingress.submit(icp_frame)).await??;
    assert!(matches!(icp_ack, Ok(WitnessAck::Receipted { .. })));

    let parsed = Verifier::new(VerificationPolicy::standard())
        .parse_event_frame(ixn_frame.shared().clone())?;
    let body_len = parsed.body().len();
    let frame_len = ixn_frame.as_bytes().len();
    assert!(
        (62_500..=GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES).contains(&body_len),
        "expected signed body length in 62_500..=65_536, got {body_len}"
    );
    assert!(
        frame_len > GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES
            && frame_len <= HIGH_ASSURANCE_MAX_FRAME_BYTES,
        "expected total CESR frame length in 65_537..=131_072, got {frame_len}"
    );

    let ixn_ack = within(witness.ingress.submit(ixn_frame)).await??;
    assert!(
        matches!(ixn_ack, Ok(WitnessAck::Receipted { .. })),
        "63 KiB body with MlDsa65 attachment crossing 64 KiB frame must be receipted, got {ixn_ack:?}"
    );
    assert_eq!(within(witness.logs.get(subject).state()).await??.len(), 2);
    witness.shutdown().await
}
