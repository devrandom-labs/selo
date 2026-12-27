//! Wave `S4-B2` Stage-2 Red-Team adversarial & integration suite for `selo-node`:
//! 1. **GCP Cloud KMS Custody (`GcpKmsRawCustody`):**
//!    - Pure `verify_crc32c_and_normalize_signature` checks + CRC-32C corruption defect inversions;
//!    - Live loopback mock-HTTP (`endpoint_override`) `connect_and_verify` SPKI fetch &
//!      `expected_witness` pin verification (refusing mismatched witness AID, corrupted
//!      `pem_crc32c`, or unsupported RSA algorithm);
//!    - Live `asymmetric_sign` (`Service<SignEventBody, Infallible>` +
//!      `RemoteCustodyWitnessSigner<GcpKmsRawCustody>` + `ConfiguredWitnessSigner::GcpKms`) across
//!      `EC_SIGN_ED25519`, `EC_SIGN_P256_SHA256` (high-$S$ ASN.1 DER normalized to 64-byte
//!      `(R || low-S)`), and `PQ_SIGN_ML_DSA_65` (`~50 KiB` event body);
//!    - The service's 64 KiB cap on raw `AsymmetricSignRequest.data`, which holds for Ed25519
//!      and ML-DSA-65 alike, and a hub whose witness key has that cap refusing a larger event
//!      before it commits it;
//!    - Mandatory live HTTP CRC-32C corruption defect inversions (`verified_data_crc32c: false`,
//!      `verified_digest_crc32c: false`, and corrupted `signature_crc32c` all fail closed with
//!      `Outcome::Rejected` and NEVER emit a corrupt witness receipt!).
//! 2. **UDS Sidecar `SIGKILL` Crash Survival & `KmsHealthProbeActor` Recovery:**
//!    - Live `selo-kms-pkcs11` + `SoftHSMv2` signing via `UdsKmsRawCustody` &
//!      `ConfiguredWitnessSigner::UdsKms` + `KmsHealthProbeActor` (`Healthy` -> `SIGKILL` fails
//!      closed without crashing `selo-node` & transitions `Healthy -> Degraded` -> respawn at the
//!      same socket path transitions `Degraded -> Healthy` and recovers signing automatically!).
//! 3. **Meshed Fjall `selo-node` Hub Wiring (`TelRegistryIngress`, `OAuthGrantIngress`, &
//!    External Mailbox Delivery on `DeviceMailboxActor`):**
//!    - Started meshed Fjall `selo-node` (`--role all --gateway-aids ...`) exposes `selo.tel`,
//!      `selo.oauth_grants`, and `selo.relay::enqueue_external` over real mTLS Bombay mesh:
//!      end-to-end V1 TEL `vcp -> iss -> rev` + live `selo/tel/revoked` outbox topic wake,
//!      OAuth PAR `stage_par` + single-use `consume_par` + unpinned caller refusal, and cold
//!      witnessed external `exn` delivery + two-ciphertext `exn` replay rejection across ACK!

#[allow(
    dead_code,
    reason = "reuses shared deterministic mTLS certificate and seed helpers across node tests"
)]
mod mesh_support;

mod gateway_calls;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::ports::identity::{
    ActorName, AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallerSession,
    DelegationGrant, DeploymentId, DiscoveryEpoch, EvidenceClaims, ForwardingRefusal, GrantParent,
    HostedActor, HostingGrant, IdentityNameError, IssuerAuthority, NodeAid, PrincipalAid,
    ProtocolName, RequestBinding, TopicAuthorityRequest, TopicName, TopicPublicationBinding,
    VerificationEpoch,
};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{ActorRef, App};
use bombay::remote::{OwnedResponderAuthority, TopicRecv, TopicSubscriber};
use bytes::Bytes;
use cesr::core::matter::code::DigestCode;
use cesr::crypto::{SignatureAlgorithm, digest, verify};
use crc::{CRC_32_ISCSI, Crc};
use gateway_calls::{
    KnownDevices, blake3_32, build_external_envelope, current_keri_utc_datetime, parse_said_qb64,
    salt128_from, sign_external_exn,
};
use google_cloud_kms_v1::model::crypto_key_version::CryptoKeyVersionAlgorithm;
use google_cloud_kms_v1::model::{AsymmetricSignRequest, AsymmetricSignResponse, PublicKey};
use keri_events::{
    ConfigTrait, Issue, RegistryInception, RegistryInceptionFields, Revoke, Said, Seal, TelEvent,
    Toad,
};
use mesh_support::tls::{LoopbackTls, free_port};
use mesh_support::{
    Fallible, GATEWAY_SEED, HUB_SEED, PHONE_SEED, PUSH_SEED, TestOutcome, custody, infra_aid,
    infra_key, infra_node,
};
use p256::PublicKey as P256PublicKey;
use p256::ecdsa::{Signature as P256EcdsaSignature, SigningKey as P256SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use selo_actors::{
    CommitKelEvent, CommittedKelProof, DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, DeviceMailboxActor,
    GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES, KelCommitGate, KelEntity, KelEventLimit,
    OAuthGrantIngress, RemoteCustodyWitnessSigner, SignEventBody, SignWitnessReceipt,
    SignedWitnessReceipt, SoftwareWitnessSigner, TelRegistryIngress, WitnessAdmissionPolicy,
    WitnessCommitTerms, WitnessIngress, WitnessSigningRefusal,
};
use selo_bombay::{
    ConsumeParRpcRequest, DelegationAuthority, DelegationSource, EnqueueDisposition,
    ExternalMailboxEnqueue, ExternalSenderProof, FrameBatch, HIGH_ASSURANCE_MESH_WIRE_LIMITS,
    KelRangeLimit, KelRangeQuery, MailboxCursor, MailboxFetch, MailboxFetchLimit, MailboxSeq,
    MeshAuthority, OAuthGrantRpcRefusal, RelayRefusal, SeloIdentityError, SeloMeshConfig,
    SeloMeshIdentity, SeloTopic, SignedDelegationGrant, StageParRpcRequest, TelCesrRangeQuery,
    TelFrameSubmission, TelIlk, TelRangeLimit, TelRevokedNotice, TelStatusQuery, TelStreamCursor,
    TopicPublicationGrant, VerifiedKelDirectory, VerifiedTelRevokedNotice, WITNESS_PROTOCOL,
    WitnessAck, WitnessRefusal, bootstrap_witness_infra_aid, device_mesh_node,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, CesrFrame, ControllerAid, ControllerLedger, DeviceNodeAid,
    EventSaid, InceptionConfig, InfraNodeAid, IssueBuilder, KeyAlgorithm, KeyTransferability,
    KmsSignatureAlgorithm, RegistryInceptionBuilder, RevokeBuilder, SecretSeed, SequenceNo,
    Signer as _, SoftwareCustody, SoftwareKeyPair, delegate_incept, incept, interact,
    stage_v1_tel_event,
};
use selo_node::{
    ConfiguredWitnessSigner, DEFAULT_IDLE_PASSIVATION, DEFAULT_KEL_EVENT_LIMIT,
    DEFAULT_KEL_SNAPSHOT_CADENCE, GcpKmsConfig, GcpKmsRawCustody, HubNodeConfig, IssueGrantSpec,
    KmsCustodyError, KmsCustodyProbe, KmsCustodyStanding, KmsHealthProbeActor, NodeDurability,
    SignedGrantBundle, UdsKmsConfig, UdsKmsRawCustody, encode_grant_chain, issue_signed_grant,
    kel_hosting, save_grant_bundle, start_local_hub,
};
use selo_verify::{SELO_ORGANIZATION_SCHEMA_SAID, VerificationPolicy, VerifiedKel, Verifier};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

type SendableResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
type InfraClientMesh = SeloMeshIdentity<
    SoftwareKeyPair,
    Arc<VerifiedKelDirectory>,
    ClientGrants,
    ClientOutboundAuthority,
>;

const NODE_BIN: &str = env!("CARGO_BIN_EXE_selo-node");
const STEP_TIMEOUT: Duration = Duration::from_secs(20);
const DEPLOYMENT: &str = "selo-node-loopback";
const TENANT: &str = "selo-tenant";
const KMS_RESOURCE_ED25519: &str =
    "projects/selo-test/locations/global/keyRings/witness/cryptoKeys/ed25519/cryptoKeyVersions/1";
const KMS_RESOURCE_P256: &str =
    "projects/selo-test/locations/global/keyRings/witness/cryptoKeys/p256/cryptoKeyVersions/1";
const KMS_RESOURCE_MLDSA65: &str =
    "projects/selo-test/locations/global/keyRings/witness/cryptoKeys/mldsa65/cryptoKeyVersions/1";
const KMS_RESOURCE_RSA: &str =
    "projects/selo-test/locations/global/keyRings/witness/cryptoKeys/rsa/cryptoKeyVersions/1";
/// The most raw data Cloud KMS signs at once, whichever algorithm signs it
/// (<https://cloud.google.com/kms/docs/create-validate-signatures>).
const KMS_RAW_DATA_LIMIT: usize = 65_536;
const CRC32C_CALC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISCSI);

const DT_TEL_ISS: &str = "2026-04-01T10:03:00.000000+00:00";
const DT_TEL_REV: &str = "2026-04-02T12:00:00.000000+00:00";
const ORG_ATTRS_JSON: &str = "{\"display_name\":\"Selo Lab\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"selo-lab\",\"primary_domain\":\"selo.example\"}";

/// NIST P-256 subgroup order `n` (big-endian) for synthesizing malleable high-$S$ (`n - s`)
/// DER signatures like unnormalized Cloud KMS / OpenSSL ECDSA outputs.
const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Half of NIST P-256 subgroup order `n / 2` (big-endian).
const P256_HALF_ORDER_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

const MOCK_MODE_HONEST: u8 = 0;
const MOCK_MODE_UNVERIFIED_REQUEST_CRC: u8 = 1;
const MOCK_MODE_CORRUPTED_SIGNATURE_CRC: u8 = 2;
const MOCK_MODE_CORRUPTED_PEM_CRC: u8 = 3;

#[allow(
    deprecated,
    reason = "pure-ring TLS provider required because layer-isolation.sh bans aws-lc-rs"
)]
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

async fn within<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(STEP_TIMEOUT, Box::pin(work))
        .await
        .map_err(|_elapsed| format!("timed out after {STEP_TIMEOUT:?} in {label}").into())
}

async fn settle_service<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    label: &str,
    operation: Operation,
) -> Fallible<Outcome<Operation, Uncertainty>>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    within(label, Backend::run(backend.prepare(), operation)).await
}

fn crc32c_i64(bytes: &[u8]) -> i64 {
    i64::from(CRC32C_CALC.checksum(bytes))
}

fn seed_from_tag(tag: &[u8]) -> Fallible<SecretSeed> {
    let mut raw = blake3_32(tag)?;
    Ok(SecretSeed::from_bytes(&mut raw)?)
}

fn non_transferable_pair(
    algorithm: KeyAlgorithm,
    tag: &[u8],
) -> Fallible<(SoftwareKeyPair, InfraNodeAid)> {
    let pair = SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        KeyTransferability::NonTransferable,
        seed_from_tag(tag)?,
    )?;
    let aid = bootstrap_witness_infra_aid(&pair.verifying_key())?;
    Ok((pair, aid))
}

fn wrap_pem(label: &str, der: &[u8]) -> Fallible<String> {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in BASE64_STANDARD.encode(der).as_bytes().chunks(64) {
        writeln!(out, "{}", std::str::from_utf8(chunk)?)?;
    }
    writeln!(out, "-----END {label}-----")?;
    Ok(out)
}

fn ed25519_spki_pem(raw_pub_32: &[u8]) -> Fallible<String> {
    if raw_pub_32.len() != 32 {
        return Err(format!(
            "expected 32-byte Ed25519 public key, got {}",
            raw_pub_32.len()
        )
        .into());
    }
    let mut der = Vec::with_capacity(44);
    // RFC 8410 SubjectPublicKeyInfo prefix for OID 1.3.101.112 (`id-Ed25519`).
    der.extend_from_slice(&[
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    der.extend_from_slice(raw_pub_32);
    wrap_pem("PUBLIC KEY", &der)
}

fn ed25519_pkcs8_private_pem(seed_32: &[u8; 32]) -> Fallible<String> {
    let mut der = Vec::with_capacity(48);
    // RFC 8410 OneAsymmetricKey v1 DER prefix for OID 1.3.101.112 (`id-Ed25519`).
    der.extend_from_slice(&[
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(seed_32);
    wrap_pem("PRIVATE KEY", &der)
}

fn mldsa65_spki_pem(raw_pub_1952: &[u8]) -> Fallible<String> {
    if raw_pub_1952.len() != 1_952 {
        return Err(format!(
            "expected 1952-byte ML-DSA-65 public key, got {}",
            raw_pub_1952.len()
        )
        .into());
    }
    let mut der = Vec::with_capacity(1_974);
    // RFC 9881 SubjectPublicKeyInfo for OID 2.16.840.1.101.3.4.3.18 (`id-ml-dsa-65`).
    der.extend_from_slice(&[
        0x30, 0x82, 0x07, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x12, 0x03, 0x82, 0x07, 0xA1, 0x00,
    ]);
    der.extend_from_slice(raw_pub_1952);
    wrap_pem("PUBLIC KEY", &der)
}

fn subtract_p256_order_n(scalar_s: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut borrow = 0_u16;
    for idx in (0..32).rev() {
        let lhs = u16::from(P256_ORDER_N[idx]);
        let rhs = u16::from(scalar_s[idx]) + borrow;
        if lhs >= rhs {
            out[idx] = u8::try_from(lhs - rhs).unwrap_or(0);
            borrow = 0;
        } else {
            out[idx] = u8::try_from((lhs + 256) - rhs).unwrap_or(0);
            borrow = 1;
        }
    }
    out
}

fn asn1_positive_integer(raw_be_32: &[u8]) -> Vec<u8> {
    let trimmed = match raw_be_32.iter().position(|byte| *byte != 0) {
        Some(first_nonzero) => &raw_be_32[first_nonzero..],
        None => &[0_u8],
    };
    let needs_pad = trimmed.first().is_some_and(|msb| (*msb & 0x80) != 0);
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    out.push(u8::try_from(len).unwrap_or(0));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Encode a 64-byte `(R || S)` P-256 signature as ASN.1 DER with `S` intentionally flipped to
/// **high-$S$** (`S > n/2`), simulating unnormalized Cloud KMS `EC_SIGN_P256_SHA256` output.
fn encode_high_s_p256_der(raw_64: &[u8]) -> Vec<u8> {
    let r_bytes = &raw_64[..32];
    let s_bytes = &raw_64[32..64];
    let high_s = if s_bytes <= P256_HALF_ORDER_N.as_slice() {
        subtract_p256_order_n(s_bytes)
    } else {
        let mut already_high = [0_u8; 32];
        already_high.copy_from_slice(s_bytes);
        already_high
    };
    let r_tlv = asn1_positive_integer(r_bytes);
    let s_tlv = asn1_positive_integer(&high_s);
    let seq_len = r_tlv.len() + s_tlv.len();
    let mut der = Vec::with_capacity(2 + seq_len);
    der.push(0x30);
    der.push(u8::try_from(seq_len).unwrap_or(0));
    der.extend_from_slice(&r_tlv);
    der.extend_from_slice(&s_tlv);
    der
}

// ============================================================================
// 1. GCP Cloud KMS (`GcpKmsRawCustody`): Pure Helpers & Mock-HTTP Server
// ============================================================================

fn verify_pure_ed25519_crc32c_guards(payload: &[u8]) -> TestOutcome {
    let (ed_pair, ed_aid) = non_transferable_pair(KeyAlgorithm::Ed25519, b"gcp-pure-ed25519")?;
    let ed_sig = ed_pair.sign_unindexed(payload)?;
    let ed_raw = ed_sig.raw().to_vec();
    let ed_ok = AsymmetricSignResponse::new()
        .set_name(KMS_RESOURCE_ED25519)
        .set_signature(Bytes::from(ed_raw.clone()))
        .set_signature_crc32c(crc32c_i64(&ed_raw))
        .set_verified_data_crc32c(true);
    let normalized_ed = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::Ed25519,
        &ed_ok,
    )?;
    assert_eq!(normalized_ed, ed_raw);
    let ed_cigar = SignatureAlgorithm::Ed25519.cigar_from_raw(&normalized_ed)?;
    verify(ed_aid.as_basic_prefix().as_matter(), payload, &ed_cigar)?;

    let ed_unverified_data = ed_ok.clone().set_verified_data_crc32c(false);
    let unverified_err = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::Ed25519,
        &ed_unverified_data,
    );
    assert!(
        matches!(unverified_err, Err(KmsCustodyError::Checksum { .. })),
        "verified_data_crc32c=false must fail closed with Checksum, got {unverified_err:?}"
    );

    let ed_bad_sig_crc = ed_ok
        .clone()
        .set_signature_crc32c(crc32c_i64(&ed_raw) ^ 0x01);
    let bad_crc_err = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::Ed25519,
        &ed_bad_sig_crc,
    );
    assert!(
        matches!(bad_crc_err, Err(KmsCustodyError::Checksum { .. })),
        "corrupted signature_crc32c must fail closed with Checksum, got {bad_crc_err:?}"
    );

    let ed_missing_crc = ed_ok.set_or_clear_signature_crc32c(None::<i64>);
    let missing_crc_err = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::Ed25519,
        &ed_missing_crc,
    );
    assert!(
        matches!(missing_crc_err, Err(KmsCustodyError::Checksum { .. })),
        "missing signature_crc32c must fail closed with Checksum, got {missing_crc_err:?}"
    );
    Ok(())
}

fn verify_pure_p256_der_low_s_and_digest_crc_guards(payload: &[u8]) -> TestOutcome {
    let (p256_pair, p256_aid) = non_transferable_pair(KeyAlgorithm::Secp256r1, b"gcp-pure-p256")?;
    let p256_sig = p256_pair.sign_unindexed(payload)?;
    let high_s_der = encode_high_s_p256_der(p256_sig.raw());
    let p256_ok = AsymmetricSignResponse::new()
        .set_name(KMS_RESOURCE_P256)
        .set_signature(Bytes::from(high_s_der.clone()))
        .set_signature_crc32c(crc32c_i64(&high_s_der))
        .set_verified_digest_crc32c(true);
    let normalized_p256 = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::EcdsaP256LowS,
        &p256_ok,
    )?;
    assert_eq!(normalized_p256.len(), 64);
    assert!(&normalized_p256[32..64] <= P256_HALF_ORDER_N.as_slice());
    let p256_cigar = SignatureAlgorithm::Secp256r1.cigar_from_raw(&normalized_p256)?;
    verify(p256_aid.as_basic_prefix().as_matter(), payload, &p256_cigar)?;

    let p256_unverified_digest = p256_ok.set_verified_digest_crc32c(false);
    let p256_digest_err = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::EcdsaP256LowS,
        &p256_unverified_digest,
    );
    assert!(
        matches!(p256_digest_err, Err(KmsCustodyError::Checksum { .. })),
        "verified_digest_crc32c=false on P-256 must fail closed with Checksum, got {p256_digest_err:?}"
    );

    let garbage_der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    let bad_der_resp = AsymmetricSignResponse::new()
        .set_name(KMS_RESOURCE_P256)
        .set_signature(Bytes::from(garbage_der.clone()))
        .set_signature_crc32c(crc32c_i64(&garbage_der))
        .set_verified_digest_crc32c(true);
    let bad_der_err = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::EcdsaP256LowS,
        &bad_der_resp,
    );
    assert!(
        matches!(bad_der_err, Err(KmsCustodyError::MalformedSignature { .. })),
        "malformed ASN.1 DER signature must fail closed with MalformedSignature, got {bad_der_err:?}"
    );
    Ok(())
}

fn verify_pure_mldsa65_crc32c_guards(payload: &[u8]) -> TestOutcome {
    let (mldsa_pair, mldsa_aid) =
        non_transferable_pair(KeyAlgorithm::MlDsa65, b"gcp-pure-mldsa65")?;
    let mldsa_sig = mldsa_pair.sign_unindexed(payload)?;
    let mldsa_raw = mldsa_sig.raw().to_vec();
    assert_eq!(mldsa_raw.len(), 3_309);
    let mldsa_ok = AsymmetricSignResponse::new()
        .set_name(KMS_RESOURCE_MLDSA65)
        .set_signature(Bytes::from(mldsa_raw.clone()))
        .set_signature_crc32c(crc32c_i64(&mldsa_raw))
        .set_verified_data_crc32c(true);
    let normalized_mldsa = GcpKmsRawCustody::verify_crc32c_and_normalize_signature(
        KmsSignatureAlgorithm::MlDsa65,
        &mldsa_ok,
    )?;
    assert_eq!(normalized_mldsa.len(), 3_309);
    let mldsa_cigar = SignatureAlgorithm::from_verkey(*mldsa_pair.verifying_key().code())
        .ok_or("missing ML-DSA-65 SignatureAlgorithm")?
        .cigar_from_raw(&normalized_mldsa)?;
    verify(
        mldsa_aid.as_basic_prefix().as_matter(),
        payload,
        &mldsa_cigar,
    )?;
    Ok(())
}

#[test]
fn gcp_kms_pure_crc32c_and_low_s_normalization_guards_reject_every_corruption() -> TestOutcome {
    let payload = b"selo-gcp-kms-pure-crc32c-test-body";
    verify_pure_ed25519_crc32c_guards(payload)?;
    verify_pure_p256_der_low_s_and_digest_crc_guards(payload)?;
    verify_pure_mldsa65_crc32c_guards(payload)?;
    Ok(())
}

struct MockCloudKmsKeys {
    ed25519_pair: SoftwareKeyPair,
    ed25519_aid: InfraNodeAid,
    ed25519_pem: String,
    p256_signing: P256SigningKey,
    p256_aid: InfraNodeAid,
    p256_pem: String,
    mldsa65_pair: SoftwareKeyPair,
    mldsa65_aid: InfraNodeAid,
    mldsa65_pem: String,
}

impl MockCloudKmsKeys {
    fn generate() -> Fallible<Self> {
        let (ed25519_pair, ed25519_aid) =
            non_transferable_pair(KeyAlgorithm::Ed25519, b"mock-gcp-ed25519")?;
        let ed25519_pem = ed25519_spki_pem(ed25519_pair.verifying_key().raw())?;

        let p256_scalar = blake3_32(b"mock-gcp-p256")?;
        let p256_signing = P256SigningKey::from_slice(&p256_scalar)?;
        let p256_public = P256PublicKey::from(p256_signing.verifying_key());
        let p256_pem = p256_public.to_public_key_pem(p256::pkcs8::LineEnding::LF)?;
        let mut p256_seed_raw = p256_scalar;
        let p256_pair = SoftwareKeyPair::from_seed_with_transferability(
            KeyAlgorithm::Secp256r1,
            KeyTransferability::NonTransferable,
            SecretSeed::from_bytes(&mut p256_seed_raw)?,
        )?;
        let p256_aid = bootstrap_witness_infra_aid(&p256_pair.verifying_key())?;

        let (mldsa65_pair, mldsa65_aid) =
            non_transferable_pair(KeyAlgorithm::MlDsa65, b"mock-gcp-mldsa65")?;
        let mldsa65_pem = mldsa65_spki_pem(mldsa65_pair.verifying_key().raw())?;

        Ok(Self {
            ed25519_pair,
            ed25519_aid,
            ed25519_pem,
            p256_signing,
            p256_aid,
            p256_pem,
            mldsa65_pair,
            mldsa65_aid,
            mldsa65_pem,
        })
    }
}

struct MockCloudKmsServer {
    endpoint: String,
    mode: Arc<AtomicU8>,
    keys: Arc<MockCloudKmsKeys>,
    task: JoinHandle<()>,
}

impl MockCloudKmsServer {
    async fn start() -> Fallible<Self> {
        install_ring_provider();
        let keys = Arc::new(MockCloudKmsKeys::generate()?);
        let mode = Arc::new(AtomicU8::new(MOCK_MODE_HONEST));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let keys_for_loop = Arc::clone(&keys);
        let mode_for_loop = Arc::clone(&mode);
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _peer)) = listener.accept().await {
                let keys_ref = Arc::clone(&keys_for_loop);
                let mode_ref = Arc::clone(&mode_for_loop);
                tokio::spawn(async move {
                    let _ = serve_kms_http_connection(&mut socket, &keys_ref, &mode_ref).await;
                });
            }
        });
        Ok(Self {
            endpoint: format!("http://127.0.0.1:{port}"),
            mode,
            keys,
            task,
        })
    }

    fn set_mode(&self, next_mode: u8) {
        self.mode.store(next_mode, Ordering::Release);
    }
}

impl Drop for MockCloudKmsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_one_http_request(
    socket: &mut tokio::net::TcpStream,
) -> SendableResult<Option<(String, String, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4_096);
    let mut chunk = [0_u8; 4_096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") {
            break pos + 4;
        }
        let read_count = socket.read(&mut chunk).await?;
        if read_count == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading mock HTTP headers".into());
        }
        buf.extend_from_slice(&chunk[..read_count]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end])?;
    let mut lines = header_text.lines();
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_owned();
    let target = parts.next().ok_or("missing HTTP target")?.to_owned();
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = val.trim().parse()?;
        }
    }
    while buf.len() < header_end + content_length {
        let read_count = socket.read(&mut chunk).await?;
        if read_count == 0 {
            return Err("unexpected EOF while reading mock HTTP body".into());
        }
        buf.extend_from_slice(&chunk[..read_count]);
    }
    let body = buf[header_end..header_end + content_length].to_vec();
    Ok(Some((method, target, body)))
}

fn build_mock_public_key_json(
    path_only: &str,
    keys: &MockCloudKmsKeys,
    fault_mode: u8,
) -> SendableResult<(u16, Vec<u8>)> {
    let Some(name) = path_only
        .strip_prefix("/v1/")
        .and_then(|rest| rest.strip_suffix("/publicKey"))
    else {
        return Ok((
            404,
            br#"{"error":{"code":404,"message":"not found"}}"#.to_vec(),
        ));
    };
    let (alg, pem) = match name {
        KMS_RESOURCE_ED25519 => (
            CryptoKeyVersionAlgorithm::EcSignEd25519,
            keys.ed25519_pem.clone(),
        ),
        KMS_RESOURCE_P256 => (
            CryptoKeyVersionAlgorithm::EcSignP256Sha256,
            keys.p256_pem.clone(),
        ),
        KMS_RESOURCE_MLDSA65 => (
            CryptoKeyVersionAlgorithm::PqSignMlDsa65,
            keys.mldsa65_pem.clone(),
        ),
        KMS_RESOURCE_RSA => (
            CryptoKeyVersionAlgorithm::RsaSignPss2048Sha256,
            keys.ed25519_pem.clone(),
        ),
        _ => {
            return Ok((
                404,
                br#"{"error":{"code":404,"message":"unknown key"}}"#.to_vec(),
            ));
        }
    };
    let mut crc = crc32c_i64(pem.as_bytes());
    if fault_mode == MOCK_MODE_CORRUPTED_PEM_CRC {
        crc ^= 0x55;
    }
    let model = PublicKey::new()
        .set_name(name)
        .set_algorithm(alg)
        .set_pem(pem)
        .set_pem_crc32c(crc);
    Ok((200, serde_json::to_vec(&model)?))
}

fn mock_raw_data_sign(
    name: &str,
    req: &AsymmetricSignRequest,
    signer: &SoftwareKeyPair,
    fault_mode: u8,
) -> SendableResult<(u16, Vec<u8>)> {
    if req.data.len() > KMS_RAW_DATA_LIMIT {
        return Ok((
            400,
            br#"{"error":{"code":400,"message":"request data exceeds KMS algorithm limit"}}"#
                .to_vec(),
        ));
    }
    if req.data_crc32c != Some(crc32c_i64(&req.data)) {
        return Ok((
            400,
            br#"{"error":{"code":400,"message":"missing or mismatched data_crc32c"}}"#.to_vec(),
        ));
    }
    let sig = signer.sign_unindexed(&req.data)?;
    let raw = sig.raw().to_vec();
    let sig_crc = if fault_mode == MOCK_MODE_CORRUPTED_SIGNATURE_CRC {
        crc32c_i64(&raw) ^ 0x01
    } else {
        crc32c_i64(&raw)
    };
    let resp = AsymmetricSignResponse::new()
        .set_name(name)
        .set_signature(Bytes::from(raw))
        .set_signature_crc32c(sig_crc)
        .set_verified_data_crc32c(fault_mode != MOCK_MODE_UNVERIFIED_REQUEST_CRC);
    Ok((200, serde_json::to_vec(&resp)?))
}

fn mock_p256_digest_sign(
    name: &str,
    req: &AsymmetricSignRequest,
    p256_signing: &P256SigningKey,
    fault_mode: u8,
) -> SendableResult<(u16, Vec<u8>)> {
    if !req.data.is_empty() {
        return Ok((
            400,
            br#"{"error":{"code":400,"message":"EC_SIGN_P256_SHA256 expects digest.sha256, not raw data"}}"#.to_vec(),
        ));
    }
    let Some(sha256_bytes) = req.digest.as_ref().and_then(|d| d.sha256()) else {
        return Ok((
            400,
            br#"{"error":{"code":400,"message":"missing digest.sha256"}}"#.to_vec(),
        ));
    };
    if req.digest_crc32c != Some(crc32c_i64(sha256_bytes)) {
        return Ok((
            400,
            br#"{"error":{"code":400,"message":"missing or mismatched digest_crc32c"}}"#.to_vec(),
        ));
    }
    let prehashed: P256EcdsaSignature =
        p256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(p256_signing, sha256_bytes)?;
    let raw_64: [u8; 64] = prehashed.to_bytes().into();
    let high_s_der = encode_high_s_p256_der(&raw_64);
    let sig_crc = if fault_mode == MOCK_MODE_CORRUPTED_SIGNATURE_CRC {
        crc32c_i64(&high_s_der) ^ 0x01
    } else {
        crc32c_i64(&high_s_der)
    };
    let resp = AsymmetricSignResponse::new()
        .set_name(name)
        .set_signature(Bytes::from(high_s_der))
        .set_signature_crc32c(sig_crc)
        .set_verified_digest_crc32c(fault_mode != MOCK_MODE_UNVERIFIED_REQUEST_CRC);
    Ok((200, serde_json::to_vec(&resp)?))
}

fn build_mock_sign_json(
    path_only: &str,
    body: &[u8],
    keys: &MockCloudKmsKeys,
    fault_mode: u8,
) -> SendableResult<(u16, Vec<u8>)> {
    let Some(name) = path_only
        .strip_prefix("/v1/")
        .and_then(|rest| rest.strip_suffix(":asymmetricSign"))
    else {
        return Ok((
            404,
            br#"{"error":{"code":404,"message":"not found"}}"#.to_vec(),
        ));
    };
    let req: AsymmetricSignRequest = serde_json::from_slice(body)?;
    match name {
        KMS_RESOURCE_ED25519 => mock_raw_data_sign(name, &req, &keys.ed25519_pair, fault_mode),
        KMS_RESOURCE_P256 => mock_p256_digest_sign(name, &req, &keys.p256_signing, fault_mode),
        KMS_RESOURCE_MLDSA65 => mock_raw_data_sign(name, &req, &keys.mldsa65_pair, fault_mode),
        _ => Ok((
            404,
            br#"{"error":{"code":404,"message":"unknown key"}}"#.to_vec(),
        )),
    }
}

async fn serve_kms_http_connection(
    socket: &mut tokio::net::TcpStream,
    keys: &MockCloudKmsKeys,
    mode: &AtomicU8,
) -> SendableResult<()> {
    while let Some((method, target, body)) = read_one_http_request(socket).await? {
        let path_only = target.split('?').next().unwrap_or(&target);
        let current_mode = mode.load(Ordering::Acquire);
        let (status, json_bytes) = match method.as_str() {
            "GET" => build_mock_public_key_json(path_only, keys, current_mode)?,
            "POST" => build_mock_sign_json(path_only, &body, keys, current_mode)?,
            _ => (
                405,
                br#"{"error":{"code":405,"message":"method not allowed"}}"#.to_vec(),
            ),
        };
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error",
        };
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            json_bytes.len()
        );
        socket.write_all(header.as_bytes()).await?;
        socket.write_all(&json_bytes).await?;
    }
    Ok(())
}

fn default_kel_limit() -> KelEventLimit {
    NonZeroU32::new(DEFAULT_KEL_EVENT_LIMIT)
        .map_or(KelEventLimit::new(NonZeroU32::MIN), KelEventLimit::new)
}

async fn commit_kel_proofs_for_witness(
    witness_aid: &InfraNodeAid,
    proof_copies: usize,
) -> Fallible<(CesrFrame, Vec<CommittedKelProof>)> {
    let temp = TempDir::new()?;
    let durability = NodeDurability::open(temp.path()).await?;
    let store_cfg = durability.store_config();
    let app = App::new()
        .store(store_cfg)
        .actor(kel_hosting(
            DEFAULT_KEL_SNAPSHOT_CADENCE,
            DEFAULT_IDLE_PASSIVATION,
        )?)
        .start()
        .await?;

    let ctrl_custody = custody(0x44)?;
    let cfg = InceptionConfig::from_custody(&ctrl_custody)?
        .with_witnesses(vec![witness_aid.as_basic_prefix().clone()], Some(1));
    let ctrl = incept(&ctrl_custody, &cfg)?;
    let terms = WitnessCommitTerms {
        witness: witness_aid.clone(),
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: default_kel_limit(),
    };
    let mut gate = KelCommitGate::new(app.entities::<KelEntity, _>(), terms);
    let target_frame = ctrl.inception_frame;

    let mut proofs = Vec::with_capacity(proof_copies);
    for _ in 0..proof_copies {
        match settle_service(
            &mut gate,
            "commit_kel_event_for_proof",
            CommitKelEvent {
                subject: ctrl.aid.clone(),
                frame: target_frame.clone(),
            },
        )
        .await?
        {
            Outcome::Completed(proof) => proofs.push(proof),
            Outcome::Rejected { reason, .. } => {
                return Err(format!("unexpected KEL commit rejection: {reason:?}").into());
            }
            Outcome::Uncertain { .. } => {
                return Err("unexpected KEL commit uncertainty".into());
            }
        }
    }

    drop(gate);
    app.shutdown().await?;
    durability.close().await?;
    Ok((target_frame, proofs))
}

/// `count` seals of about a hundred bytes each, to give an event a size.
fn digest_seals(count: usize) -> Fallible<Vec<Seal<'static>>> {
    (0..count)
        .map(|index| {
            let sealed = digest(DigestCode::Blake3_512, &index.to_le_bytes())?;
            Ok(Seal::Digest {
                d: Said::from_matter(sealed.into_static()),
            })
        })
        .collect()
}

async fn commit_large_ixn_proof_for_witness<S>(
    witness_aid: &InfraNodeAid,
    signer: &mut S,
    large_seal_count: usize,
) -> Fallible<(CesrFrame, CommittedKelProof)>
where
    S: Service<SignWitnessReceipt, std::convert::Infallible>,
{
    let temp = TempDir::new()?;
    let durability = NodeDurability::open(temp.path()).await?;
    let store_cfg = durability.store_config();
    let app = App::new()
        .store(store_cfg)
        .actor(kel_hosting(
            DEFAULT_KEL_SNAPSHOT_CADENCE,
            DEFAULT_IDLE_PASSIVATION,
        )?)
        .start()
        .await?;

    let ctrl_custody = custody(0x44)?;
    let cfg = InceptionConfig::from_custody(&ctrl_custody)?
        .with_witnesses(vec![witness_aid.as_basic_prefix().clone()], Some(1));
    let mut ctrl = incept(&ctrl_custody, &cfg)?;
    let terms = WitnessCommitTerms {
        witness: witness_aid.clone(),
        admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
        event_limit: default_kel_limit(),
    };
    let mut gate = KelCommitGate::new(app.entities::<KelEntity, _>(), terms);

    let Outcome::Completed(icp_proof) = settle_service(
        &mut gate,
        "commit_icp_before_large_ixn",
        CommitKelEvent {
            subject: ctrl.aid.clone(),
            frame: ctrl.inception_frame.clone(),
        },
    )
    .await?
    else {
        return Err("expected CommittedKelProof for inception before large ixn".into());
    };
    let icp_receipt = expect_receipt(signer, "sign_icp_before_large_ixn", icp_proof).await?;
    let icp_stream = [
        ctrl.inception_frame.as_bytes(),
        icp_receipt.receipt.as_bytes(),
    ]
    .concat();
    let kel_0 = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_stream)?;
    let seals = digest_seals(large_seal_count)?;
    let target_frame =
        interact(&mut ctrl.controller, &ctrl_custody, &kel_0, seals)?.interaction_frame;

    let Outcome::Completed(ixn_proof) = settle_service(
        &mut gate,
        "commit_large_ixn_event_for_proof",
        CommitKelEvent {
            subject: ctrl.aid.clone(),
            frame: target_frame.clone(),
        },
    )
    .await?
    else {
        return Err("expected CommittedKelProof for large ixn".into());
    };

    drop(gate);
    app.shutdown().await?;
    durability.close().await?;
    Ok((target_frame, ixn_proof))
}

async fn expect_receipt<S: Service<SignWitnessReceipt, std::convert::Infallible>>(
    signer: &mut S,
    label: &str,
    proof: CommittedKelProof,
) -> Fallible<SignedWitnessReceipt> {
    match settle_service(signer, label, SignWitnessReceipt { proof }).await? {
        Outcome::Completed(receipt) => Ok(receipt),
        Outcome::Rejected { reason, .. } => {
            Err(format!("{label}: expected receipt, got refusal {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

async fn expect_custody_refusal<S: Service<SignWitnessReceipt, std::convert::Infallible>>(
    signer: &mut S,
    label: &str,
    proof: CommittedKelProof,
) -> Fallible<()> {
    match settle_service(signer, label, SignWitnessReceipt { proof }).await? {
        Outcome::Rejected {
            reason: WitnessSigningRefusal::Custody(_),
            ..
        } => Ok(()),
        Outcome::Rejected { reason, .. } => {
            Err(format!("{label}: expected Custody refusal, got {reason:?}").into())
        }
        Outcome::Completed(receipt) => {
            Err(format!("{label}: expected fail-closed refusal, got receipt {receipt:?}").into())
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

async fn verify_gcp_kms_startup_pin_and_algorithm_refusals(
    mock: &MockCloudKmsServer,
) -> TestOutcome {
    let timeout_cfg = Duration::from_secs(5);
    let wrong_pin = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_ED25519.to_owned(),
        expected_witness: mock.keys.p256_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: timeout_cfg,
    })
    .await;
    assert!(
        matches!(wrong_pin, Err(KmsCustodyError::OtherWitness { .. })),
        "mismatched expected_witness must fail closed with OtherWitness, got {wrong_pin:?}"
    );

    mock.set_mode(MOCK_MODE_CORRUPTED_PEM_CRC);
    let bad_pem_crc = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_ED25519.to_owned(),
        expected_witness: mock.keys.ed25519_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: timeout_cfg,
    })
    .await;
    mock.set_mode(MOCK_MODE_HONEST);
    assert!(
        matches!(bad_pem_crc, Err(KmsCustodyError::Checksum { .. })),
        "corrupted PublicKey pem_crc32c must fail closed with Checksum, got {bad_pem_crc:?}"
    );

    let rsa_attempt = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_RSA.to_owned(),
        expected_witness: mock.keys.ed25519_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: timeout_cfg,
    })
    .await;
    assert!(
        rsa_attempt.is_err(),
        "unsupported RSA KMS key version algorithm must be refused at connect_and_verify"
    );
    Ok(())
}

async fn verify_gcp_kms_ed25519_and_live_crc_inversions(mock: &MockCloudKmsServer) -> TestOutcome {
    let mut ed_custody = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_ED25519.to_owned(),
        expected_witness: mock.keys.ed25519_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: Duration::from_secs(5),
    })
    .await?;
    within("gcp_ed25519_health", ed_custody.health_check()).await??;
    let cap = ed_custody.max_signable_body_bytes();
    assert_eq!(cap, KMS_RAW_DATA_LIMIT);
    expect_raw_signing_up_to_the_limit(&mut ed_custody).await?;
    let mut ed_signer = ConfiguredWitnessSigner::GcpKms(Box::new(RemoteCustodyWitnessSigner::new(
        ed_custody.clone(),
        ed_custody.verifying_key().clone(),
        cap,
    )?));
    let (_ed_frame, mut ed_proofs) =
        commit_kel_proofs_for_witness(&mock.keys.ed25519_aid, 2).await?;
    let ed_proof_1 = ed_proofs.pop().ok_or("missing ed_proof_1")?;
    let ed_proof_2 = ed_proofs.pop().ok_or("missing ed_proof_2")?;
    let ed_receipt = expect_receipt(&mut ed_signer, "gcp_ed25519_sign_receipt", ed_proof_1).await?;
    assert_ne!(ed_receipt.receipt.as_bytes(), b"");

    mock.set_mode(MOCK_MODE_UNVERIFIED_REQUEST_CRC);
    match settle_service(
        &mut ed_custody,
        "gcp_ed25519_unverified_data_crc",
        SignEventBody {
            body: Bytes::from_static(b"must-reject-unverified-data-crc32c"),
        },
    )
    .await?
    {
        Outcome::Rejected {
            reason: WitnessSigningRefusal::Custody(_),
            ..
        } => {}
        Outcome::Rejected { reason, .. } => {
            return Err(format!("expected Custody refusal, got {reason:?}").into());
        }
        Outcome::Completed(_) => {
            return Err("verified_data_crc32c=false over HTTP must never complete".into());
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }

    mock.set_mode(MOCK_MODE_CORRUPTED_SIGNATURE_CRC);
    expect_custody_refusal(
        &mut ed_signer,
        "gcp_ed25519_corrupted_sig_crc_never_receipts",
        ed_proof_2,
    )
    .await?;
    mock.set_mode(MOCK_MODE_HONEST);
    expect_signing_fault_reported_once(&ed_custody).await
}

/// The key signs a body at the service's limit, and one byte more is refused.
async fn expect_raw_signing_up_to_the_limit(custody: &mut GcpKmsRawCustody) -> TestOutcome {
    let at_limit = SignEventBody {
        body: Bytes::from(vec![0x5A; KMS_RAW_DATA_LIMIT]),
    };
    let signed = settle_service(custody, "sign_at_limit", at_limit).await?;
    assert!(
        matches!(signed, Outcome::Completed(_)),
        "a body at the limit must be signed"
    );
    let over_limit = SignEventBody {
        body: Bytes::from(vec![0x5A; KMS_RAW_DATA_LIMIT + 1]),
    };
    let refused = settle_service(custody, "sign_over_limit", over_limit).await?;
    assert!(
        matches!(
            refused,
            Outcome::Rejected {
                reason: WitnessSigningRefusal::Custody(_),
                ..
            }
        ),
        "a body over the limit must be refused"
    );
    let signed_again = SignEventBody {
        body: Bytes::from_static(b"a signature that succeeds clears the fault before it"),
    };
    let signed = settle_service(custody, "sign_after_refusal", signed_again).await?;
    assert!(matches!(signed, Outcome::Completed(_)));
    within("health_after_recovery", custody.health_check()).await??;
    Ok(())
}

/// The service serves the public key as before, so only the failed signature shows that the key
/// does not sign: the next check reports it, and the one after finds the key well.
async fn expect_signing_fault_reported_once(custody: &GcpKmsRawCustody) -> TestOutcome {
    let reported = within("health_after_failed_signature", custody.health_check()).await?;
    let Err(KmsCustodyError::Signing(fault)) = reported else {
        return Err(format!("expected the signing fault, got {reported:?}").into());
    };
    assert!(
        matches!(
            fault.as_ref(),
            KmsCustodyError::Checksum {
                covered: "signature"
            }
        ),
        "expected the signature's checksum fault, got {fault:?}"
    );
    within("health_after_report", custody.health_check()).await??;
    Ok(())
}

async fn verify_gcp_kms_p256_and_mldsa65_large_body(mock: &MockCloudKmsServer) -> TestOutcome {
    let timeout_cfg = Duration::from_secs(5);
    let p256_custody = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_P256.to_owned(),
        expected_witness: mock.keys.p256_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: timeout_cfg,
    })
    .await?;
    assert_eq!(
        p256_custody.max_signable_body_bytes(),
        DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES
    );
    let mut p256_signer = RemoteCustodyWitnessSigner::new(
        p256_custody.clone(),
        p256_custody.verifying_key().clone(),
        p256_custody.max_signable_body_bytes(),
    )?;
    let (_p256_frame, mut p256_proofs) =
        commit_kel_proofs_for_witness(&mock.keys.p256_aid, 1).await?;
    let p256_proof = p256_proofs.pop().ok_or("missing p256_proof")?;
    let _p256_receipt =
        expect_receipt(&mut p256_signer, "gcp_p256_sign_receipt", p256_proof).await?;

    let mut mldsa_custody = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_MLDSA65.to_owned(),
        expected_witness: mock.keys.mldsa65_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: timeout_cfg,
    })
    .await?;
    assert_eq!(mldsa_custody.max_signable_body_bytes(), KMS_RAW_DATA_LIMIT);
    expect_raw_signing_up_to_the_limit(&mut mldsa_custody).await?;
    let mut mldsa_signer = RemoteCustodyWitnessSigner::new(
        mldsa_custody,
        mock.keys.mldsa65_pair.verifying_key(),
        GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
    )?;
    let (large_ixn, mldsa_proof) =
        commit_large_ixn_proof_for_witness(&mock.keys.mldsa65_aid, &mut mldsa_signer, 500).await?;
    assert!(
        large_ixn.as_bytes().len() > 40_960
            && large_ixn.as_bytes().len() <= GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES,
        "expected large ML-DSA-65 event body in (40 KiB, 64 KiB], got {} bytes",
        large_ixn.as_bytes().len()
    );
    let _mldsa_receipt = expect_receipt(
        &mut mldsa_signer,
        "gcp_mldsa65_large_body_receipt",
        mldsa_proof,
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gcp_kms_mock_http_pin_verification_ed25519_p256_mldsa65_50kib_and_crc32c_fail_closed()
-> TestOutcome {
    let mock = MockCloudKmsServer::start().await?;
    verify_gcp_kms_startup_pin_and_algorithm_refusals(&mock).await?;
    verify_gcp_kms_ed25519_and_live_crc_inversions(&mock).await?;
    verify_gcp_kms_p256_and_mldsa65_large_body(&mock).await?;
    Ok(())
}

/// An event larger than the witness key signs, though a witness with a local key takes it, is
/// refused before it is committed: the controller can still use its sequence number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_refuses_an_event_its_kms_key_cannot_sign_before_committing_it() -> TestOutcome {
    let mock = MockCloudKmsServer::start().await?;
    let kms = GcpKmsRawCustody::connect_and_verify(GcpKmsConfig {
        key_version_name: KMS_RESOURCE_ED25519.to_owned(),
        expected_witness: mock.keys.ed25519_aid.clone(),
        endpoint_override: Some(mock.endpoint.clone()),
        request_timeout: Duration::from_secs(5),
    })
    .await?;
    let signer = ConfiguredWitnessSigner::GcpKms(Box::new(RemoteCustodyWitnessSigner::new(
        kms.clone(),
        kms.verifying_key().clone(),
        kms.max_signable_body_bytes(),
    )?));
    let mut config = HubNodeConfig::standard(mock.keys.ed25519_aid.clone());
    config.witness = config
        .witness
        .with_max_signable_body_bytes(signer.max_signable_body_bytes());
    let folder = TempDir::new()?;
    let nobody = KnownDevices {
        owners: BTreeMap::new(),
    };
    let hub = within(
        "start_kms_hub",
        start_local_hub(folder.path(), config, signer, nobody),
    )
    .await??;

    let custody = custody(0x45)?;
    let inception = InceptionConfig::from_custody(&custody)?.with_witnesses(
        vec![mock.keys.ed25519_aid.as_basic_prefix().clone()],
        Some(1),
    );
    let mut oversized = incept(&custody, &inception)?;
    let mut retried = incept(&custody, &inception)?;
    let witness = hub.witness_ingress();
    let receipted = within(
        "submit_icp",
        witness.submit(oversized.inception_frame.clone()),
    )
    .await???;
    let WitnessAck::Receipted { receipt } = receipted else {
        return Err(format!("expected a receipt for the inception, got {receipted:?}").into());
    };
    let stream = [oversized.inception_frame.as_bytes(), receipt.as_bytes()].concat();
    let kel = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&stream)?;

    let large = interact(
        &mut oversized.controller,
        &custody,
        &kel,
        digest_seals(720)?,
    )?;
    let large = large.interaction_frame;
    let large_bytes = large.as_bytes().len();
    assert!(
        large_bytes > 68_000 && large_bytes <= DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
        "the event must be over the key's cap and within a local key's, not {large_bytes} bytes"
    );
    let refused = within("submit_large_ixn", witness.submit(large)).await??;
    assert_eq!(refused, Err(WitnessRefusal::InvalidEvent));
    let held = within(
        "read_log",
        witness.query_kel_range(KelRangeQuery {
            subject: oversized.aid.clone(),
            from_sn: SequenceNo::ZERO,
            limit: KelRangeLimit::new(8)?,
        }),
    )
    .await???;
    assert_eq!(held.frames().frames(), [oversized.inception_frame]);

    let small = interact(&mut retried.controller, &custody, &kel, digest_seals(1)?)?;
    let receipted = within("submit_small_ixn", witness.submit(small.interaction_frame)).await???;
    assert!(
        matches!(receipted, WitnessAck::Receipted { .. }),
        "the refused event must leave its sequence number free, got {receipted:?}"
    );
    within("stop_kms_hub", hub.shutdown()).await??;
    Ok(())
}

// ============================================================================
// 2. UDS Sidecar `SIGKILL` Crash Survival & `KmsHealthProbeActor` Recovery
// ============================================================================

fn locate_pkcs11_sidecar_binary() -> Fallible<PathBuf> {
    let sibling = Path::new(NODE_BIN).with_file_name("selo-kms-pkcs11");
    if sibling.exists() {
        return Ok(sibling);
    }
    if let Some(cargo_bin) = env::var_os("CARGO") {
        let status = Command::new(cargo_bin)
            .args([
                "build",
                "--locked",
                "-p",
                "selo-kms-pkcs11",
                "--bin",
                "selo-kms-pkcs11",
            ])
            .status()?;
        if status.success() && sibling.exists() {
            return Ok(sibling);
        }
    }
    Err(format!(
        "selo-kms-pkcs11 binary not found next to `{NODE_BIN}` at `{}`",
        sibling.display()
    )
    .into())
}

struct LivePkcs11Fixture {
    _temp: TempDir,
    sidecar_bin: PathBuf,
    module_path: PathBuf,
    conf_path: PathBuf,
    pin_file: PathBuf,
    socket_path: PathBuf,
    witness_aid: InfraNodeAid,
}

impl LivePkcs11Fixture {
    fn initialize_with_imported_ed25519(seed_byte: u8) -> Fallible<Self> {
        let sidecar_bin = locate_pkcs11_sidecar_binary()?;
        let module_path = PathBuf::from(
            env::var_os("SOFTHSM2_MODULE")
                .ok_or("SOFTHSM2_MODULE must be set (run inside `nix develop`)")?,
        );
        let temp = TempDir::new()?;
        let tokens_dir = temp.path().join("tokens");
        fs::create_dir_all(&tokens_dir)?;
        let conf_path = temp.path().join("softhsm2.conf");
        fs::write(
            &conf_path,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens_dir.display()
            ),
        )?;

        let init_out = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &conf_path)
            .args([
                "--init-token",
                "--free",
                "--label",
                "selo-chaos-hsm",
                "--so-pin",
                "87654321",
                "--pin",
                "654321",
            ])
            .output()?;
        if !init_out.status.success() {
            return Err(format!(
                "softhsm2-util --init-token failed: {}",
                String::from_utf8_lossy(&init_out.stderr)
            )
            .into());
        }

        let mut raw_seed = [seed_byte; 32];
        let pkcs8_pem = ed25519_pkcs8_private_pem(&raw_seed)?;
        let key_pem_path = temp.path().join("import-ed25519.pem");
        fs::write(&key_pem_path, pkcs8_pem)?;
        let import_out = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &conf_path)
            .args(["--import"])
            .arg(&key_pem_path)
            .args([
                "--token",
                "selo-chaos-hsm",
                "--label",
                "witness-sigkill-ed25519",
                "--id",
                "01",
                "--pin",
                "654321",
            ])
            .output()?;
        let _ = fs::remove_file(&key_pem_path);
        if !import_out.status.success() {
            return Err(format!(
                "softhsm2-util --import failed: {}",
                String::from_utf8_lossy(&import_out.stderr)
            )
            .into());
        }

        let pair = SoftwareKeyPair::from_seed_with_transferability(
            KeyAlgorithm::Ed25519,
            KeyTransferability::NonTransferable,
            SecretSeed::from_bytes(&mut raw_seed)?,
        )?;
        let witness_aid = bootstrap_witness_infra_aid(&pair.verifying_key())?;

        let pin_file = temp.path().join("user.pin");
        fs::write(&pin_file, "654321\n")?;
        #[cfg(unix)]
        fs::set_permissions(&pin_file, fs::Permissions::from_mode(0o600))?;

        let sock_dir = temp.path().join("sock");
        fs::create_dir_all(&sock_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
        let socket_path = sock_dir.join("kms.sock");

        Ok(Self {
            _temp: temp,
            sidecar_bin,
            module_path,
            conf_path,
            pin_file,
            socket_path,
            witness_aid,
        })
    }

    async fn spawn_sidecar(&self) -> Fallible<Child> {
        let mut child = Command::new(&self.sidecar_bin)
            .env("SOFTHSM2_CONF", &self.conf_path)
            .arg("--module")
            .arg(&self.module_path)
            .args(["--token-label", "selo-chaos-hsm"])
            .arg("--pin-file")
            .arg(&self.pin_file)
            .args(["--key-label", "witness-sigkill-ed25519"])
            .arg("--socket")
            .arg(&self.socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        let deadline = Instant::now() + STEP_TIMEOUT;
        loop {
            if self.socket_path.exists()
                && tokio::net::UnixStream::connect(&self.socket_path)
                    .await
                    .is_ok()
            {
                return Ok(child);
            }
            if let Some(status) = child.try_wait()? {
                return Err(format!("selo-kms-pkcs11 exited early with {status}").into());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("selo-kms-pkcs11 did not open Unix socket in time".into());
            }
            sleep(Duration::from_millis(25)).await;
        }
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill_hard(&mut self) -> Fallible<()> {
        if let Some(mut child) = self.0.take() {
            child.kill()?;
            let _ = child.wait()?;
        }
        Ok(())
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uds_sidecar_sigkill_crash_fails_closed_and_health_probe_recovers_on_restart() -> TestOutcome
{
    let fixture = LivePkcs11Fixture::initialize_with_imported_ed25519(0x6B)?;
    let mut sidecar = ChildGuard(Some(fixture.spawn_sidecar().await?));

    // Wrong `expected_witness` must be refused at `UdsKmsRawCustody::connect_and_verify`.
    let wrong_expected = infra_aid(HUB_SEED)?;
    let wrong_res = UdsKmsRawCustody::connect_and_verify(UdsKmsConfig {
        socket_path: fixture.socket_path.clone(),
        key_label: "witness-sigkill-ed25519".to_owned(),
        expected_witness: wrong_expected,
        request_timeout: Duration::from_secs(3),
    })
    .await;
    assert!(
        matches!(wrong_res, Err(KmsCustodyError::OtherWitness { .. })),
        "UdsKmsRawCustody must reject mismatched expected_witness, got {wrong_res:?}"
    );

    let custody = UdsKmsRawCustody::connect_and_verify(UdsKmsConfig {
        socket_path: fixture.socket_path.clone(),
        key_label: "witness-sigkill-ed25519".to_owned(),
        expected_witness: fixture.witness_aid.clone(),
        request_timeout: Duration::from_secs(3),
    })
    .await?;

    let probe_custody = custody.clone();
    let app = App::new()
        .actor(
            KmsHealthProbeActor::new(KmsCustodyProbe::new(probe_custody))
                .on_timer(Duration::from_secs(60))
                .supervise(),
        )
        .start()
        .await?;
    let probe: ActorRef<KmsHealthProbeActor<KmsCustodyProbe<UdsKmsRawCustody>>> = app.actor();

    let mut signer = ConfiguredWitnessSigner::UdsKms(Box::new(RemoteCustodyWitnessSigner::new(
        custody.clone(),
        custody.verifying_key().clone(),
        custody.max_signable_body_bytes(),
    )?));
    let (_frame, mut proofs) = commit_kel_proofs_for_witness(&fixture.witness_aid, 3).await?;
    let proof_up = proofs.pop().ok_or("missing proof_up")?;
    let proof_down = proofs.pop().ok_or("missing proof_down")?;
    let proof_recovered = proofs.pop().ok_or("missing proof_recovered")?;

    // 1. Sidecar up: `KmsHealthProbeActor` transitions to `Healthy` and witness signing succeeds.
    let standing_up = within("probe_now_healthy", probe.probe_now()).await??;
    assert_eq!(standing_up, KmsCustodyStanding::Healthy);
    assert_eq!(
        within("read_standing_healthy", probe.standing(),).await??,
        KmsCustodyStanding::Healthy
    );
    let _signed_1 = expect_receipt(&mut signer, "uds_sign_while_up", proof_up).await?;

    // 2. Hard `SIGKILL` the sidecar (leaving orphaned `kms.sock` on disk):
    //    signing MUST fail closed (`Outcome::Rejected`) without crashing the Bombay App,
    //    and `KmsHealthProbeActor` MUST transition `Healthy -> Degraded`!
    sidecar.kill_hard()?;
    expect_custody_refusal(&mut signer, "uds_sign_while_sigkilled", proof_down).await?;

    let standing_down = within("probe_now_degraded", probe.probe_now()).await??;
    assert_eq!(standing_down, KmsCustodyStanding::Degraded);

    // 3. Respawn `selo-kms-pkcs11` at the SAME socket path: startup unlinks orphaned `kms.sock`,
    //    `KmsHealthProbeActor` transitions `Degraded -> Healthy`, and signing recovers!
    sidecar.0 = Some(fixture.spawn_sidecar().await?);
    let standing_recovered = within("probe_now_recovered", probe.probe_now()).await??;
    assert_eq!(standing_recovered, KmsCustodyStanding::Healthy);
    let _signed_recovered =
        expect_receipt(&mut signer, "uds_sign_after_recovery", proof_recovered).await?;

    app.shutdown().await?;
    sidecar.kill_hard()?;
    Ok(())
}

/// A sidecar that comes back over another token holds another key under the same label: it
/// answers, and signs, but not as this witness.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sidecar_that_returns_with_another_key_of_the_same_kind_fails_the_health_check()
-> TestOutcome {
    let pinned = LivePkcs11Fixture::initialize_with_imported_ed25519(0x6C)?;
    let mut other = LivePkcs11Fixture::initialize_with_imported_ed25519(0x6D)?;
    other.socket_path.clone_from(&pinned.socket_path);
    let mut sidecar = ChildGuard(Some(pinned.spawn_sidecar().await?));
    let custody = UdsKmsRawCustody::connect_and_verify(UdsKmsConfig {
        socket_path: pinned.socket_path.clone(),
        key_label: "witness-sigkill-ed25519".to_owned(),
        expected_witness: pinned.witness_aid.clone(),
        request_timeout: Duration::from_secs(3),
    })
    .await?;
    within("health_of_the_pinned_key", custody.health_check()).await??;

    sidecar.kill_hard()?;
    sidecar.0 = Some(other.spawn_sidecar().await?);
    let refused = within("health_of_the_other_key", custody.health_check()).await?;
    let Err(KmsCustodyError::OtherWitness { .. }) = refused else {
        return Err(format!("expected the other key to be refused, got {refused:?}").into());
    };

    sidecar.kill_hard()?;
    sidecar.0 = Some(pinned.spawn_sidecar().await?);
    within("health_of_the_returned_key", custody.health_check()).await??;
    sidecar.kill_hard()?;
    Ok(())
}

// ============================================================================
// 3. Meshed Fjall `selo-node` Hub Wiring (`selo.tel`, `selo.oauth_grants`, `selo.relay`)
// ============================================================================

fn parse_mesh_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(raw: &str) -> Fallible<N> {
    N::try_from(Box::from(raw)).map_err(|err| format!("invalid mesh name `{raw}`: {err:?}").into())
}

#[derive(Default)]
struct TopicSubscriberAnchor;

#[bombay::actor]
impl TopicSubscriberAnchor {
    fn ready(&self) -> bool {
        true
    }
}

struct SpawnedDaemon {
    child: Child,
    stderr_path: PathBuf,
    ready_file: PathBuf,
}

impl SpawnedDaemon {
    async fn spawn(mut cmd: Command, ready_file: PathBuf, stderr_path: PathBuf) -> Fallible<Self> {
        let _ = fs::remove_file(&ready_file);
        let stderr_file = fs::File::create(&stderr_path)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + STEP_TIMEOUT;
        loop {
            if ready_file.exists() && fs::read_to_string(&ready_file)?.contains("\"aid\"") {
                return Ok(Self {
                    child,
                    stderr_path,
                    ready_file,
                });
            }
            if let Some(status) = child.try_wait()? {
                let err_log = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!("selo-node exited early ({status}): {err_log}").into());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let err_log = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "selo-node did not become ready within {STEP_TIMEOUT:?}: {err_log}"
                )
                .into());
            }
            sleep(Duration::from_millis(40)).await;
        }
    }
}

impl Drop for SpawnedDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.ready_file);
        let _ = &self.stderr_path;
    }
}

const DEDICATED_WITNESS_SEED: u8 = 0xEA;

struct MeshedS4b2Harness {
    _root: TempDir,
    _witness_daemon: SpawnedDaemon,
    _daemon: SpawnedDaemon,
    hub_node: NodeAid,
    witness_node: NodeAid,
    owner_aid: ControllerAid,
    owner_custody: SoftwareCustody,
    owner_ledger: ControllerLedger,
    owner_kel_bytes: Vec<u8>,
    owner_kel: VerifiedKel,
    phone_aid: DeviceNodeAid,
    tls: LoopbackTls,
    port: u16,
    trusted_roots: BTreeSet<InfraNodeAid>,
    directory: Arc<VerifiedKelDirectory>,
}

struct PreparedOwnerAndPhone {
    owner_aid: ControllerAid,
    owner_custody: SoftwareCustody,
    owner_ledger: ControllerLedger,
    owner_kel_bytes: Vec<u8>,
    owner_kel: VerifiedKel,
    phone_aid: DeviceNodeAid,
    bootstrap_frames: [CesrFrame; 3],
    directory: Arc<VerifiedKelDirectory>,
}

async fn witness_receipt_with_seed(
    witness_seed: u8,
    subject: &ControllerAid,
    prior_events: &[CesrFrame],
    target_event: &CesrFrame,
) -> Fallible<CesrFrame> {
    let temp = TempDir::new()?;
    let durability = NodeDurability::open(temp.path()).await?;
    let app = App::new()
        .store(durability.store_config())
        .actor(kel_hosting(
            DEFAULT_KEL_SNAPSHOT_CADENCE,
            DEFAULT_IDLE_PASSIVATION,
        )?)
        .start()
        .await?;

    let witness_key = infra_key(witness_seed)?;
    let witness_aid = infra_aid(witness_seed)?;
    let mut signer = SoftwareWitnessSigner::new(witness_key)?;
    let mut gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness_aid,
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: default_kel_limit(),
        },
    );
    for prior in prior_events {
        let _prior_done = settle_service(
            &mut gate,
            "witness_seed_prior_commit",
            CommitKelEvent {
                subject: subject.clone(),
                frame: prior.clone(),
            },
        )
        .await?;
    }
    let Outcome::Completed(proof) = settle_service(
        &mut gate,
        "witness_seed_target_commit",
        CommitKelEvent {
            subject: subject.clone(),
            frame: target_event.clone(),
        },
    )
    .await?
    else {
        return Err("failed committing event for local witness receipt helper".into());
    };
    let endorsed_receipt = expect_receipt(&mut signer, "witness_seed_sign", proof).await?;
    drop(gate);
    app.shutdown().await?;
    durability.close().await?;
    Ok(endorsed_receipt.receipt)
}

async fn prepare_owner_phone_and_directory(
    witness_aid: &InfraNodeAid,
    hub_node: &NodeAid,
    trusted_roots: &BTreeSet<InfraNodeAid>,
    now_secs: u64,
    grant_expiry: AuthorityTime,
) -> Fallible<PreparedOwnerAndPhone> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let owner_custody = custody(0x71)?;
    let owner_icp_cfg = InceptionConfig::from_custody(&owner_custody)?
        .with_witnesses(vec![witness_aid.as_basic_prefix().clone()], Some(1));
    let mut owner_incepted = incept(&owner_custody, &owner_icp_cfg)?;
    let icp_rct = witness_receipt_with_seed(
        DEDICATED_WITNESS_SEED,
        &owner_incepted.aid,
        &[],
        &owner_incepted.inception_frame,
    )
    .await?;
    let owner_stream_0 = [
        owner_incepted.inception_frame.as_bytes(),
        icp_rct.as_bytes(),
    ]
    .concat();
    let owner_kel_0 = verifier.verify_kel_stream(&owner_stream_0)?;

    let phone_custody = custody(PHONE_SEED)?;
    let phone = delegate_incept(
        owner_incepted.aid.clone(),
        &phone_custody,
        &InceptionConfig::from_custody(&phone_custody)?,
    )?;
    let phone_anchor = interact(
        &mut owner_incepted.controller,
        &owner_custody,
        &owner_kel_0,
        vec![phone.anchor_seal.clone()],
    )?;
    let anchor_rct = witness_receipt_with_seed(
        DEDICATED_WITNESS_SEED,
        &owner_incepted.aid,
        std::slice::from_ref(&owner_incepted.inception_frame),
        &phone_anchor.interaction_frame,
    )
    .await?;
    let owner_stream = [
        owner_stream_0.as_slice(),
        phone_anchor.interaction_frame.as_bytes(),
        anchor_rct.as_bytes(),
    ]
    .concat();
    let owner_kel = verifier.verify_kel_stream(&owner_stream)?;
    owner_incepted.controller.observe_kel(&owner_kel)?;

    let deployment: DeploymentId = parse_mesh_name(DEPLOYMENT)?;
    let hub_principal = PrincipalAid::from(hub_node.clone());
    let mut directory = VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted_roots.clone(),
        VerificationEpoch(1),
        AuthorityTime(now_secs),
    );
    let _ = directory.register_kel(&owner_stream)?;
    let _ = directory.register_delegated_kel(phone.inception_frame.as_bytes(), &owner_kel)?;
    for topic in [
        SeloTopic::WitnessReceipted,
        SeloTopic::RelayWakeSignal,
        SeloTopic::TelRevoked,
        SeloTopic::RegistrarCut,
    ] {
        for subscriber_seed in [GATEWAY_SEED, PUSH_SEED] {
            directory.grant_topic_subscriber(topic, infra_aid(subscriber_seed)?);
        }
        directory.grant_topic_authority(TopicPublicationGrant {
            deployment: deployment.clone(),
            tenant: parse_mesh_name(TENANT)?,
            topic: TopicName::try_from(topic)?,
            publisher_node: hub_node.clone(),
            principal: hub_principal.clone(),
            controller: hub_principal.clone(),
            grant_issuer: hub_principal.clone(),
            authority_revision: 0,
            expires_at: grant_expiry,
        });
    }

    Ok(PreparedOwnerAndPhone {
        owner_aid: owner_incepted.aid,
        owner_custody,
        owner_ledger: owner_incepted.controller,
        owner_kel_bytes: owner_stream,
        owner_kel,
        phone_aid: phone.aid,
        bootstrap_frames: [
            owner_incepted.inception_frame,
            phone_anchor.interaction_frame,
            phone.inception_frame,
        ],
        directory: Arc::new(directory),
    })
}

fn write_hub_config_files(
    root_dir: &Path,
    hub_node: &NodeAid,
    witness_node: &NodeAid,
    trusted_roots: &BTreeSet<InfraNodeAid>,
    grant_expiry: AuthorityTime,
) -> Fallible<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let roots_file = root_dir.join("trusted-roots.txt");
    let roots_text = trusted_roots
        .iter()
        .map(InfraNodeAid::to_qb64)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&roots_file, roots_text)?;

    let seed_path = root_dir.join("hub.seed");
    fs::write(&seed_path, [HUB_SEED; 32])?;
    #[cfg(unix)]
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600))?;

    let witness_seed_path = root_dir.join("witness.seed");
    fs::write(&witness_seed_path, [DEDICATED_WITNESS_SEED; 32])?;
    #[cfg(unix)]
    fs::set_permissions(&witness_seed_path, fs::Permissions::from_mode(0o600))?;

    let hub_principal = PrincipalAid::from(hub_node.clone());
    let witness_principal = PrincipalAid::from(witness_node.clone());
    let hub_to_witness_grant = issue_signed_grant(
        &IssueGrantSpec {
            deployment: parse_mesh_name(DEPLOYMENT)?,
            grant_id: digest(DigestCode::Blake3_256, b"hub-witness-query-grant")?.to_qb64(),
            parent: GrantParent::Root,
            issuer: witness_principal,
            subject: hub_principal,
            target_node: witness_node.clone(),
            tenant: TENANT.to_owned(),
            protocol: WITNESS_PROTOCOL.to_owned(),
            operations: vec![
                "query_kel_range".to_owned(),
                "query_receipt_range".to_owned(),
            ],
            issuer_revision: 0,
            expires_at: grant_expiry,
        },
        &infra_key(DEDICATED_WITNESS_SEED)?,
        None,
    )?;
    let mut grants_bundle = SignedGrantBundle::default();
    grants_bundle.chains.push(encode_grant_chain(
        witness_node,
        WITNESS_PROTOCOL,
        &[hub_to_witness_grant],
    )?);
    let grants_file = root_dir.join("hub-grants.json");
    save_grant_bundle(&grants_file, &grants_bundle)?;
    Ok((roots_file, seed_path, witness_seed_path, grants_file))
}

/// The files every daemon of the harness is started with.
struct DaemonFiles {
    cert_path: PathBuf,
    key_path: PathBuf,
    ca_path: PathBuf,
    roots_file: PathBuf,
}

impl DaemonFiles {
    /// A `selo-node` command for `role_args` over `data_dir`, signing with `seed`.
    fn command(&self, role_args: &[&str], data_dir: &Path, seed: &Path, ready: &Path) -> Command {
        let mut cmd = Command::new(NODE_BIN);
        cmd.args(role_args)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--signer-seed-file")
            .arg(seed)
            .arg("--tls-cert")
            .arg(&self.cert_path)
            .arg("--tls-key")
            .arg(&self.key_path)
            .arg("--tls-ca")
            .arg(&self.ca_path)
            .arg("--trusted-roots-file")
            .arg(&self.roots_file)
            .args(["--deployment", DEPLOYMENT, "--tenant", TENANT])
            .arg("--ready-file")
            .arg(ready);
        cmd
    }
}

impl MeshedS4b2Harness {
    async fn launch() -> Fallible<Self> {
        let root = TempDir::new()?;
        let tls = LoopbackTls::issue(0x57)?;
        let (ca_path, cert_path, key_path) = tls.write_pem_files(root.path())?;
        let port = free_port()?;

        let hub_aid = infra_aid(HUB_SEED)?;
        let witness_aid = infra_aid(DEDICATED_WITNESS_SEED)?;
        let gateway_aid = infra_aid(GATEWAY_SEED)?;
        let unpinned_aid = infra_aid(PUSH_SEED)?;
        let hub_node = infra_node(HUB_SEED)?;
        let witness_node = infra_node(DEDICATED_WITNESS_SEED)?;
        let trusted_roots = BTreeSet::from([
            hub_aid.clone(),
            witness_aid.clone(),
            gateway_aid.clone(),
            unpinned_aid,
        ]);
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let grant_expiry = AuthorityTime(now_secs.saturating_add(86_400));

        let (roots_file, seed_path, witness_seed_path, grants_file) = write_hub_config_files(
            root.path(),
            &hub_node,
            &witness_node,
            &trusted_roots,
            grant_expiry,
        )?;
        let prepared = Box::pin(prepare_owner_phone_and_directory(
            &witness_aid,
            &hub_node,
            &trusted_roots,
            now_secs,
            grant_expiry,
        ))
        .await?;

        let files = DaemonFiles {
            cert_path,
            key_path,
            ca_path,
            roots_file,
        };
        let ready_file = root.path().join("hub.ready.json");
        let stderr_path = root.path().join("hub.stderr.log");
        let mut cmd = files.command(
            &["--role", "all"],
            &root.path().join("hub-data"),
            &seed_path,
            &ready_file,
        );
        cmd.args(["--network", "router"])
            .arg("--listen")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--grants-file")
            .arg(&grants_file)
            .arg("--witnesses")
            .arg(witness_aid.to_qb64())
            .arg("--gateway-aids")
            .arg(gateway_aid.to_qb64());
        let daemon = SpawnedDaemon::spawn(cmd, ready_file, stderr_path).await?;

        let witness_ready = root.path().join("witness.ready.json");
        let witness_stderr = root.path().join("witness.stderr.log");
        let mut witness_cmd = files.command(
            &["--role", "witness", "--admission", "accept-any"],
            &root.path().join("witness-data"),
            &witness_seed_path,
            &witness_ready,
        );
        witness_cmd
            .args(["--network", "peer"])
            .arg("--connect")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--witnesses")
            .arg(witness_aid.to_qb64());
        let witness_daemon =
            SpawnedDaemon::spawn(witness_cmd, witness_ready, witness_stderr).await?;

        let harness = Self {
            _root: root,
            _witness_daemon: witness_daemon,
            _daemon: daemon,
            hub_node,
            witness_node: witness_node.clone(),
            owner_aid: prepared.owner_aid,
            owner_custody: prepared.owner_custody,
            owner_ledger: prepared.owner_ledger,
            owner_kel_bytes: prepared.owner_kel_bytes,
            owner_kel: prepared.owner_kel,
            phone_aid: prepared.phone_aid,
            tls,
            port,
            trusted_roots,
            directory: prepared.directory,
        };

        harness
            .bootstrap_witness(witness_node, prepared.bootstrap_frames)
            .await?;
        Ok(harness)
    }

    /// Submit `frames` to the dedicated witness at `witness_node`, each receipted.
    async fn bootstrap_witness(
        &self,
        witness_node: NodeAid,
        frames: [CesrFrame; 3],
    ) -> Fallible<()> {
        let setup_app = App::new()
            .identity(self.infra_client_mesh(GATEWAY_SEED)?)
            .start()
            .await?;
        let witness_ref = setup_app.remote::<WitnessIngress>(witness_node);
        for frame in frames {
            let ack = within("bootstrap_witness_submit", witness_ref.submit(frame)).await???;
            assert!(matches!(ack, WitnessAck::Receipted { .. }));
        }
        setup_app.shutdown().await?;
        Ok(())
    }

    fn mesh_config(&self) -> Fallible<SeloMeshConfig> {
        Ok(SeloMeshConfig {
            deployment: parse_mesh_name(DEPLOYMENT)?,
            tenant: parse_mesh_name(TENANT)?,
            network: self.tls.connecting(self.port),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero ttl")?,
            proof_ttl_ticks: NonZeroU64::new(60).ok_or("nonzero ticks")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        })
    }

    fn grants() -> Fallible<ClientGrants> {
        let expires_at =
            AuthorityTime(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 86_400);
        let host_keys = [HUB_SEED, DEDICATED_WITNESS_SEED, GATEWAY_SEED]
            .into_iter()
            .map(|seed| Ok((PrincipalAid::from(infra_node(seed)?), infra_key(seed)?)))
            .collect::<Fallible<BTreeMap<PrincipalAid, SoftwareKeyPair>>>()?;
        Ok(ClientGrants {
            host_keys,
            publisher: PrincipalAid::from(infra_node(HUB_SEED)?),
            expires_at,
        })
    }

    fn infra_client_mesh(&self, seed_byte: u8) -> Fallible<InfraClientMesh> {
        Ok(SeloMeshIdentity::bootstrap_infra(
            infra_key(seed_byte)?,
            Arc::clone(&self.directory),
            Self::grants()?,
            ClientOutboundAuthority,
            self.mesh_config()?,
            &self.trusted_roots,
        )?)
    }

    fn device_client_mesh(
        &self,
        device: &DeviceNodeAid,
        seed_byte: u8,
    ) -> Fallible<
        SeloMeshIdentity<
            SoftwareCustody,
            Arc<VerifiedKelDirectory>,
            ClientGrants,
            ClientOutboundAuthority,
        >,
    > {
        Ok(SeloMeshIdentity::new(
            device_mesh_node(device)?,
            custody(seed_byte)?,
            Some(0),
            Arc::clone(&self.directory),
            Self::grants()?,
            ClientOutboundAuthority,
            self.mesh_config()?,
        )?)
    }
}

struct ClientGrants {
    host_keys: BTreeMap<PrincipalAid, SoftwareKeyPair>,
    publisher: PrincipalAid,
    expires_at: AuthorityTime,
}

impl DelegationSource for ClientGrants {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let host = &binding.scope.actor.controller;
        let host_key =
            self.host_keys
                .get(host)
                .ok_or_else(|| SeloIdentityError::DelegationUnavailable {
                    reason: format!("{host:?} issues no client grants in this test"),
                })?;
        let grant_id_qb64 = digest(DigestCode::Blake3_256, b"s4b2-client-grant")
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?
            .to_qb64();
        let grant = DelegationGrant {
            id: grant_id_qb64
                .parse()
                .map_err(|_err| SeloIdentityError::InvalidIdentifier)?,
            deployment: binding.deployment.clone(),
            parent: GrantParent::Root,
            issuer: host.clone(),
            subject: binding.caller.principal.clone(),
            issuer_revision: binding.authority_revision,
            expires_at: self.expires_at,
            scopes: BTreeSet::from([binding.scope.clone()]),
        };
        Ok(vec![SignedDelegationGrant::sign(grant, host_key, None)?])
    }

    fn grant_issuer(&self, target: &NodeAid, _protocol: &ProtocolName) -> Option<PrincipalAid> {
        Some(PrincipalAid::from(target.clone()))
    }

    fn authority_revision(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<u64> {
        Some(0)
    }

    fn topic_grant_issuer(&self, _topic: &TopicName) -> Option<PrincipalAid> {
        Some(self.publisher.clone())
    }

    fn topic_authority_revision(&self, _topic: &TopicName) -> Option<u64> {
        Some(0)
    }
}

struct ClientOutboundAuthority;

impl MeshAuthority for ClientOutboundAuthority {
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        let expires_at = AuthorityTime(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(86_400, |d| d.as_secs().saturating_add(86_400)),
        );
        Some(OwnedResponderAuthority {
            hosting: HostingGrant {
                deployment: request.deployment.clone(),
                target: HostedActor {
                    actor: request.scope.actor.clone(),
                    placement: request.target.clone(),
                },
                controller_revision: 0,
                expires_at,
            },
            controller: IssuerAuthority::Active { revision: 0 },
            authoritative_epoch: None,
        })
    }

    fn delegation_authority(&self, _request: &RequestBinding) -> Option<DelegationAuthority> {
        None
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }

    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Err(ForwardingRefusal::PolicyDenied)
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

async fn build_witnessed_cold_external_sender(
    seed_byte: u8,
    ext_witness_seed: u8,
) -> Fallible<(ControllerAid, SoftwareCustody, VerifiedKel, FrameBatch)> {
    let temp = TempDir::new()?;
    let durability = NodeDurability::open(temp.path()).await?;
    let app = App::new()
        .store(durability.store_config())
        .actor(kel_hosting(
            DEFAULT_KEL_SNAPSHOT_CADENCE,
            DEFAULT_IDLE_PASSIVATION,
        )?)
        .start()
        .await?;

    let ext_witness_key = infra_key(ext_witness_seed)?;
    let ext_witness_aid = infra_aid(ext_witness_seed)?;
    let mut ext_signer = SoftwareWitnessSigner::new(ext_witness_key)?;

    let sender_custody = custody(seed_byte)?;
    let cfg = InceptionConfig::from_custody(&sender_custody)?
        .with_witnesses(vec![ext_witness_aid.as_basic_prefix().clone()], Some(1));
    let sender = incept(&sender_custody, &cfg)?;

    let mut gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: ext_witness_aid,
            admission: WitnessAdmissionPolicy::DesignatedWitnessOnly,
            event_limit: default_kel_limit(),
        },
    );
    let Outcome::Completed(proof) = settle_service(
        &mut gate,
        "cold_sender_witness_commit",
        CommitKelEvent {
            subject: sender.aid.clone(),
            frame: sender.inception_frame.clone(),
        },
    )
    .await?
    else {
        return Err("failed committing cold external sender inception for witness receipt".into());
    };
    let receipt = expect_receipt(&mut ext_signer, "cold_sender_witness_sign", proof).await?;
    drop(gate);
    app.shutdown().await?;
    durability.close().await?;

    let combined = [
        sender.inception_frame.as_bytes(),
        receipt.receipt.as_bytes(),
    ]
    .concat();
    let verified_kel = Verifier::new(VerificationPolicy::standard().min_witnesses(1))
        .verify_kel_stream(&combined)?;
    let batch = FrameBatch::new(vec![sender.inception_frame, receipt.receipt])?;
    Ok((sender.aid, sender_custody, verified_kel, batch))
}

async fn anchor_and_advance_owner_kel(
    harness: &mut MeshedS4b2Harness,
    gateway_witness: &bombay::remote::RemoteRef<WitnessIngress, InfraClientMesh>,
    interaction_frame: CesrFrame,
) -> TestOutcome {
    let ack = within(
        "witness_anchor_tel",
        gateway_witness.submit(interaction_frame.clone()),
    )
    .await???;
    let WitnessAck::Receipted { receipt } = ack else {
        return Err(format!("expected WitnessAck::Receipted, got {ack:?}").into());
    };
    harness
        .owner_kel_bytes
        .extend_from_slice(interaction_frame.as_bytes());
    harness
        .owner_kel_bytes
        .extend_from_slice(receipt.as_bytes());
    harness.owner_kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(&harness.owner_kel_bytes)?;
    harness.owner_ledger.observe_kel(&harness.owner_kel)?;
    Ok(())
}

async fn submit_meshed_vcp(
    harness: &mut MeshedS4b2Harness,
    gateway_witness: &bombay::remote::RemoteRef<WitnessIngress, InfraClientMesh>,
    tel_remote: &bombay::remote::RemoteRef<TelRegistryIngress, InfraClientMesh>,
) -> Fallible<EventSaid> {
    let issuer_id = harness.owner_aid.as_identifier().clone();
    let vcp_nonce = salt128_from(b"s4b2-vcp")?;
    let vcp_ser = RegistryInceptionBuilder::new(issuer_id.clone(), vcp_nonce.clone())
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let registry_said = EventSaid::new(vcp_ser.said().clone());
    let vcp_tel = TelEvent::RegistryInception(RegistryInception::new(RegistryInceptionFields {
        said: vcp_ser.said().clone(),
        issuer: issuer_id,
        config: vec![ConfigTrait::NoBackers],
        backer_threshold: Toad::exact(0, 0)?,
        backers: Vec::new(),
        nonce: vcp_nonce,
    })?);
    let vcp_staged = stage_v1_tel_event(
        &mut harness.owner_ledger,
        &harness.owner_custody,
        &harness.owner_kel,
        &vcp_tel,
    )?;
    anchor_and_advance_owner_kel(
        harness,
        gateway_witness,
        vcp_staged.anchored_interaction.interaction_frame,
    )
    .await?;

    let vcp_record = within(
        "tel_submit_vcp",
        tel_remote.submit_tel_frame(TelFrameSubmission {
            issuer: harness.owner_aid.clone(),
            anchoring_kel_sn: vcp_staged.anchored_interaction.sn,
            tel_frame: vcp_staged.tel_frame,
        }),
    )
    .await???;
    assert_eq!(vcp_record.ilk, TelIlk::Vcp);
    assert_eq!(vcp_record.registry_said, registry_said);
    Ok(registry_said)
}

async fn submit_meshed_iss_and_rev(
    harness: &mut MeshedS4b2Harness,
    gateway_witness: &bombay::remote::RemoteRef<WitnessIngress, InfraClientMesh>,
    tel_remote: &bombay::remote::RemoteRef<TelRegistryIngress, InfraClientMesh>,
    registry_said: &EventSaid,
) -> Fallible<EventSaid> {
    let issuer_id = harness.owner_aid.as_identifier().clone();
    let schema = parse_said_qb64(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let acdc = AcdcBuilder::with_schema_said(issuer_id.clone(), schema)
        .nonce(salt128_from(b"s4b2-acdc-nonce")?)
        .subject_nonce(salt128_from(b"s4b2-subj-nonce")?)
        .registry(registry_said.as_said().clone())
        .targeted_attributes(issuer_id, Some(ORG_ATTRS_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;
    let credential_said = EventSaid::new(acdc.said().clone());
    let iss_ser = IssueBuilder::new(
        acdc.said().clone(),
        registry_said.as_said().clone(),
        DT_TEL_ISS,
    )
    .build()?;
    let iss_said = EventSaid::new(iss_ser.said().clone());
    let iss_tel = TelEvent::Issue(Issue::new(
        iss_ser.said().clone(),
        acdc.said().clone(),
        registry_said.as_said().clone(),
        Cow::Borrowed(DT_TEL_ISS),
    ));
    let iss_staged = stage_v1_tel_event(
        &mut harness.owner_ledger,
        &harness.owner_custody,
        &harness.owner_kel,
        &iss_tel,
    )?;
    anchor_and_advance_owner_kel(
        harness,
        gateway_witness,
        iss_staged.anchored_interaction.interaction_frame,
    )
    .await?;

    let iss_record = within(
        "tel_submit_iss",
        tel_remote.submit_tel_frame(TelFrameSubmission {
            issuer: harness.owner_aid.clone(),
            anchoring_kel_sn: iss_staged.anchored_interaction.sn,
            tel_frame: iss_staged.tel_frame,
        }),
    )
    .await???;
    assert_eq!(iss_record.ilk, TelIlk::Iss);
    assert_eq!(iss_record.subject_said, credential_said);

    let rev_ser = RevokeBuilder::new(
        credential_said.as_said().clone(),
        registry_said.as_said().clone(),
        iss_said.as_said().clone(),
        DT_TEL_REV,
    )
    .build()?;
    let rev_tel = TelEvent::Revoke(Revoke::new(
        rev_ser.said().clone(),
        credential_said.as_said().clone(),
        registry_said.as_said().clone(),
        iss_said.as_said().clone(),
        Cow::Borrowed(DT_TEL_REV),
    ));
    let rev_staged = stage_v1_tel_event(
        &mut harness.owner_ledger,
        &harness.owner_custody,
        &harness.owner_kel,
        &rev_tel,
    )?;
    anchor_and_advance_owner_kel(
        harness,
        gateway_witness,
        rev_staged.anchored_interaction.interaction_frame,
    )
    .await?;

    let rev_record = within(
        "tel_submit_rev",
        tel_remote.submit_tel_frame(TelFrameSubmission {
            issuer: harness.owner_aid.clone(),
            anchoring_kel_sn: rev_staged.anchored_interaction.sn,
            tel_frame: rev_staged.tel_frame,
        }),
    )
    .await???;
    assert_eq!(rev_record.ilk, TelIlk::Rev);
    assert_eq!(rev_record.tel_sn, 1);
    Ok(credential_said)
}

async fn verify_meshed_tel_lifecycle_and_revocation_topic(
    harness: &mut MeshedS4b2Harness,
    gateway_witness: &bombay::remote::RemoteRef<WitnessIngress, InfraClientMesh>,
    tel_remote: &bombay::remote::RemoteRef<TelRegistryIngress, InfraClientMesh>,
    tel_revoked_sub: &mut TopicSubscriber<TelRevokedNotice, InfraClientMesh>,
) -> TestOutcome {
    let registry_said = submit_meshed_vcp(harness, gateway_witness, tel_remote).await?;
    let credential_said =
        submit_meshed_iss_and_rev(harness, gateway_witness, tel_remote, &registry_said).await?;

    let status = within(
        "tel_query_status_revoked",
        tel_remote.query_tel_status(TelStatusQuery {
            registry_said: registry_said.clone(),
            subject_said: credential_said.clone(),
        }),
    )
    .await???;
    assert_eq!(status.head.ilk, TelIlk::Rev);
    assert!(status.issuance_frame.is_some());

    let range = within(
        "tel_query_range",
        tel_remote.query_tel_cesr_range(TelCesrRangeQuery {
            registry_said: registry_said.clone(),
            cursor: TelStreamCursor {
                after_stream_version: 0,
            },
            limit: TelRangeLimit::new(16)?,
        }),
    )
    .await???;
    assert_eq!(range.frames().frames().len(), 3);

    let revoked_notice = within("tel_revoked_topic_recv", tel_revoked_sub.recv()).await?;
    let TopicRecv::Delivered(delivery) = revoked_notice else {
        return Err(format!("expected TelRevokedNotice delivery, got {revoked_notice:?}").into());
    };
    let pinned_hubs = BTreeSet::from([infra_aid(HUB_SEED)?]);
    let verified_notice = VerifiedTelRevokedNotice::admit(
        &delivery.binding().publisher,
        delivery.payload().clone(),
        &pinned_hubs,
    )?;
    assert_eq!(verified_notice.registry_said(), &registry_said);
    assert_eq!(verified_notice.subject_said(), &credential_said);
    Ok(())
}

async fn verify_meshed_oauth_par_lifecycle(
    unpinned_oauth: &bombay::remote::RemoteRef<OAuthGrantIngress, InfraClientMesh>,
    gateway_oauth: &bombay::remote::RemoteRef<OAuthGrantIngress, InfraClientMesh>,
) -> TestOutcome {
    let par_req = StageParRpcRequest {
        request_uri: "urn:ietf:params:oauth:request_uri:s4b2-par-1".to_owned(),
        client_id: "https://client.selo.example".to_owned(),
        redirect_uri: "https://client.selo.example/cb".to_owned(),
        pkce_s256_challenge: BASE64_STANDARD.encode(Sha256::digest(b"s4b2-verifier")),
        scope: Some("openid selo.identity".to_owned()),
        state: Some("st-1".to_owned()),
        rar_authorization_details_json: None,
        dpop_jkt: None,
        ttl_secs: 90,
    };
    let unpinned_par = within(
        "unpinned_stage_par",
        unpinned_oauth.stage_par(par_req.clone()),
    )
    .await?;
    assert!(
        matches!(
            unpinned_par,
            Ok(Err(OAuthGrantRpcRefusal::UnauthorizedCaller)) | Err(_)
        ),
        "unpinned non-gateway node must be refused by OAuthGrantIngress, got {unpinned_par:?}"
    );

    within(
        "gateway_stage_par",
        gateway_oauth.stage_par(par_req.clone()),
    )
    .await???;
    let consume_req = ConsumeParRpcRequest {
        request_uri: par_req.request_uri.clone(),
        client_id: par_req.client_id.clone(),
    };
    let consumed = within(
        "gateway_consume_par_1",
        gateway_oauth.consume_par(consume_req.clone()),
    )
    .await???;
    assert_eq!(consumed.client_id, par_req.client_id);
    assert_eq!(consumed.redirect_uri, par_req.redirect_uri);
    assert!(consumed.expires_at_unix_s > 0);

    let replayed_par = within(
        "gateway_consume_par_replay",
        gateway_oauth.consume_par(consume_req),
    )
    .await??;
    assert_eq!(
        replayed_par,
        Err(OAuthGrantRpcRefusal::AlreadyConsumedOrReplayed)
    );
    Ok(())
}

async fn verify_meshed_external_mailbox_and_replay_guard(
    harness: &MeshedS4b2Harness,
    unpinned_mailbox: &bombay::remote::RemoteRef<DeviceMailboxActor, InfraClientMesh>,
    gateway_mailbox: &bombay::remote::RemoteRef<DeviceMailboxActor, InfraClientMesh>,
    phone_mailbox: &bombay::remote::RemoteRef<
        DeviceMailboxActor,
        SeloMeshIdentity<
            SoftwareCustody,
            Arc<VerifiedKelDirectory>,
            ClientGrants,
            ClientOutboundAuthority,
        >,
    >,
) -> TestOutcome {
    let empty_fetch = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(8)?,
    };
    let (cold_sender_aid, cold_sender_custody, cold_sender_kel, cold_inline_kel) =
        Box::pin(build_witnessed_cold_external_sender(0x91, 0xD4)).await?;
    let fresh_dt = current_keri_utc_datetime()?;
    let (signed_exn, cmd_said) = sign_external_exn(
        &cold_sender_aid,
        &cold_sender_custody,
        &cold_sender_kel,
        &harness.owner_aid,
        &fresh_dt,
    )?;
    let env_1 = build_external_envelope(&harness.phone_aid, &cold_sender_aid, &cmd_said, 0x41)?;
    let env_2 = build_external_envelope(&harness.phone_aid, &cold_sender_aid, &cmd_said, 0x42)?;
    assert_ne!(env_1.envelope_said, env_2.envelope_said);

    let unpinned_ext = within(
        "unpinned_enqueue_external",
        unpinned_mailbox.enqueue_external(
            harness.phone_aid.clone(),
            ExternalMailboxEnqueue {
                envelope: env_1.clone(),
                proof: ExternalSenderProof {
                    signed_exn: signed_exn.clone(),
                    inline_sender_kel: Some(cold_inline_kel.clone()),
                },
            },
        ),
    )
    .await?;
    assert!(
        matches!(
            unpinned_ext,
            Ok(Err(RelayRefusal::UnauthorizedCaller)) | Err(_)
        ),
        "unpinned caller must be refused on enqueue_external, got {unpinned_ext:?}"
    );

    let receipt_1 = within(
        "gateway_enqueue_external_1",
        gateway_mailbox.enqueue_external(
            harness.phone_aid.clone(),
            ExternalMailboxEnqueue {
                envelope: env_1.clone(),
                proof: ExternalSenderProof {
                    signed_exn: signed_exn.clone(),
                    inline_sender_kel: Some(cold_inline_kel.clone()),
                },
            },
        ),
    )
    .await???;
    assert_eq!(receipt_1.disposition, EnqueueDisposition::Enqueued);

    let fetched = within(
        "phone_fetch_external",
        phone_mailbox.fetch_batch(harness.phone_aid.clone(), empty_fetch),
    )
    .await???;
    assert_eq!(fetched.items().len(), 1);
    assert_eq!(fetched.items()[0].envelope_said, env_1.envelope_said);
    let _ = within(
        "phone_ack_external",
        phone_mailbox.ack_up_to(harness.phone_aid.clone(), MailboxSeq::new(NonZeroU64::MIN)),
    )
    .await???;

    let replay_attempt = within(
        "gateway_enqueue_external_replay_after_ack",
        gateway_mailbox.enqueue_external(
            harness.phone_aid.clone(),
            ExternalMailboxEnqueue {
                envelope: env_2,
                proof: ExternalSenderProof {
                    signed_exn,
                    inline_sender_kel: Some(cold_inline_kel),
                },
            },
        ),
    )
    .await??;
    assert_eq!(replay_attempt, Err(RelayRefusal::ReplayedExternalExn));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn meshed_fjall_selo_node_exposes_tel_oauth_grants_and_external_mailbox_replay_guards()
-> TestOutcome {
    let mut harness = Box::pin(MeshedS4b2Harness::launch()).await?;
    let hub_node = harness.hub_node.clone();

    let gateway_app = Box::pin(
        App::new()
            .identity(harness.infra_client_mesh(GATEWAY_SEED)?)
            .start(),
    )
    .await?;
    let unpinned_app = Box::pin(
        App::new()
            .identity(harness.infra_client_mesh(PUSH_SEED)?)
            .actor(TopicSubscriberAnchor)
            .start(),
    )
    .await?;
    let phone_app = Box::pin(
        App::new()
            .identity(harness.device_client_mesh(&harness.phone_aid, PHONE_SEED)?)
            .start(),
    )
    .await?;

    let sub_actor = ActorName::try_from(Box::<str>::from("selo-tel-revoked-subscriber"))
        .map_err(|err| format!("actor name refused: {err:?}"))?;
    let mut tel_revoked_sub = within(
        "subscribe_tel_revoked",
        unpinned_app.topic_subscriber::<TopicSubscriberAnchor, TelRevokedNotice, _>(
            TopicName::try_from(SeloTopic::TelRevoked)?,
            TopicSubscriberConfig::standard().with_actor_name(sub_actor),
        ),
    )
    .await??;
    let _admitted = within(
        "request_tel_revoked_replay_gate",
        tel_revoked_sub.request_replay(&hub_node, None, STEP_TIMEOUT),
    )
    .await??;

    let phone_mailbox = phone_app.remote::<DeviceMailboxActor>(hub_node.clone());
    let empty_fetch = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(8)?,
    };
    let mut warmed = false;
    for _ in 0..40 {
        if let Ok(Ok(batch)) = phone_mailbox
            .fetch_batch(harness.phone_aid.clone(), empty_fetch)
            .await
        {
            assert_eq!(batch.items(), &[]);
            warmed = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        warmed,
        "phone delegated KEL did not sync into hub directory in time"
    );

    let gateway_witness = gateway_app.remote::<WitnessIngress>(harness.witness_node.clone());
    let tel_remote = gateway_app.remote::<TelRegistryIngress>(hub_node.clone());
    Box::pin(verify_meshed_tel_lifecycle_and_revocation_topic(
        &mut harness,
        &gateway_witness,
        &tel_remote,
        &mut tel_revoked_sub,
    ))
    .await?;

    let unpinned_oauth = unpinned_app.remote::<OAuthGrantIngress>(hub_node.clone());
    let gateway_oauth = gateway_app.remote::<OAuthGrantIngress>(hub_node.clone());
    Box::pin(verify_meshed_oauth_par_lifecycle(
        &unpinned_oauth,
        &gateway_oauth,
    ))
    .await?;

    let unpinned_mailbox = unpinned_app.remote::<DeviceMailboxActor>(hub_node.clone());
    let gateway_mailbox = gateway_app.remote::<DeviceMailboxActor>(hub_node);
    Box::pin(verify_meshed_external_mailbox_and_replay_guard(
        &harness,
        &unpinned_mailbox,
        &gateway_mailbox,
        &phone_mailbox,
    ))
    .await?;

    drop(tel_revoked_sub);
    phone_app.shutdown().await?;
    unpinned_app.shutdown().await?;
    gateway_app.shutdown().await?;
    Ok(())
}
