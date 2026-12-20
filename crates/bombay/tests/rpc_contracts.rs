//! Comprehensive byte-exact CESR preservation, negative wire framing, `SELO_RPC_WIRE_LIMITS`,
//! and live Bombay mesh RPC contract tests for `WitnessRpc`, `RegistrarRpc`, and `RelayRpc`.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, DelegationGrant, DiscoveryEpoch,
    EvidenceClaims, ForwardingRefusal, GrantId, GrantParent, IdentityNameError,
    OperationPermission, PrincipalAid, RequestBinding, TopicAuthorityRequest, VerificationEpoch,
};
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, MeshIdentity, Network, OperationMutability,
    OwnedResponderAuthority, RemoteActor, json,
};
use bombay::{App, MethodCalls, Registrations, RunningApp};
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, EventMessage, InteractionBuilder,
    RotationBuilder, RoutedBody, Serialize as KeriSerialize,
};
use keri_events::{BasicPrefix, Digest, Identifier, KeriEvent, Receipt, SigningThreshold};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use selo_bombay::{
    BoundRelayEnvelope, DEFAULT_KEL_PAGE_MAX_EVENTS, DEFAULT_RELAY_FETCH_MAX_ITEMS,
    DEFAULT_RELAY_FETCH_MAX_RAW_BYTES, DelegationSource, EventSaid, HANDLE_CLAIM_ROUTE,
    HandleClaimOutcome, HandleClaimRequest, HandleKind, HandleRecord, HandleResolveOutcome,
    HandleResolveRequest, InfraNodeAid, KelCoordinate, KelPageCursor, MAX_HANDLE_BYTES,
    MAX_HANDLE_CLAIM_REPLY_RPC_BYTES, MAX_HANDLE_LOCAL_BYTES, MAX_KEL_PAGE_EVENTS,
    MAX_KEL_PAGE_RAW_BYTES, MAX_KSN_REPLY_RPC_BYTES, MAX_RECEIPT_RPC_BYTES,
    MAX_RECEIPTS_PER_KEL_RECORD, MAX_RELAY_ENVELOPE_RPC_BYTES, MAX_RELAY_FETCH_ITEMS,
    MAX_RELAY_FETCH_RAW_BYTES, MAX_RPC_RAW_PAYLOAD_BYTES, MAX_WITNESS_EVENT_RPC_BYTES,
    MAX_WITNESS_KEL_RECORD_RPC_BYTES, MIN_KEL_PAGE_MAX_RAW_BYTES, MIN_RELAY_FETCH_MAX_RAW_BYTES,
    MeshAuthority, NormalizedHandle, QueuedRelayMessage, REGISTRAR_RPC_PROTOCOL,
    RELAY_RPC_PROTOCOL, ReceiptFrame, RegistrarPort, RegistrarRejection, RegistrarRpc,
    RelayAckOutcome, RelayAckReceipt, RelayAckRequest, RelayClientError, RelayEnqueueDisposition,
    RelayEnqueueOutcome, RelayEnqueueReceipt, RelayEnqueueRequest, RelayFetchCursor,
    RelayFetchOutcome, RelayFetchPage, RelayFetchRequest, RelayPort, RelayRejection, RelayRpc,
    RelayWakeSignal, ReplyFrame, RpcCallerContext, RpcFuture, RpcWireError, SELO_RPC_INPUT_BYTES,
    SELO_RPC_PROOF_BYTES, SELO_RPC_WIRE_LIMITS, SeloIdentityError, SeloMeshConfig, SeloMeshExt,
    SeloMeshIdentity, SignedDelegationGrant, StaticDelegationSource, VerifiedKelDirectory,
    WITNESS_RPC_PROTOCOL, WitnessEscrowReason, WitnessKelPage, WitnessKelPageOutcome,
    WitnessKelPageRequest, WitnessKelRecord, WitnessKeyState, WitnessKeyStateOutcome,
    WitnessKeyStateRequest, WitnessPort, WitnessReceiptResponse, WitnessRejection, WitnessRpc,
    WitnessSubmitOutcome, WitnessSubmitRequest, bootstrap_infra_node_aid,
};
use selo_core::{
    CesrFrame, CommandId, EnvelopeContext, InceptionConfig, KeyAlgorithm, KeyTransferability,
    SecretSeed, SenderSigningSlot, Signer, SoftwareCustody, SoftwareKeyPair, TryCryptoRng, TryRng,
    WakeClass, XWingEncryptionKeyring, XWingKeyPair, XWingKeyPurpose, incept, interact,
    open_push_teaser, open_relay, seal_push_teaser, seal_relay,
};
use selo_verify::{DEFAULT_MESSAGE_LIMITS, VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const PROOF_TTL: NonZeroU64 = match NonZeroU64::new(60) {
    Some(value) => value,
    None => unreachable!(),
};

struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn from_tag(tag: &[u8]) -> Self {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for &b in tag {
            state = state.rotate_left(7) ^ u64::from(b).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        Self { state }
    }

    fn next_u64_raw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.next_u64_raw().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.fill(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.fill(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

fn name<N: TryFrom<Box<str>, Error = IdentityNameError>>(
    value: &str,
) -> Result<N, Box<dyn std::error::Error>> {
    N::try_from(Box::from(value))
        .map_err(|err| format!("invalid test name {value}: {err:?}").into())
}

fn make_keypair(
    algorithm: KeyAlgorithm,
    transferability: KeyTransferability,
    seed_byte: u8,
) -> Result<SoftwareKeyPair, Box<dyn std::error::Error>> {
    let mut seed = [seed_byte; 32];
    let secret = SecretSeed::from_bytes(&mut seed)?;
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        transferability,
        secret,
    )?)
}

fn make_basic_principal(
    keypair: &SoftwareKeyPair,
) -> Result<PrincipalAid, Box<dyn std::error::Error>> {
    let vk = keypair.current_verifying_key()?;
    Ok(PrincipalAid::try_from(Identifier::Basic(
        BasicPrefix::from_matter(vk.as_matter().clone().into_static()),
    ))?)
}

struct TestControllerFixture {
    aid: PrincipalAid,
    custody: SoftwareCustody,
    inception_frame: CesrFrame,
    inception_sn: u64,
    inception_said: EventSaid,
    ixn_frame: CesrFrame,
    ixn_sn: u64,
    ixn_said: EventSaid,
    ixn2_frame: CesrFrame,
    kel_stream: Vec<u8>,
}

fn build_controller_fixture(
    seed_byte: u8,
) -> Result<TestControllerFixture, Box<dyn std::error::Error>> {
    let mut current_seed = [seed_byte; 32];
    let custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut current_seed)?,
    )?;
    let config = InceptionConfig::from_custody(&custody)?;
    let incepted = incept(&custody, &config)?;
    let inception_frame = incepted.inception_frame;
    let (icp_msg, _) = EventMessage::parse(inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let aid = PrincipalAid::try_from(icp_msg.event().prefix().clone().into_static())?;
    let inception_said = EventSaid::from_said(icp_msg.event().said().clone().into_static());

    let kel0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(inception_frame.as_bytes())?;
    let mut controller = incepted.controller;
    let ixn = interact(&controller, &custody, &kel0, vec![])?;
    let ixn_frame = ixn.interaction_frame;
    let (ixn_msg, _) = EventMessage::parse(ixn_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let ixn_said = EventSaid::from_said(ixn_msg.event().said().clone().into_static());

    let mut kel_stream = inception_frame.as_bytes().to_vec();
    kel_stream.extend_from_slice(ixn_frame.as_bytes());
    let kel1 = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&kel_stream)?;
    controller.observe_kel(&kel1)?;
    let ixn2 = interact(&controller, &custody, &kel1, vec![])?;

    Ok(TestControllerFixture {
        aid,
        custody,
        inception_frame,
        inception_sn: 0,
        inception_said,
        ixn_frame,
        ixn_sn: 1,
        ixn_said,
        ixn2_frame: ixn2.interaction_frame,
        kel_stream,
    })
}

fn build_witness_pair(
    seed_byte: u8,
) -> Result<(SoftwareKeyPair, InfraNodeAid), Box<dyn std::error::Error>> {
    let key = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed_byte,
    )?;
    let aid = bootstrap_infra_node_aid(&key)?;
    Ok((key, aid))
}

fn build_nontrans_receipt_frame(
    witness_key: &SoftwareKeyPair,
    witness_aid: &InfraNodeAid,
    event_frame: &CesrFrame,
) -> Result<ReceiptFrame, Box<dyn std::error::Error>> {
    let (parsed, _) = EventMessage::parse(event_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let body = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?;
    let cigar = witness_key.sign_unindexed(parsed.body())?;
    let mut framed = body.as_bytes().to_vec();
    framed.extend_from_slice(b"-CAB");
    framed.extend_from_slice(witness_aid.to_qb64().as_bytes());
    framed.extend_from_slice(cigar.to_qb64().as_bytes());
    Ok(ReceiptFrame::from_single_receipt_default(framed)?)
}

fn build_witness_indexed_receipt_frame(
    witness_key: &KeyPair<Ed25519>,
    event_frame: &CesrFrame,
    index: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (parsed, _) = EventMessage::parse(event_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let body = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?;
    let sig = witness_key.sign_indexed(parsed.body(), index, IndexMode::Both)?;
    let mut framed = body.as_bytes().to_vec();
    framed.extend_from_slice(b"-BAB");
    framed.extend_from_slice(sig.to_qb64().as_bytes());
    Ok(framed)
}

fn build_signed_nontrans_reply_frame(
    signer_key: &SoftwareKeyPair,
    signer_prefix: &BasicPrefix<'_>,
    route: &str,
    payload_json: &str,
) -> Result<ReplyFrame, Box<dyn std::error::Error>> {
    let body = RoutedBody::write_reply(
        "2026-12-20T15:00:00.000000+00:00",
        route,
        payload_json,
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    let cigar = signer_key.sign_unindexed(&body)?;
    let mut framed = body;
    framed.extend_from_slice(b"-CAB");
    framed.extend_from_slice(signer_prefix.to_qb64().as_bytes());
    framed.extend_from_slice(cigar.to_qb64().as_bytes());
    Ok(ReplyFrame::from_single_reply_default(framed)?)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x82);
        out.push(u8::try_from(len >> 8).unwrap_or(0));
        out.push(u8::try_from(len & 0xFF).unwrap_or(0));
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn pem_encode_base64(label: &str, der: &[u8]) -> Box<str> {
    let b64 = base64_encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    let _ = writeln!(pem, "-----END {label}-----");
    base64_encode(pem.as_bytes()).into_boxed_str()
}

struct LoopbackMtlsMaterial {
    root_ca: Box<str>,
    cert: Box<str>,
    key: Box<str>,
}

fn der_cn_dn(common_name: &[u8]) -> Vec<u8> {
    der_seq(&[der_tlv(
        0x31,
        &der_seq(&[
            vec![0x06, 0x03, 0x55, 0x04, 0x03],
            der_tlv(0x0C, common_name),
        ]),
    )])
}

fn der_spki_p256(pub_point: &[u8]) -> Vec<u8> {
    let oid_ec_pub = vec![0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let oid_p256 = vec![0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    der_seq(&[der_seq(&[oid_ec_pub, oid_p256]), der_bit_string(pub_point)])
}

fn build_loopback_mtls_material(
    seed_byte: u8,
) -> Result<LoopbackMtlsMaterial, Box<dyn std::error::Error>> {
    let ca_key = P256SigningKey::from_slice(&[seed_byte; 32])?;
    let ca_pub = ca_key.verifying_key().to_encoded_point(false);
    let leaf_scalar = [seed_byte.wrapping_add(1); 32];
    let leaf_key = P256SigningKey::from_slice(&leaf_scalar)?;
    let leaf_pub = leaf_key.verifying_key().to_encoded_point(false);

    let oid_ec_pub = vec![0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let oid_p256 = vec![0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let sig_alg = der_seq(&[vec![
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    ]]);
    let validity = der_seq(&[
        der_tlv(0x18, b"20200101000000Z"),
        der_tlv(0x18, b"20991231235959Z"),
    ]);
    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);

    let ca_dn = der_cn_dn(b"selo-test-ca");
    let ca_bc = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1D, 0x13],
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq(&[vec![0x01, 0x01, 0xFF]])),
    ]);
    let ca_ku = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1D, 0x0F],
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &[0x03, 0x02, 0x01, 0x06]),
    ]);
    let ca_tbs = der_seq(&[
        version.clone(),
        vec![0x02, 0x01, 0x01],
        sig_alg.clone(),
        ca_dn.clone(),
        validity.clone(),
        ca_dn.clone(),
        der_spki_p256(ca_pub.as_bytes()),
        der_tlv(0xA3, &der_seq(&[ca_bc, ca_ku])),
    ]);
    let ca_sig: P256Signature = ca_key.sign(&ca_tbs);
    let ca_der = der_seq(&[
        ca_tbs,
        sig_alg.clone(),
        der_bit_string(ca_sig.to_der().as_bytes()),
    ]);

    let leaf_bc = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1D, 0x13],
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq(&[])),
    ]);
    let leaf_ku = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1D, 0x0F],
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &[0x03, 0x02, 0x07, 0x80]),
    ]);
    let eku_val = der_seq(&[
        vec![0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        vec![0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02],
    ]);
    let leaf_ext_ku = der_seq(&[vec![0x06, 0x03, 0x55, 0x1D, 0x25], der_tlv(0x04, &eku_val)]);
    let leaf_san = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1D, 0x11],
        der_tlv(
            0x04,
            &der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])]),
        ),
    ]);
    let leaf_tbs = der_seq(&[
        version,
        vec![0x02, 0x01, 0x02],
        sig_alg.clone(),
        ca_dn,
        validity,
        der_cn_dn(b"localhost"),
        der_spki_p256(leaf_pub.as_bytes()),
        der_tlv(0xA3, &der_seq(&[leaf_bc, leaf_ku, leaf_ext_ku, leaf_san])),
    ]);
    let leaf_sig: P256Signature = ca_key.sign(&leaf_tbs);
    let leaf_der = der_seq(&[
        leaf_tbs,
        sig_alg,
        der_bit_string(leaf_sig.to_der().as_bytes()),
    ]);

    let ec_priv = der_seq(&[
        vec![0x02, 0x01, 0x01],
        der_tlv(0x04, &leaf_scalar),
        der_tlv(0xA1, &der_bit_string(leaf_pub.as_bytes())),
    ]);
    let pkcs8_der = der_seq(&[
        vec![0x02, 0x01, 0x00],
        der_seq(&[oid_ec_pub, oid_p256]),
        der_tlv(0x04, &ec_priv),
    ]);
    Ok(LoopbackMtlsMaterial {
        root_ca: pem_encode_base64("CERTIFICATE", &ca_der),
        cert: pem_encode_base64("CERTIFICATE", &leaf_der),
        key: pem_encode_base64("PRIVATE KEY", &pkcs8_der),
    })
}

fn free_loopback_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok(port)
}

fn loopback_peer_network(mtls: &LoopbackMtlsMaterial, port: u16) -> Network {
    Network::router(
        ConnectionEndpoints {
            addresses: vec![format!("127.0.0.1:{port}")],
            certificate: CredentialSource::Base64(mtls.cert.clone()),
            private_key: CredentialSource::Base64(mtls.key.clone()),
        },
        None,
        CredentialSource::Base64(mtls.root_ca.clone()),
    )
}

fn loopback_client_network(mtls: &LoopbackMtlsMaterial, port: u16) -> Network {
    Network::client(
        ConnectionEndpoints {
            addresses: vec![format!("127.0.0.1:{port}")],
            certificate: CredentialSource::Base64(mtls.cert.clone()),
            private_key: CredentialSource::Base64(mtls.key.clone()),
        },
        CredentialSource::Base64(mtls.root_ca.clone()),
    )
}

fn build_signed_transferable_reply_bytes<S: Signer>(
    signer: &S,
    owner_aid: &PrincipalAid,
    est_sn: &str,
    est_said: &EventSaid,
    route: &str,
    payload_json: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>>
where
    S::Error: std::error::Error + 'static,
{
    let body = RoutedBody::write_reply(
        "2026-12-20T15:00:00.000000+00:00",
        route,
        payload_json,
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    let indexed_sig = signer.sign_indexed(&body, 0, None)?;
    let mut framed = body;
    framed.extend_from_slice(b"-FAB");
    framed.extend_from_slice(owner_aid.to_qb64().as_bytes());
    framed.extend_from_slice(est_sn.as_bytes());
    framed.extend_from_slice(est_said.to_qb64().as_bytes());
    framed.extend_from_slice(b"-AAB");
    framed.extend_from_slice(indexed_sig.to_qb64().as_bytes());
    Ok(framed)
}

struct KsnReplySpec<'a> {
    aid: &'a PrincipalAid,
    sn: u64,
    said: &'a EventSaid,
    event_type: &'a str,
    est: &'a KelCoordinate,
    vk_qb64: &'a str,
    next_digest_qb64: &'a str,
}

fn build_ksn_reply(
    witness_key: &SoftwareKeyPair,
    witness_aid: &InfraNodeAid,
    spec: &KsnReplySpec<'_>,
) -> Result<ReplyFrame, Box<dyn std::error::Error>> {
    let payload = format!(
        "{{\"vn\":[1,0],\"i\":\"{}\",\"s\":\"{:x}\",\"p\":\"\",\"d\":\"{}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"{}\",\"kt\":\"1\",\"k\":[\"{}\"],\"nt\":\"1\",\"n\":[\"{}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"{:x}\",\"d\":\"{}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}",
        spec.aid.to_qb64(),
        spec.sn,
        spec.said.to_qb64(),
        spec.event_type,
        spec.vk_qb64,
        spec.next_digest_qb64,
        spec.est.sn,
        spec.est.said.to_qb64()
    );
    let route = format!("/ksn/{}", spec.aid.to_qb64());
    build_signed_nontrans_reply_frame(witness_key, witness_aid.as_basic_prefix(), &route, &payload)
}

#[derive(Clone, Copy)]
enum KsnTargetEvent {
    Inception,
    Interaction,
}

fn build_ksn_for_fixture(
    witness_key: &SoftwareKeyPair,
    witness_aid: &InfraNodeAid,
    fx: &TestControllerFixture,
    target: KsnTargetEvent,
) -> Result<ReplyFrame, Box<dyn std::error::Error>> {
    let frame = match target {
        KsnTargetEvent::Inception => &fx.inception_frame,
        KsnTargetEvent::Interaction => &fx.ixn_frame,
    };
    let (icp_msg, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let KeriEvent::Inception(icp) = icp_msg.event() else {
        return Err("expected inception event".into());
    };
    let vk_qb64 = icp.keys()[0].to_qb64();
    let next_qb64 = icp.next_keys()[0].to_qb64();
    let (msg, _) = EventMessage::parse(frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let sn = u64::try_from(msg.event().sn().value())?;
    let said = EventSaid::from_said(msg.event().said().clone().into_static());
    let est = KelCoordinate {
        sn: fx.inception_sn,
        said: fx.inception_said.clone(),
    };
    build_ksn_reply(
        witness_key,
        witness_aid,
        &KsnReplySpec {
            aid: &fx.aid,
            sn,
            said: &said,
            event_type: msg.event().message_type().code(),
            est: &est,
            vk_qb64: &vk_qb64,
            next_digest_qb64: &next_qb64,
        },
    )
}

struct SealedRelayPair {
    context: EnvelopeContext,
    envelope: selo_core::SealedRelayEnvelope,
    teaser: selo_core::SealedPushTeaser,
    relay_ring: XWingEncryptionKeyring,
    teaser_ring: XWingEncryptionKeyring,
}

fn seal_test_relay_pair(
    sender: &TestControllerFixture,
    recipient_aid: &PrincipalAid,
    relay_seed: u8,
    teaser_seed: u8,
    payload: &[u8],
    teaser_text: &[u8],
    wake_class: WakeClass,
) -> Result<SealedRelayPair, Box<dyn std::error::Error>> {
    let mut r_seed = [relay_seed; 32];
    let mut t_seed = [teaser_seed; 32];
    let relay_kp = XWingKeyPair::from_seed(
        XWingKeyPurpose::RelayEnvelope,
        SecretSeed::from_bytes(&mut r_seed)?,
    );
    let teaser_kp = XWingKeyPair::from_seed(
        XWingKeyPurpose::PushTeaser,
        SecretSeed::from_bytes(&mut t_seed)?,
    );
    let relay_pk = relay_kp.public_key().clone();
    let teaser_pk = teaser_kp.public_key().clone();
    let relay_ring = XWingEncryptionKeyring::new(relay_kp);
    let teaser_ring = XWingEncryptionKeyring::new(teaser_kp);
    let command_id = CommandId::derive(sender.aid.as_ref(), recipient_aid.as_ref(), payload)?;
    let context = EnvelopeContext::new(
        sender.aid.as_ref().clone(),
        recipient_aid.as_ref().clone(),
        command_id,
        wake_class,
    );
    let mut rng_a = DeterministicRng::from_tag(b"selo.rpc.test.relay");
    let mut rng_b = DeterministicRng::from_tag(b"selo.rpc.test.teaser");
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let envelope = seal_relay(&context, &relay_pk, &slot, payload, &mut rng_a)?;
    let teaser = seal_push_teaser(&context, &teaser_pk, &slot, teaser_text, &mut rng_b)?;
    Ok(SealedRelayPair {
        context,
        envelope,
        teaser,
        relay_ring,
        teaser_ring,
    })
}

fn cesr_count_code(tag: [u8; 2], count: usize) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let hi = (count >> 6) & 0x3F;
    let lo = count & 0x3F;
    let mut out = String::with_capacity(4);
    out.push(char::from(tag[0]));
    out.push(char::from(tag[1]));
    out.push(char::from(B64[hi]));
    out.push(char::from(B64[lo]));
    out
}

fn build_padded_nontrans_reply_frame(
    signer_key: &SoftwareKeyPair,
    signer_prefix: &BasicPrefix<'_>,
    route: &str,
    payload_json: &str,
    couple_count: usize,
) -> Result<ReplyFrame, Box<dyn std::error::Error>> {
    let body = RoutedBody::write_reply(
        "2026-12-20T15:00:00.000000+00:00",
        route,
        payload_json,
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    let cigar = signer_key.sign_unindexed(&body)?;
    let mut framed = body;
    framed.extend_from_slice(cesr_count_code(*b"-C", couple_count).as_bytes());
    for _ in 0..couple_count {
        framed.extend_from_slice(signer_prefix.to_qb64().as_bytes());
        framed.extend_from_slice(cigar.to_qb64().as_bytes());
    }
    Ok(ReplyFrame::from_single_reply_default(framed)?)
}

fn build_padded_event_frame(
    fx: &TestControllerFixture,
    sig_count: usize,
) -> Result<CesrFrame, Box<dyn std::error::Error>> {
    let (parsed, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let sig = fx.custody.sign_indexed(parsed.body(), 0, None)?;
    let mut framed = parsed.body().to_vec();
    framed.extend_from_slice(cesr_count_code(*b"-A", sig_count).as_bytes());
    for _ in 0..sig_count {
        framed.extend_from_slice(sig.to_qb64().as_bytes());
    }
    Ok(CesrFrame::from_single_event_default(framed)?)
}

fn build_padded_receipt_frame(
    w_key: &SoftwareKeyPair,
    w_aid: &InfraNodeAid,
    event_frame: &CesrFrame,
    couple_count: usize,
) -> Result<ReceiptFrame, Box<dyn std::error::Error>> {
    let (parsed, _) = EventMessage::parse(event_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let mut rct = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?
    .as_bytes()
    .to_vec();
    let cigar = w_key.sign_unindexed(parsed.body())?;
    rct.extend_from_slice(cesr_count_code(*b"-C", couple_count).as_bytes());
    for _ in 0..couple_count {
        rct.extend_from_slice(w_aid.to_qb64().as_bytes());
        rct.extend_from_slice(cigar.to_qb64().as_bytes());
    }
    Ok(ReceiptFrame::from_single_receipt_default(rct)?)
}

fn wrap_bombay_forwarded_request<T: serde::Serialize>(
    protocol: &str,
    operation: &str,
    aid: &PrincipalAid,
    args: &T,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let aid_str = aid.to_qb64();
    let envelope = serde_json::json!({
        "bombay": {
            "version": 1,
            "deployment": "selo-prod-deployment-0001",
            "caller": aid_str,
            "caller_runtime": "runtime-caller-000000000000000000001",
            "tenant": "selo-tenant-default-0001",
            "controller": aid_str,
            "actor": protocol,
            "protocol": protocol,
            "operation": operation,
            "permission": "send",
            "host": aid_str,
            "host_runtime": "runtime-host-00000000000000000000001",
            "actor_generation": 0,
            "sequence": 42,
            "grant_issuer": aid_str,
            "authority_revision": 1,
            "forwarding": [
                {
                    "gateway": aid_str,
                    "runtime": "runtime-gw-0000000000000000000000001"
                },
                {
                    "gateway": aid_str,
                    "runtime": "runtime-gw-0000000000000000000000002"
                }
            ]
        },
        "arguments": [args]
    });
    Ok(serde_json::to_vec(&envelope)?)
}

fn wrap_bombay_committed_reply<T: serde::Serialize>(
    protocol: &str,
    operation: &str,
    aid: &PrincipalAid,
    output: &T,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let aid_str = aid.to_qb64();
    let envelope = serde_json::json!({
        "bombay": {
            "version": 1,
            "deployment": "selo-prod-deployment-0001",
            "caller": aid_str,
            "caller_runtime": "runtime-caller-000000000000000000001",
            "tenant": "selo-tenant-default-0001",
            "controller": aid_str,
            "actor": protocol,
            "protocol": protocol,
            "operation": operation,
            "permission": "send",
            "host": aid_str,
            "host_runtime": "runtime-host-00000000000000000000001",
            "actor_generation": 0,
            "sequence": 42,
            "grant_issuer": aid_str,
            "authority_revision": 1,
            "forwarding": [
                {
                    "gateway": aid_str,
                    "runtime": "runtime-gw-0000000000000000000000001"
                },
                {
                    "gateway": aid_str,
                    "runtime": "runtime-gw-0000000000000000000000002"
                }
            ]
        },
        "milestone": "committed",
        "responder": {
            "node": aid_str,
            "runtime": "runtime-responder-000000000000000001",
            "generation": 7,
            "epoch": 3
        },
        "output": output
    });
    Ok(serde_json::to_vec(&envelope)?)
}

struct HostGrantSource {
    host_key: SoftwareKeyPair,
}

impl DelegationSource for HostGrantSource {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        let grant_said = EventSaid::from_qb64("EBfxc4RiVY6saIFmHdfcggNfJVcB9wB2Z9f7eY2F2f34")
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        let grant_id = GrantId::try_from(grant_said.as_said().clone())
            .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
        let grant = DelegationGrant {
            id: grant_id,
            deployment: binding.deployment.clone(),
            parent: GrantParent::Root,
            issuer: binding.scope.actor.controller.clone(),
            subject: binding.caller.principal.clone(),
            issuer_revision: binding.authority_revision,
            expires_at: AuthorityTime(1_000),
            scopes: BTreeSet::from([binding.scope.clone()]),
        };
        Ok(vec![SignedDelegationGrant::sign(
            grant,
            &self.host_key,
            None,
        )?])
    }

    fn grant_issuer(&self, target: &bombay::ports::identity::NodeAid) -> Option<PrincipalAid> {
        Some(PrincipalAid::from(target.clone()))
    }

    fn authority_revision(&self, _target: &bombay::ports::identity::NodeAid) -> Option<u64> {
        Some(0)
    }
}

#[derive(Clone)]
struct AllowAllAuthority;

impl MeshAuthority for AllowAllAuthority {
    fn responder_authority(&self, binding: &RequestBinding) -> Option<OwnedResponderAuthority> {
        Some(OwnedResponderAuthority {
            hosting: bombay::ports::identity::HostingGrant {
                deployment: binding.deployment.clone(),
                target: bombay::ports::identity::HostedActor {
                    actor: binding.scope.actor.clone(),
                    placement: binding.target.clone(),
                },
                controller_revision: 0,
                expires_at: AuthorityTime(u64::MAX),
            },
            controller: bombay::ports::identity::IssuerAuthority::Active { revision: 0 },
            authoritative_epoch: None,
        })
    }

    fn authorize_inbound(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        Ok(())
    }

    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Ok(())
    }

    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Ok(())
    }
}

#[derive(Default)]
struct InMemoryWitnessPort {
    events: Mutex<BTreeMap<PrincipalAid, Vec<WitnessKelRecord>>>,
    seen_contexts: Mutex<Vec<RpcCallerContext>>,
    witness_aid: Option<InfraNodeAid>,
    witness_key: Option<SoftwareKeyPair>,
}

impl InMemoryWitnessPort {
    fn new(witness_key: SoftwareKeyPair, witness_aid: InfraNodeAid) -> Self {
        Self {
            events: Mutex::new(BTreeMap::new()),
            seen_contexts: Mutex::new(Vec::new()),
            witness_aid: Some(witness_aid),
            witness_key: Some(witness_key),
        }
    }

    fn seen_contexts(&self) -> Vec<RpcCallerContext> {
        self.seen_contexts
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone())
    }
}

impl WitnessPort for InMemoryWitnessPort {
    fn submit_event(
        &self,
        ctx: RpcCallerContext,
        request: WitnessSubmitRequest,
    ) -> RpcFuture<'_, WitnessSubmitOutcome> {
        Box::pin(async move {
            if let Ok(mut contexts) = self.seen_contexts.lock() {
                contexts.push(ctx);
            }
            let (Some(w_key), Some(w_aid)) = (&self.witness_key, &self.witness_aid) else {
                return WitnessSubmitOutcome::Unavailable;
            };
            let frame = request.into_event_frame();
            let Ok((parsed, _)) = EventMessage::parse(frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)
            else {
                return WitnessSubmitOutcome::Rejected(WitnessRejection::InvalidEvent);
            };
            let Ok(sn) = u64::try_from(parsed.event().sn().value()) else {
                return WitnessSubmitOutcome::Rejected(WitnessRejection::InvalidEvent);
            };
            let Ok(aid) = PrincipalAid::try_from(parsed.event().prefix().clone().into_static())
            else {
                return WitnessSubmitOutcome::Rejected(WitnessRejection::InvalidEvent);
            };
            let Ok(receipt) = build_nontrans_receipt_frame(w_key, w_aid, &frame) else {
                return WitnessSubmitOutcome::Unavailable;
            };
            let Ok(record) = WitnessKelRecord::new(sn, frame, vec![receipt.clone()]) else {
                return WitnessSubmitOutcome::Rejected(WitnessRejection::InvalidEvent);
            };
            if let Ok(mut map) = self.events.lock() {
                map.entry(aid).or_default().push(record);
            }
            match WitnessReceiptResponse::new(w_aid.clone(), receipt) {
                Ok(resp) => WitnessSubmitOutcome::Receipted(Box::new(resp)),
                Err(_) => WitnessSubmitOutcome::Unavailable,
            }
        })
    }

    fn get_key_state(
        &self,
        _ctx: RpcCallerContext,
        request: WitnessKeyStateRequest,
    ) -> RpcFuture<'_, WitnessKeyStateOutcome> {
        Box::pin(async move {
            let Some(w_aid) = self.witness_aid.clone() else {
                return WitnessKeyStateOutcome::Unavailable;
            };
            let Ok(map) = self.events.lock() else {
                return WitnessKeyStateOutcome::Unavailable;
            };
            let Some(records) = map.get(&request.aid) else {
                return WitnessKeyStateOutcome::NotFound;
            };
            let Some(last) = records.last() else {
                return WitnessKeyStateOutcome::NotFound;
            };
            let Ok((parsed, _)) =
                EventMessage::parse(last.event_frame().as_bytes(), DEFAULT_MESSAGE_LIMITS)
            else {
                return WitnessKeyStateOutcome::Unavailable;
            };
            let Ok(sn) = u64::try_from(parsed.event().sn().value()) else {
                return WitnessKeyStateOutcome::Unavailable;
            };
            let coord = KelCoordinate {
                sn,
                said: EventSaid::from_said(parsed.event().said().clone().into_static()),
            };
            match WitnessKeyState::new(w_aid, coord, last.event_frame().clone(), None) {
                Ok(ks) => WitnessKeyStateOutcome::Found(Box::new(ks)),
                Err(_) => WitnessKeyStateOutcome::Unavailable,
            }
        })
    }

    fn get_kel_page(
        &self,
        _ctx: RpcCallerContext,
        request: WitnessKelPageRequest,
    ) -> RpcFuture<'_, WitnessKelPageOutcome> {
        Box::pin(async move {
            let Some(w_aid) = self.witness_aid.clone() else {
                return WitnessKelPageOutcome::Unavailable;
            };
            let Ok(map) = self.events.lock() else {
                return WitnessKelPageOutcome::Unavailable;
            };
            let Some(records) = map.get(request.aid()) else {
                return WitnessKelPageOutcome::NotFound;
            };
            let slice: Vec<WitnessKelRecord> = records
                .iter()
                .filter(|rec| rec.sn() >= request.from_sn())
                .take(usize::from(request.max_events()))
                .cloned()
                .collect();
            let cursor = if slice.len()
                < records
                    .iter()
                    .filter(|r| r.sn() >= request.from_sn())
                    .count()
                && let Some(last) = slice.last()
                && let Some(next_sn) = last.sn().checked_add(1)
            {
                KelPageCursor::More { next_sn }
            } else {
                KelPageCursor::Complete
            };
            match WitnessKelPage::new(w_aid, request.aid().clone(), slice, cursor) {
                Ok(page) => WitnessKelPageOutcome::Page(Box::new(page)),
                Err(_) => WitnessKelPageOutcome::Unavailable,
            }
        })
    }
}

struct InMemoryRegistrarPort {
    registrar_aid: InfraNodeAid,
    handles: Mutex<BTreeMap<NormalizedHandle, HandleRecord>>,
}

impl InMemoryRegistrarPort {
    fn new(registrar_aid: InfraNodeAid) -> Self {
        Self {
            registrar_aid,
            handles: Mutex::new(BTreeMap::new()),
        }
    }
}

impl RegistrarPort for InMemoryRegistrarPort {
    fn claim_handle(
        &self,
        _ctx: RpcCallerContext,
        request: HandleClaimRequest,
    ) -> RpcFuture<'_, HandleClaimOutcome> {
        Box::pin(async move {
            let Ok(mut map) = self.handles.lock() else {
                return HandleClaimOutcome::Unavailable;
            };
            if let Some(existing) = map.get(request.handle()) {
                return HandleClaimOutcome::Rejected(RegistrarRejection::HandleTaken {
                    existing_owner_aid: existing.owner_aid().clone(),
                });
            }
            let Ok(record) = HandleRecord::new(
                self.registrar_aid.clone(),
                request.handle().clone(),
                request.owner_aid().clone(),
                request.signed_reply().clone(),
                1,
            ) else {
                return HandleClaimOutcome::Rejected(RegistrarRejection::InvalidClaimBinding);
            };
            map.insert(request.handle().clone(), record.clone());
            HandleClaimOutcome::Claimed(Box::new(record))
        })
    }

    fn resolve_handle(
        &self,
        _ctx: RpcCallerContext,
        request: HandleResolveRequest,
    ) -> RpcFuture<'_, HandleResolveOutcome> {
        Box::pin(async move {
            let Ok(map) = self.handles.lock() else {
                return HandleResolveOutcome::Unavailable;
            };
            match map.get(&request.handle) {
                Some(record) => HandleResolveOutcome::Found(Box::new(record.clone())),
                None => HandleResolveOutcome::NotFound,
            }
        })
    }
}

#[derive(Default)]
struct InMemoryRelayPort {
    mailboxes: Mutex<BTreeMap<PrincipalAid, Vec<QueuedRelayMessage>>>,
    next_seq: Mutex<u64>,
}

impl RelayPort for InMemoryRelayPort {
    fn enqueue(
        &self,
        ctx: RpcCallerContext,
        request: RelayEnqueueRequest,
    ) -> RpcFuture<'_, RelayEnqueueOutcome> {
        Box::pin(async move {
            if ctx.caller.principal != *request.sender_aid() {
                return RelayEnqueueOutcome::Rejected(RelayRejection::UnauthorizedCaller);
            }
            let Ok(mut seq_guard) = self.next_seq.lock() else {
                return RelayEnqueueOutcome::Unavailable;
            };
            let Ok(mut mailboxes) = self.mailboxes.lock() else {
                return RelayEnqueueOutcome::Unavailable;
            };
            let queue = mailboxes
                .entry(request.recipient_aid().clone())
                .or_default();
            if let Some(existing) = queue
                .iter()
                .find(|m| m.command_id() == request.command_id())
            {
                return match RelayEnqueueReceipt::new(
                    request.recipient_aid().clone(),
                    request.command_id().clone(),
                    existing.seq_id(),
                    RelayEnqueueDisposition::Deduplicated,
                ) {
                    Ok(receipt) => RelayEnqueueOutcome::Accepted(receipt),
                    Err(_) => RelayEnqueueOutcome::Unavailable,
                };
            }
            *seq_guard = seq_guard.saturating_add(1);
            let seq_id = *seq_guard;
            let Ok(msg) = QueuedRelayMessage::new(
                seq_id,
                &request.envelope_context(),
                request.encrypted_envelope().clone(),
            ) else {
                return RelayEnqueueOutcome::Rejected(RelayRejection::PayloadTooLarge);
            };
            queue.push(msg);
            match RelayEnqueueReceipt::new(
                request.recipient_aid().clone(),
                request.command_id().clone(),
                seq_id,
                RelayEnqueueDisposition::Enqueued,
            ) {
                Ok(receipt) => RelayEnqueueOutcome::Accepted(receipt),
                Err(_) => RelayEnqueueOutcome::Unavailable,
            }
        })
    }

    fn fetch(
        &self,
        ctx: RpcCallerContext,
        request: RelayFetchRequest,
    ) -> RpcFuture<'_, RelayFetchOutcome> {
        Box::pin(async move {
            if ctx.caller.principal != *request.recipient_aid() {
                return RelayFetchOutcome::Rejected(RelayRejection::UnauthorizedCaller);
            }
            let Ok(mailboxes) = self.mailboxes.lock() else {
                return RelayFetchOutcome::Unavailable;
            };
            let remaining: Vec<QueuedRelayMessage> = mailboxes
                .get(request.recipient_aid())
                .into_iter()
                .flatten()
                .filter(|m| m.seq_id() > request.after_seq_id())
                .cloned()
                .collect();
            let take = remaining
                .iter()
                .take(usize::from(request.max_items()))
                .cloned()
                .collect::<Vec<_>>();
            let cursor = if take.len() < remaining.len()
                && let Some(last) = take.last()
            {
                RelayFetchCursor::More {
                    after_seq_id: last.seq_id(),
                }
            } else {
                RelayFetchCursor::Complete
            };
            match RelayFetchPage::new(request.recipient_aid().clone(), take, cursor) {
                Ok(page) => RelayFetchOutcome::Messages(page),
                Err(_) => RelayFetchOutcome::Unavailable,
            }
        })
    }

    fn ack(
        &self,
        ctx: RpcCallerContext,
        request: RelayAckRequest,
    ) -> RpcFuture<'_, RelayAckOutcome> {
        Box::pin(async move {
            if ctx.caller.principal != *request.recipient_aid() {
                return RelayAckOutcome::Rejected(RelayRejection::UnauthorizedCaller);
            }
            let Ok(mut mailboxes) = self.mailboxes.lock() else {
                return RelayAckOutcome::Unavailable;
            };
            let queue = mailboxes
                .entry(request.recipient_aid().clone())
                .or_default();
            let before = queue.len();
            queue.retain(|m| m.seq_id() > request.up_to_seq_id());
            let removed = u64::try_from(before.saturating_sub(queue.len())).unwrap_or(0);
            match RelayAckReceipt::new(
                request.recipient_aid().clone(),
                request.up_to_seq_id(),
                removed,
            ) {
                Ok(receipt) => RelayAckOutcome::Acknowledged(receipt),
                Err(_) => RelayAckOutcome::Unavailable,
            }
        })
    }
}

#[test]
fn protocol_constants_match_spec() {
    const {
        assert!(SELO_RPC_INPUT_BYTES + SELO_RPC_PROOF_BYTES == 61_440);
        assert!(SELO_RPC_INPUT_BYTES + SELO_RPC_PROOF_BYTES < 65_536);
        assert!(MAX_RELAY_FETCH_ITEMS == 7);
        assert!(DEFAULT_RELAY_FETCH_MAX_ITEMS == MAX_RELAY_FETCH_ITEMS);
        assert!(MAX_WITNESS_KEL_RECORD_RPC_BYTES == MIN_KEL_PAGE_MAX_RAW_BYTES as usize);
        assert!(MAX_RELAY_ENVELOPE_RPC_BYTES == MIN_RELAY_FETCH_MAX_RAW_BYTES as usize);
        assert!(MAX_HANDLE_CLAIM_REPLY_RPC_BYTES == 8_192);
        assert!(MAX_KSN_REPLY_RPC_BYTES == 3_072);
        assert!(MAX_RECEIPT_RPC_BYTES == 2_048);
        assert!(MAX_RECEIPTS_PER_KEL_RECORD == 16);
        assert!(MAX_WITNESS_EVENT_RPC_BYTES == 6_144);
        assert!(MAX_RPC_RAW_PAYLOAD_BYTES == 9_216);
    }
    assert_eq!(WitnessRpc::PROTOCOL, WITNESS_RPC_PROTOCOL);
    assert_eq!(RegistrarRpc::PROTOCOL, REGISTRAR_RPC_PROTOCOL);
    assert_eq!(RelayRpc::PROTOCOL, RELAY_RPC_PROTOCOL);
    assert_eq!(SELO_RPC_WIRE_LIMITS.input_bytes.get(), SELO_RPC_INPUT_BYTES);
    assert_eq!(SELO_RPC_WIRE_LIMITS.proof_bytes.get(), SELO_RPC_PROOF_BYTES);
}

#[test]
fn operation_policies_match_spec() {
    assert_eq!(
        WitnessRpc::operation_permission("submit_event"),
        Some(OperationPermission::Send)
    );
    assert_eq!(
        WitnessRpc::operation_mutability("submit_event"),
        Some(OperationMutability::Mutating)
    );
    assert_eq!(
        WitnessRpc::operation_mutability("get_key_state"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        WitnessRpc::operation_mutability("get_kel_page"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(WitnessRpc::operation_permission("unknown"), None);
    assert_eq!(
        RegistrarRpc::operation_mutability("claim_handle"),
        Some(OperationMutability::Mutating)
    );
    assert_eq!(
        RegistrarRpc::operation_mutability("resolve_handle"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        RelayRpc::operation_mutability("enqueue"),
        Some(OperationMutability::Mutating)
    );
    assert_eq!(
        RelayRpc::operation_mutability("fetch"),
        Some(OperationMutability::ReadOnly)
    );
    assert_eq!(
        RelayRpc::operation_mutability("ack"),
        Some(OperationMutability::Mutating)
    );
}

#[test]
fn local_port_method_is_not_remotely_exposed() {
    assert_eq!(WitnessRpc::operation_permission("port"), None);
    assert_eq!(WitnessRpc::operation_mutability("port"), None);
    assert_eq!(RegistrarRpc::operation_permission("port"), None);
    assert_eq!(RegistrarRpc::operation_mutability("port"), None);
    assert_eq!(RelayRpc::operation_permission("port"), None);
    assert_eq!(RelayRpc::operation_mutability("port"), None);
}

#[test]
fn cesr_event_and_receipt_frames_round_trip_byte_exactly() -> TestOutcome {
    let fx = build_controller_fixture(0x11)?;
    let (w_key, w_aid) = build_witness_pair(0x21)?;
    let submit = WitnessSubmitRequest::new(fx.inception_frame.clone())?;
    let json_bytes = serde_json::to_vec(&submit)?;
    let decoded: WitnessSubmitRequest = serde_json::from_slice(&json_bytes)?;
    assert_eq!(
        decoded.event_frame().as_bytes(),
        fx.inception_frame.as_bytes()
    );
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(decoded.event_frame().as_bytes())?;
    assert_eq!(kel.events().len(), 1);

    // -C non-transferable couple receipt
    let rct_c = build_nontrans_receipt_frame(&w_key, &w_aid, &fx.inception_frame)?;
    let rct_resp = WitnessReceiptResponse::new(w_aid.clone(), rct_c.clone())?;
    let rct_json = serde_json::to_vec(&rct_resp)?;
    let rct_decoded: WitnessReceiptResponse = serde_json::from_slice(&rct_json)?;
    assert_eq!(rct_decoded.receipt_frame().as_bytes(), rct_c.as_bytes());
    let verified = Verifier::new(VerificationPolicy::standard())
        .verify_detached_receipt(&kel.events()[0], rct_decoded.receipt_frame().as_bytes())?;
    assert_eq!(verified.non_witness_endorsers().len(), 1);

    // -B witness indexed signature receipt
    let w_ed = KeyPair::<Ed25519>::generate()?;
    let rct_b_bytes = build_witness_indexed_receipt_frame(&w_ed, &fx.inception_frame, 0)?;
    let rct_b = ReceiptFrame::from_single_receipt_default(rct_b_bytes.clone())?;
    let rct_b_resp = WitnessReceiptResponse::new(w_aid, rct_b)?;
    let rct_b_decoded: WitnessReceiptResponse =
        serde_json::from_slice(&serde_json::to_vec(&rct_b_resp)?)?;
    assert_eq!(
        rct_b_decoded.receipt_frame().as_bytes(),
        rct_b_bytes.as_slice()
    );

    // Tampered receipt SAID/body fails closed
    let mut tampered = rct_c.into_bytes();
    tampered[20] ^= 0x01;
    assert!(ReceiptFrame::from_single_receipt_default(tampered).is_err());

    // Trailing bytes (second complete receipt frame) fail closed
    let mut trailing = rct_b_bytes.clone();
    trailing.extend_from_slice(&rct_b_bytes);
    assert!(matches!(
        ReceiptFrame::from_single_receipt_default(trailing),
        Err(RpcWireError::TrailingBytes)
    ));

    // Valid 1-element -FAB group with empty inner -AAA sig group rejected with EmptySignatureGroup
    let (parsed, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let body = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?;
    let mut empty_f = body.as_bytes().to_vec();
    empty_f.extend_from_slice(b"-FAB");
    empty_f.extend_from_slice(fx.aid.to_qb64().as_bytes());
    empty_f.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAA");
    empty_f.extend_from_slice(fx.inception_said.to_qb64().as_bytes());
    empty_f.extend_from_slice(b"-AAA");
    assert!(matches!(
        ReceiptFrame::from_single_receipt_default(empty_f),
        Err(RpcWireError::EmptySignatureGroup)
    ));

    // Unknown JSON field rejected
    let bad_json = serde_json::json!({
        "event_frame": { "bytes": fx.inception_frame.as_bytes() },
        "extra": true
    });
    assert!(serde_json::from_value::<WitnessSubmitRequest>(bad_json).is_err());

    Ok(())
}

#[test]
fn unsigned_cesr_frame_and_foreign_receipt_are_rejected() -> TestOutcome {
    let fx = build_controller_fixture(0x13)?;
    let (w_key, w_aid) = build_witness_pair(0x23)?;
    let (foreign_key, foreign_aid) = build_witness_pair(0x24)?;

    // Strip signature attachment leaving bare canonical JSON event body
    let (parsed, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let unsigned = CesrFrame::from_single_event_default(parsed.body().to_vec())?;
    assert!(matches!(
        WitnessSubmitRequest::new(unsigned),
        Err(RpcWireError::MissingSignature)
    ));

    // Foreign -C receiptor rejected by WitnessReceiptResponse
    let foreign_rct =
        build_nontrans_receipt_frame(&foreign_key, &foreign_aid, &fx.inception_frame)?;
    assert!(matches!(
        WitnessReceiptResponse::new(w_aid.clone(), foreign_rct),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // -F transferable receipt rejected by WitnessReceiptResponse
    let trans_receipt_body = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?;
    let siger = fx.custody.sign_indexed(parsed.body(), 0, None)?;
    let mut trans_rct = trans_receipt_body.as_bytes().to_vec();
    trans_rct.extend_from_slice(b"-FAB");
    trans_rct.extend_from_slice(fx.aid.to_qb64().as_bytes());
    trans_rct.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAA");
    trans_rct.extend_from_slice(fx.inception_said.to_qb64().as_bytes());
    trans_rct.extend_from_slice(b"-AAB");
    trans_rct.extend_from_slice(siger.to_qb64().as_bytes());
    let trans_frame = ReceiptFrame::from_single_receipt_default(trans_rct)?;
    assert!(matches!(
        WitnessReceiptResponse::new(w_aid.clone(), trans_frame),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Build a receipt exceeding MAX_RECEIPT_RPC_BYTES (2_048 B) by attaching 15 -C couples.
    let mut big_rct = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?
    .as_bytes()
    .to_vec();
    let cigar_big = w_key.sign_unindexed(parsed.body())?;
    big_rct.extend_from_slice(b"-CAP");
    for _ in 0..15 {
        big_rct.extend_from_slice(w_aid.to_qb64().as_bytes());
        big_rct.extend_from_slice(cigar_big.to_qb64().as_bytes());
    }
    let big_rct_frame = ReceiptFrame::from_single_receipt_default(big_rct)?;
    assert!(big_rct_frame.as_bytes().len() > MAX_RECEIPT_RPC_BYTES);
    assert!(matches!(
        WitnessReceiptResponse::new(w_aid, big_rct_frame),
        Err(RpcWireError::SizeBound {
            limit: MAX_RECEIPT_RPC_BYTES
        })
    ));

    Ok(())
}

#[test]
fn witness_key_state_validates_establishment_ksn_and_wire_metadata() -> TestOutcome {
    let fx = build_controller_fixture(0x31)?;
    let (w_key, w_aid) = build_witness_pair(0x32)?;
    let est = KelCoordinate {
        sn: fx.inception_sn,
        said: fx.inception_said.clone(),
    };

    // Valid inception KeyState with matching witness-signed /ksn/
    let icp_ksn = build_ksn_for_fixture(&w_key, &w_aid, &fx, KsnTargetEvent::Inception)?;
    let icp_state = WitnessKeyState::new(
        w_aid.clone(),
        est.clone(),
        fx.inception_frame.clone(),
        Some(icp_ksn.clone()),
    )?;
    let icp_state_rt: WitnessKeyState = serde_json::from_slice(&serde_json::to_vec(&icp_state)?)?;
    assert_eq!(icp_state_rt, icp_state);
    assert_eq!(
        icp_state_rt.key_state_notice().map(ReplyFrame::as_bytes),
        Some(icp_ksn.as_bytes())
    );

    // Valid interaction KeyState with earlier establishment coordinate
    let ixn_ksn = build_ksn_for_fixture(&w_key, &w_aid, &fx, KsnTargetEvent::Interaction)?;
    let ixn_state = WitnessKeyState::new(
        w_aid.clone(),
        est.clone(),
        fx.ixn_frame.clone(),
        Some(ixn_ksn),
    )?;
    assert_eq!(ixn_state.latest_sn(), 1);
    assert_eq!(ixn_state.last_establishment().sn, 0);

    // Wire-vs-derived latest_sn, aid, and latest_said mismatches must fail closed on Deserialize
    let mut tampered = serde_json::to_value(&icp_state)?;
    tampered["latest_sn"] = serde_json::json!(99);
    assert!(serde_json::from_value::<WitnessKeyState>(tampered).is_err());

    let mut tampered_aid = serde_json::to_value(&icp_state)?;
    tampered_aid["aid"] = serde_json::json!(w_aid.to_qb64());
    assert!(serde_json::from_value::<WitnessKeyState>(tampered_aid).is_err());

    let mut tampered_event_said = serde_json::to_value(&icp_state)?;
    tampered_event_said["latest_said"] = serde_json::json!(fx.ixn_said.to_qb64());
    assert!(serde_json::from_value::<WitnessKeyState>(tampered_event_said).is_err());

    Ok(())
}

#[test]
fn witness_key_state_rejects_mismatched_establishment_and_ksn_signers() -> TestOutcome {
    let fx = build_controller_fixture(0x34)?;
    let (w_key, w_aid) = build_witness_pair(0x35)?;
    let (other_key, other_aid) = build_witness_pair(0x36)?;
    let est = KelCoordinate {
        sn: fx.inception_sn,
        said: fx.inception_said.clone(),
    };

    // Interaction with last_establishment == latest_sn must fail closed
    let bad_est = KelCoordinate {
        sn: fx.ixn_sn,
        said: fx.ixn_said.clone(),
    };
    assert!(matches!(
        WitnessKeyState::new(w_aid.clone(), bad_est, fx.ixn_frame.clone(), None),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Inception with wrong SAID in last_establishment must fail closed
    let wrong_said_est = KelCoordinate {
        sn: 0,
        said: fx.ixn_said.clone(),
    };
    assert!(matches!(
        WitnessKeyState::new(
            w_aid.clone(),
            wrong_said_est,
            fx.inception_frame.clone(),
            None
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Non-/ksn/ signed reply must fail closed
    let non_ksn = build_signed_nontrans_reply_frame(
        &w_key,
        w_aid.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &format!(
            "{{\"i\":\"{}\",\"handle\":\"alice@selo.id\"}}",
            w_aid.to_qb64()
        ),
    )?;
    assert!(matches!(
        WitnessKeyState::new(
            w_aid.clone(),
            est.clone(),
            fx.inception_frame.clone(),
            Some(non_ksn)
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Foreign -C witness KSN must fail closed
    let foreign_ksn =
        build_ksn_for_fixture(&other_key, &other_aid, &fx, KsnTargetEvent::Inception)?;
    assert!(matches!(
        WitnessKeyState::new(
            w_aid.clone(),
            est.clone(),
            fx.inception_frame.clone(),
            Some(foreign_ksn)
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Foreign -F transferable KSN must fail closed (using matching k/n to isolate signer check)
    let (icp_msg, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let KeriEvent::Inception(icp) = icp_msg.event() else {
        return Err("expected inception event".into());
    };
    let ksn_payload = format!(
        "{{\"vn\":[1,0],\"i\":\"{}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{}\"],\"nt\":\"1\",\"n\":[\"{}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}",
        fx.aid.to_qb64(),
        fx.inception_said.to_qb64(),
        icp.keys()[0].to_qb64(),
        icp.next_keys()[0].to_qb64(),
        fx.inception_said.to_qb64()
    );
    let foreign_f_bytes = build_signed_transferable_reply_bytes(
        &fx.custody,
        &fx.aid,
        "0AAAAAAAAAAAAAAAAAAAAAAA",
        &fx.inception_said,
        &format!("/ksn/{}", fx.aid.to_qb64()),
        &ksn_payload,
    )?;
    let foreign_f_ksn = ReplyFrame::from_single_reply_default(foreign_f_bytes)?;
    assert!(matches!(
        WitnessKeyState::new(w_aid, est, fx.inception_frame, Some(foreign_f_ksn)),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    Ok(())
}

#[test]
fn witness_kel_page_enforces_contiguity_cursor_and_budgets() -> TestOutcome {
    let fx = build_controller_fixture(0x41)?;
    let fx_other = build_controller_fixture(0x45)?;
    let (w_key, w_aid) = build_witness_pair(0x49)?;
    let rct0 = build_nontrans_receipt_frame(&w_key, &w_aid, &fx.inception_frame)?;
    let rct1 = build_nontrans_receipt_frame(&w_key, &w_aid, &fx.ixn_frame)?;
    let rec0 = WitnessKelRecord::new(0, fx.inception_frame.clone(), vec![rct0.clone()])?;
    let rec1 = WitnessKelRecord::new(1, fx.ixn_frame.clone(), vec![rct1])?;

    // Valid contiguous page with More { next_sn: 2 } and Complete
    let page = WitnessKelPage::new(
        w_aid.clone(),
        fx.aid.clone(),
        vec![rec0.clone(), rec1.clone()],
        KelPageCursor::More { next_sn: 2 },
    )?;
    let rt: WitnessKelPage = serde_json::from_slice(&serde_json::to_vec(&page)?)?;
    assert_eq!(rt.events().len(), 2);

    // Empty page + Complete valid; empty page + More rejected
    let empty_done = WitnessKelPage::new(
        w_aid.clone(),
        fx.aid.clone(),
        vec![],
        KelPageCursor::Complete,
    )?;
    assert_eq!(empty_done.events(), []);
    assert!(matches!(
        WitnessKelPage::new(
            w_aid.clone(),
            fx.aid.clone(),
            vec![],
            KelPageCursor::More { next_sn: 0 }
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Wrong next_sn rejected
    assert!(matches!(
        WitnessKelPage::new(
            w_aid.clone(),
            fx.aid.clone(),
            vec![rec0.clone()],
            KelPageCursor::More { next_sn: 5 }
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Mismatched receipt coordinate rejected
    assert!(matches!(
        WitnessKelRecord::new(1, fx.ixn_frame, vec![rct0]),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // Mismatched AID in page rejected
    let other_rec = WitnessKelRecord::new(0, fx_other.inception_frame, vec![])?;
    assert!(matches!(
        WitnessKelPage::new(
            w_aid,
            fx.aid,
            vec![rec0, other_rec],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    Ok(())
}

#[test]
fn witness_kel_page_request_bounds_and_outcome_serde() -> TestOutcome {
    let fx = build_controller_fixture(0x4A)?;
    assert!(WitnessKelPageRequest::new(fx.aid.clone(), 0, 0, MIN_KEL_PAGE_MAX_RAW_BYTES).is_err());
    assert!(
        WitnessKelPageRequest::new(
            fx.aid.clone(),
            0,
            MAX_KEL_PAGE_EVENTS + 1,
            MIN_KEL_PAGE_MAX_RAW_BYTES
        )
        .is_err()
    );
    assert!(
        WitnessKelPageRequest::new(
            fx.aid.clone(),
            0,
            DEFAULT_KEL_PAGE_MAX_EVENTS,
            MIN_KEL_PAGE_MAX_RAW_BYTES - 1
        )
        .is_err()
    );
    assert!(
        WitnessKelPageRequest::new(
            fx.aid,
            0,
            DEFAULT_KEL_PAGE_MAX_EVENTS,
            MAX_KEL_PAGE_RAW_BYTES + 1
        )
        .is_err()
    );

    let outcome = WitnessKeyStateOutcome::NotFound;
    assert_eq!(
        serde_json::from_slice::<WitnessKeyStateOutcome>(&serde_json::to_vec(&outcome)?)?,
        outcome
    );
    assert_eq!(
        WitnessSubmitOutcome::CommitUncertain,
        WitnessSubmitOutcome::CommitUncertain
    );
    assert!(matches!(
        WitnessEscrowReason::OutOfOrder,
        WitnessEscrowReason::OutOfOrder
    ));

    Ok(())
}

#[test]
fn handle_normalization_grammar_strictness() -> TestOutcome {
    let hosted = NormalizedHandle::parse("alice.dev@selo.id")?;
    assert_eq!(hosted.kind(), HandleKind::Hosted);
    let domain = NormalizedHandle::parse("alice.example.com")?;
    assert_eq!(domain.kind(), HandleKind::Domain);
    assert_eq!(
        NormalizedHandle::normalize_and_parse("  Alice@Selo.ID ")?.as_str(),
        "alice@selo.id"
    );

    for bad in [
        "Alice@selo.id",
        " alice@selo.id",
        "alice",
        "alice@localhost",
        "alice@example.123",
        ".alice@selo.id",
        "alice.@selo.id",
        "a..b@selo.id",
        "a@b@selo.id",
        "alice@-bad.com",
        "alice@bad-.com",
        "alice@bad.c",
    ] {
        assert!(
            NormalizedHandle::parse(bad).is_err(),
            "expected rejection for {bad}"
        );
        let quoted = serde_json::to_string(bad)?;
        assert!(serde_json::from_str::<NormalizedHandle>(&quoted).is_err());
    }
    assert!(
        NormalizedHandle::parse(&format!(
            "{}@selo.id",
            "a".repeat(MAX_HANDLE_LOCAL_BYTES + 1)
        ))
        .is_err()
    );
    assert!(NormalizedHandle::parse(&format!("a@{}.com", "b".repeat(MAX_HANDLE_BYTES))).is_err());
    Ok(())
}

#[test]
fn handle_claim_reply_binding_and_rejections() -> TestOutcome {
    let fx = build_controller_fixture(0x51)?;
    let (basic_key, basic_infra) = build_witness_pair(0x52)?;
    let basic_aid = make_basic_principal(&basic_key)?;
    let (_reg_key, reg_aid) = build_witness_pair(0x53)?;
    let hosted = NormalizedHandle::parse("alice.dev@selo.id")?;
    let domain = NormalizedHandle::parse("alice.example.com")?;

    // Valid basic (-C) HandleClaimRequest and HandleRecord
    let payload_basic = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        basic_aid.to_qb64(),
        hosted.as_str()
    );
    let reply_basic = build_signed_nontrans_reply_frame(
        &basic_key,
        basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &payload_basic,
    )?;
    let claim = HandleClaimRequest::new(hosted.clone(), basic_aid.clone(), reply_basic.clone())?;
    let claim_rt: HandleClaimRequest = serde_json::from_slice(&serde_json::to_vec(&claim)?)?;
    assert_eq!(claim_rt.signed_reply().as_bytes(), reply_basic.as_bytes());
    let rec = HandleRecord::new(
        reg_aid.clone(),
        hosted.clone(),
        basic_aid.clone(),
        reply_basic.clone(),
        1,
    )?;
    assert_eq!(
        serde_json::from_slice::<HandleRecord>(&serde_json::to_vec(&rec)?)?,
        rec
    );
    assert!(matches!(
        HandleRecord::new(
            reg_aid,
            hosted.clone(),
            basic_aid.clone(),
            reply_basic.clone(),
            0
        ),
        Err(RpcWireError::InvalidRevision)
    ));
    assert!(matches!(
        HandleClaimRequest::new(domain.clone(), basic_aid.clone(), reply_basic.clone()),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let mut trailing_reply = reply_basic.as_bytes().to_vec();
    trailing_reply.extend_from_slice(reply_basic.as_bytes());
    assert!(matches!(
        ReplyFrame::from_single_reply_default(trailing_reply),
        Err(RpcWireError::TrailingBytes)
    ));
    assert!(matches!(
        HandleClaimRequest::new(hosted, fx.aid, reply_basic),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    assert!(matches!(
        HandleClaimOutcome::CommitUncertain,
        HandleClaimOutcome::CommitUncertain
    ));
    let _ = (domain, basic_aid);
    Ok(())
}

#[test]
fn handle_claim_transferable_reply_binding_and_foreign_rejection() -> TestOutcome {
    let fx = build_controller_fixture(0x57)?;
    let (basic_key, _basic_infra) = build_witness_pair(0x58)?;
    let basic_aid = make_basic_principal(&basic_key)?;
    let domain = NormalizedHandle::parse("alice.example.com")?;
    let payload_trans = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        fx.aid.to_qb64(),
        domain.as_str()
    );
    let reply_trans_bytes = build_signed_transferable_reply_bytes(
        &fx.custody,
        &fx.aid,
        "0AAAAAAAAAAAAAAAAAAAAAAA",
        &fx.inception_said,
        HANDLE_CLAIM_ROUTE,
        &payload_trans,
    )?;
    let reply_trans = ReplyFrame::from_single_reply_default(reply_trans_bytes)?;
    assert_eq!(
        HandleClaimRequest::new(domain.clone(), fx.aid.clone(), reply_trans.clone())?.owner_aid(),
        &fx.aid
    );
    assert!(matches!(
        HandleClaimRequest::new(domain, basic_aid, reply_trans),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    Ok(())
}

#[test]
fn reply_frame_rejects_qry_and_unknown_bada_attributes() -> TestOutcome {
    let fx = build_controller_fixture(0x55)?;
    let (basic_key, basic_infra) = build_witness_pair(0x56)?;
    let qry_bytes = RoutedBody::write_query(
        "2026-12-20T15:00:00.000000+00:00",
        "/logs",
        "/reply",
        &format!("{{\"i\":\"{}\",\"s\":\"0\"}}", fx.aid.to_qb64()),
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    let cigar = basic_key.sign_unindexed(&qry_bytes)?;
    let mut qry_framed = qry_bytes;
    qry_framed.extend_from_slice(b"-CAB");
    qry_framed.extend_from_slice(basic_infra.to_qb64().as_bytes());
    qry_framed.extend_from_slice(cigar.to_qb64().as_bytes());
    assert!(matches!(
        ReplyFrame::from_single_reply_default(qry_framed),
        Err(RpcWireError::WrongRoutedKind)
    ));

    let bad_attr_reply = build_signed_nontrans_reply_frame(
        &basic_key,
        basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &format!(
            "{{\"i\":\"{}\",\"handle\":\"bob@selo.id\",\"extra\":\"x\"}}",
            basic_infra.to_qb64()
        ),
    )?;
    assert!(
        HandleClaimRequest::new(
            NormalizedHandle::parse("bob@selo.id")?,
            PrincipalAid::from(basic_infra.as_node_aid().clone()),
            bad_attr_reply,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn infra_node_aid_event_said_and_relay_hpke_round_trip() -> TestOutcome {
    let sender = build_controller_fixture(0x61)?;
    let (_recipient_key, recipient_infra) = build_witness_pair(0x62)?;
    let recipient_aid = PrincipalAid::from(recipient_infra.as_node_aid().clone());

    let mut set = BTreeSet::new();
    set.insert(recipient_infra.clone());
    assert!(set.contains(&recipient_infra));
    assert_eq!(recipient_infra.to_string(), recipient_infra.to_qb64());
    let rt_infra: InfraNodeAid = serde_json::from_str(&serde_json::to_string(&recipient_infra)?)?;
    assert_eq!(rt_infra, recipient_infra);
    let transferable_json = serde_json::to_string(&sender.aid.to_qb64())?;
    assert!(serde_json::from_str::<InfraNodeAid>(&transferable_json).is_err());

    let valid_said = EventSaid::from_qb64(&sender.inception_said.to_qb64())?;
    assert_eq!(valid_said, sender.inception_said);
    assert!(EventSaid::from_qb64(&format!("{}AAAA", sender.inception_said.to_qb64())).is_err());
    assert!(EventSaid::from_qb64("NOT_A_SAID!").is_err());

    let pair = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x71,
        0x72,
        b"approve PR #99",
        b"PR #99 waiting",
        WakeClass::UserActionRequired,
    )?;
    let req = RelayEnqueueRequest::new(
        &pair.context,
        pair.envelope.clone(),
        Some(pair.teaser.clone()),
    )?;
    let req_rt: RelayEnqueueRequest = serde_json::from_slice(&serde_json::to_vec(&req)?)?;
    assert_eq!(
        req_rt.encrypted_envelope().as_bytes(),
        pair.envelope.as_bytes()
    );
    assert_eq!(
        req_rt
            .push_teaser()
            .map(selo_core::SealedPushTeaser::as_bytes),
        Some(pair.teaser.as_bytes())
    );

    let queued = QueuedRelayMessage::new(
        1,
        &req_rt.envelope_context(),
        req_rt.encrypted_envelope().clone(),
    )?;
    let queued_rt: QueuedRelayMessage = serde_json::from_slice(&serde_json::to_vec(&queued)?)?;
    let page = RelayFetchPage::new(recipient_aid, vec![queued_rt], RelayFetchCursor::Complete)?;
    let page_rt: RelayFetchPage = serde_json::from_slice(&serde_json::to_vec(&page)?)?;
    let msg = &page_rt.envelopes()[0];
    let sender_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&sender.kel_stream)?;
    let opened = open_relay(
        &msg.envelope_context(page_rt.recipient_aid()),
        &pair.relay_ring,
        (&sender_kel).into(),
        msg.encrypted_envelope(),
    )?;
    assert_eq!(opened.plaintext(), b"approve PR #99");

    let wake = RelayWakeSignal::new(1, &req_rt.envelope_context(), req_rt.push_teaser().cloned())?;
    let wake_rt: RelayWakeSignal = serde_json::from_slice(&serde_json::to_vec(&wake)?)?;
    let teaser_bytes = wake_rt.push_teaser().ok_or("missing teaser")?;
    let opened_teaser = open_push_teaser(
        &wake_rt.envelope_context(),
        &pair.teaser_ring,
        (&sender_kel).into(),
        teaser_bytes,
    )?;
    assert_eq!(opened_teaser.plaintext(), b"PR #99 waiting");
    Ok(())
}

#[test]
fn relay_wire_negative_invariants_and_size_bounds() -> TestOutcome {
    let sender = build_controller_fixture(0x63)?;
    let (_recipient_key, recipient_infra) = build_witness_pair(0x64)?;
    let recipient_aid = PrincipalAid::from(recipient_infra.as_node_aid().clone());
    let pair = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x71,
        0x72,
        b"approve PR #99",
        b"PR #99 waiting",
        WakeClass::UserActionRequired,
    )?;
    let queued = QueuedRelayMessage::new(1, &pair.context, pair.envelope.clone())?;
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![],
            RelayFetchCursor::More { after_seq_id: 0 }
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![queued.clone()],
            RelayFetchCursor::More { after_seq_id: 2 }
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let dup = QueuedRelayMessage::new(2, &pair.context, pair.envelope)?;
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![queued, dup],
            RelayFetchCursor::Complete
        ),
        Err(RpcWireError::DuplicateCommandId)
    ));
    assert!(matches!(
        RelayAckRequest::new(recipient_aid.clone(), 0),
        Err(RpcWireError::InvalidSequenceNumber)
    ));
    assert!(matches!(
        RelayAckReceipt::new(recipient_aid.clone(), 0, 0),
        Err(RpcWireError::InvalidSequenceNumber)
    ));
    assert!(
        RelayFetchRequest::new(
            recipient_aid.clone(),
            0,
            0,
            DEFAULT_RELAY_FETCH_MAX_RAW_BYTES
        )
        .is_err()
    );
    assert!(
        RelayFetchRequest::new(
            recipient_aid.clone(),
            0,
            MAX_RELAY_FETCH_ITEMS + 1,
            DEFAULT_RELAY_FETCH_MAX_RAW_BYTES
        )
        .is_err()
    );
    assert!(
        RelayFetchRequest::new(
            recipient_aid.clone(),
            0,
            DEFAULT_RELAY_FETCH_MAX_ITEMS,
            MIN_RELAY_FETCH_MAX_RAW_BYTES - 1
        )
        .is_err()
    );
    assert!(
        RelayFetchRequest::new(
            recipient_aid,
            0,
            DEFAULT_RELAY_FETCH_MAX_ITEMS,
            MAX_RELAY_FETCH_RAW_BYTES + 1
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn relay_wire_size_bounds_and_dual_payload_budget() -> TestOutcome {
    let sender = build_controller_fixture(0x65)?;
    let (_recipient_key, recipient_infra) = build_witness_pair(0x66)?;
    let recipient_aid = PrincipalAid::from(recipient_infra.as_node_aid().clone());
    let base_pair = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x71,
        0x72,
        b"base",
        b"base",
        WakeClass::UserActionRequired,
    )?;
    let big_payload = vec![0xABu8; MAX_RELAY_ENVELOPE_RPC_BYTES];
    let big_pair = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x73,
        0x74,
        &big_payload,
        b"hi",
        WakeClass::BackgroundSync,
    )?;
    assert!(matches!(
        BoundRelayEnvelope::new(base_pair.context.clone(), big_pair.envelope.clone()),
        Err(RpcWireError::SizeBound { .. })
    ));
    assert!(matches!(
        RelayEnqueueRequest::new(&base_pair.context, big_pair.envelope, None),
        Err(RpcWireError::SizeBound { .. })
    ));

    let edge_payload = vec![0xCDu8; 5_900];
    let edge_teaser = vec![0xEFu8; 790];
    let edge = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x75,
        0x76,
        &edge_payload,
        &edge_teaser,
        WakeClass::UserActionRequired,
    )?;
    assert!(edge.envelope.as_bytes().len() <= MAX_RELAY_ENVELOPE_RPC_BYTES);
    assert!(
        edge.envelope.as_bytes().len() + edge.teaser.as_bytes().len() <= MAX_RPC_RAW_PAYLOAD_BYTES
    );
    assert!(RelayEnqueueRequest::new(&edge.context, edge.envelope, Some(edge.teaser)).is_ok());
    Ok(())
}

#[test]
fn worst_case_pages_fit_inside_selo_rpc_wire_limits() -> TestOutcome {
    let sender = build_controller_fixture(0x81)?;
    let (w_key, w_aid) = build_witness_pair(0x82)?;
    let recipient_aid = PrincipalAid::from(w_aid.as_node_aid().clone());

    let mut relay_msgs = Vec::new();
    for idx in 1..=u64::from(MAX_RELAY_FETCH_ITEMS) {
        let mut payload = vec![0x5Au8; 42];
        payload[0] = u8::try_from(idx)?;
        let pair = seal_test_relay_pair(
            &sender,
            &recipient_aid,
            0x83,
            0x84,
            &payload,
            b"t",
            WakeClass::BackgroundSync,
        )?;
        relay_msgs.push(QueuedRelayMessage::new(idx, &pair.context, pair.envelope)?);
    }
    let relay_raw: usize = relay_msgs
        .iter()
        .map(|m| m.encrypted_envelope().as_bytes().len())
        .sum();
    assert!(relay_raw > 8_800 && relay_raw <= MAX_RELAY_FETCH_RAW_BYTES as usize);
    let relay_page = RelayFetchPage::new(
        recipient_aid.clone(),
        relay_msgs,
        RelayFetchCursor::More { after_seq_id: 7 },
    )?;
    let relay_outcome = RelayFetchOutcome::Messages(relay_page);
    let relay_bytes =
        wrap_bombay_committed_reply(RELAY_RPC_PROTOCOL, "fetch", &recipient_aid, &relay_outcome)?;
    json::check(
        &relay_bytes,
        &[0u8; SELO_RPC_PROOF_BYTES],
        &SELO_RPC_WIRE_LIMITS,
    )?;
    assert!(relay_bytes.len() <= SELO_RPC_INPUT_BYTES);

    let big_event = build_padded_event_frame(&sender, 60)?;
    let big_rct = build_padded_receipt_frame(&w_key, &w_aid, &sender.inception_frame, 14)?;
    let big_rec = WitnessKelRecord::new(0, big_event, vec![big_rct])?;
    let rct1 = build_padded_receipt_frame(&w_key, &w_aid, &sender.ixn_frame, 1)?;
    let rec1 = WitnessKelRecord::new(1, sender.ixn_frame.clone(), vec![rct1])?;
    assert!(big_rec.raw_byte_len() + rec1.raw_byte_len() > 8_200);
    assert!(big_rec.raw_byte_len() + rec1.raw_byte_len() <= MAX_KEL_PAGE_RAW_BYTES as usize);
    let kel_page = WitnessKelPage::new(
        w_aid.clone(),
        sender.aid.clone(),
        vec![big_rec, rec1],
        KelPageCursor::More { next_sn: 2 },
    )?;
    let kel_outcome = WitnessKelPageOutcome::Page(Box::new(kel_page));
    let kel_bytes = wrap_bombay_committed_reply(
        WITNESS_RPC_PROTOCOL,
        "get_kel_page",
        &sender.aid,
        &kel_outcome,
    )?;
    json::check(
        &kel_bytes,
        &[0u8; SELO_RPC_PROOF_BYTES],
        &SELO_RPC_WIRE_LIMITS,
    )?;
    assert!(kel_bytes.len() <= SELO_RPC_INPUT_BYTES);
    Ok(())
}

#[test]
fn worst_case_key_state_fits_inside_selo_rpc_wire_limits() -> TestOutcome {
    let sender = build_controller_fixture(0x87)?;
    let (w_key, w_aid) = build_witness_pair(0x86)?;
    let (icp_msg, _) =
        EventMessage::parse(sender.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let KeriEvent::Inception(icp) = icp_msg.event() else {
        return Err("expected inception event".into());
    };
    let ksn_payload = format!(
        "{{\"vn\":[1,0],\"i\":\"{}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{}\"],\"nt\":\"1\",\"n\":[\"{}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}",
        sender.aid.to_qb64(),
        sender.inception_said.to_qb64(),
        icp.keys()[0].to_qb64(),
        icp.next_keys()[0].to_qb64(),
        sender.inception_said.to_qb64()
    );
    let big_ksn = build_padded_nontrans_reply_frame(
        &w_key,
        w_aid.as_basic_prefix(),
        &format!("/ksn/{}", sender.aid.to_qb64()),
        &ksn_payload,
        18,
    )?;
    assert!(
        big_ksn.as_bytes().len() > 2_800 && big_ksn.as_bytes().len() <= MAX_KSN_REPLY_RPC_BYTES
    );
    let ks_event = build_padded_event_frame(&sender, 62)?;
    let ks = WitnessKeyState::new(
        w_aid,
        KelCoordinate {
            sn: sender.inception_sn,
            said: sender.inception_said.clone(),
        },
        ks_event,
        Some(big_ksn),
    )?;
    let ks_outcome = WitnessKeyStateOutcome::Found(Box::new(ks));
    let ks_bytes = wrap_bombay_committed_reply(
        WITNESS_RPC_PROTOCOL,
        "get_key_state",
        &sender.aid,
        &ks_outcome,
    )?;
    json::check(
        &ks_bytes,
        &[0u8; SELO_RPC_PROOF_BYTES],
        &SELO_RPC_WIRE_LIMITS,
    )?;
    assert!(ks_bytes.len() <= SELO_RPC_INPUT_BYTES);
    Ok(())
}

#[test]
fn worst_case_handle_claim_and_4x_expansion_fit_wire_limits() -> TestOutcome {
    let sender = build_controller_fixture(0x88)?;
    let (w_key, w_aid) = build_witness_pair(0x89)?;
    let recipient_aid = PrincipalAid::from(w_aid.as_node_aid().clone());
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let claim_owner = make_basic_principal(&w_key)?;
    let claim_reply = build_padded_nontrans_reply_frame(
        &w_key,
        w_aid.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &format!(
            "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
            claim_owner.to_qb64(),
            handle.as_str()
        ),
        58,
    )?;
    assert!(claim_reply.as_bytes().len() > 7_500);
    let claim_req = HandleClaimRequest::new(handle, claim_owner, claim_reply)?;
    let claim_bytes = wrap_bombay_forwarded_request(
        REGISTRAR_RPC_PROTOCOL,
        "claim_handle",
        &sender.aid,
        &claim_req,
    )?;
    json::check(
        &claim_bytes,
        &[0u8; SELO_RPC_PROOF_BYTES],
        &SELO_RPC_WIRE_LIMITS,
    )?;
    assert!(claim_bytes.len() <= SELO_RPC_INPUT_BYTES);

    let worst_4x = vec![200u8; MAX_RPC_RAW_PAYLOAD_BYTES];
    let worst_bytes = wrap_bombay_committed_reply(
        RELAY_RPC_PROTOCOL,
        "fetch",
        &recipient_aid,
        &serde_json::json!({ "Messages": { "bytes": worst_4x } }),
    )?;
    json::check(
        &worst_bytes,
        &[0u8; SELO_RPC_PROOF_BYTES],
        &SELO_RPC_WIRE_LIMITS,
    )?;
    assert!(worst_bytes.len() <= SELO_RPC_INPUT_BYTES);
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_bombay_mesh_round_trips_and_caller_context_auth() -> TestOutcome {
    let (host_key, host_infra) = build_witness_pair(0x91)?;
    let (host_key_witness, _) = build_witness_pair(0x91)?;
    let (host_key_sign, _) = build_witness_pair(0x91)?;
    let host_aid = host_infra.as_node_aid().clone();
    let fx = build_controller_fixture(0x92)?;
    let mut trusted = BTreeSet::new();
    trusted.insert(host_infra.clone());

    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let _ = dir.register_kel(&fx.kel_stream)?;
    let mtls = build_loopback_mtls_material(0x42)?;
    let port = free_loopback_port()?;
    let server_identity = SeloMeshIdentity::bootstrap_infra(
        host_key,
        Arc::clone(&dir),
        Arc::new(StaticDelegationSource::empty()),
        AllowAllAuthority,
        SeloMeshConfig {
            deployment: name("selo-rpc-test")?,
            tenant: name("selo-tenant")?,
            network: loopback_peer_network(&mtls, port),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero")?,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: SELO_RPC_WIRE_LIMITS,
        },
        &trusted,
    )?;

    let witness_port = Arc::new(InMemoryWitnessPort::new(
        host_key_witness,
        host_infra.clone(),
    ));
    let registrar_port = Arc::new(InMemoryRegistrarPort::new(host_infra.clone()));
    let relay_port = Arc::new(InMemoryRelayPort::default());

    let server_app = App::new()
        .identity(server_identity)
        .actor(WitnessRpc::new(Arc::clone(&witness_port) as Arc<dyn WitnessPort>).expose())
        .actor(RegistrarRpc::new(Arc::clone(&registrar_port) as Arc<dyn RegistrarPort>).expose())
        .actor(RelayRpc::new(Arc::clone(&relay_port) as Arc<dyn RelayPort>).expose())
        .start()
        .await?;

    let (client_key, client_infra) = build_witness_pair(0x97)?;
    let (client_key_sign, _) = build_witness_pair(0x97)?;
    let client_principal = PrincipalAid::from(client_infra.as_node_aid().clone());
    trusted.insert(client_infra);
    let _ = dir.pin_infra_root(InfraNodeAid::from_verifying_key(
        &client_key_sign.current_verifying_key()?,
    )?);
    let (host_key_grant, _) = build_witness_pair(0x91)?;
    let client_identity = SeloMeshIdentity::bootstrap_infra(
        client_key,
        dir,
        Arc::new(HostGrantSource {
            host_key: host_key_grant,
        }),
        AllowAllAuthority,
        SeloMeshConfig {
            deployment: name("selo-rpc-test")?,
            tenant: name("selo-tenant")?,
            network: loopback_client_network(&mtls, port),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero")?,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: SELO_RPC_WIRE_LIMITS,
        },
        &trusted,
    )?;
    let app = App::new()
        .identity(client_identity)
        .start()
        .await
        .map_err(|err| {
            let mut msg = format!("client startup failed: {err}");
            let mut cur: Option<&dyn std::error::Error> = std::error::Error::source(&err);
            while let Some(src) = cur {
                let _ = write!(msg, " | caused by: {src}");
                cur = src.source();
            }
            msg
        })?;

    // Witness RPC + CallerContext propagation
    let witness_client = app
        .selo_witness(host_aid.clone())
        .with_timeout(Duration::from_secs(5));
    let submit_out = witness_client
        .submit_event(WitnessSubmitRequest::new(fx.inception_frame.clone())?)
        .await?;
    let WitnessSubmitOutcome::Receipted(receipt_resp) = submit_out else {
        return Err(format!("expected Receipted, got {submit_out:?}").into());
    };
    assert_eq!(receipt_resp.witness_aid(), &host_infra);
    let recorded_contexts = witness_port.seen_contexts();
    assert_eq!(recorded_contexts.len(), 1);
    assert_eq!(recorded_contexts[0].caller.principal, client_principal);
    assert!(recorded_contexts[0].forwarding.is_none());

    let ks_out = witness_client
        .get_key_state(WitnessKeyStateRequest {
            aid: fx.aid.clone(),
        })
        .await?;
    let WitnessKeyStateOutcome::Found(ks) = ks_out else {
        return Err(format!("expected Found key state, got {ks_out:?}").into());
    };
    assert_eq!(ks.latest_event().as_bytes(), fx.inception_frame.as_bytes());

    let page_out = witness_client
        .get_kel_page(WitnessKelPageRequest::default_from(fx.aid.clone(), 0))
        .await?;
    let WitnessKelPageOutcome::Page(page) = page_out else {
        return Err(format!("expected KEL page, got {page_out:?}").into());
    };
    assert_eq!(page.events().len(), 1);
    assert_eq!(
        page.events()[0].event_frame().as_bytes(),
        fx.inception_frame.as_bytes()
    );

    // Fan-out read handles (actually execute reads across live mTLS)
    let witness_fan_out = app.selo_witness_fan_out(vec![host_aid.clone()])?;
    let fan_ks = witness_fan_out
        .get_key_state(WitnessKeyStateRequest {
            aid: fx.aid.clone(),
        })
        .await?;
    assert_eq!(fan_ks.replies.len(), 1);
    let registrar_fan_out = app.selo_registrar_fan_out(vec![host_aid.clone()])?;

    // Registrar RPC
    let registrar_client = app.selo_registrar(host_aid.clone());
    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let claim_reply = build_signed_nontrans_reply_frame(
        &host_key_sign,
        host_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &format!(
            "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
            host_infra.to_qb64(),
            handle.as_str()
        ),
    )?;
    let claim_out = registrar_client
        .claim_handle(HandleClaimRequest::new(
            handle.clone(),
            PrincipalAid::from(host_aid.clone()),
            claim_reply.clone(),
        )?)
        .await?;
    assert!(matches!(claim_out, HandleClaimOutcome::Claimed(_)));
    let resolved = registrar_client
        .resolve_handle(HandleResolveRequest {
            handle: handle.clone(),
        })
        .await?;
    let HandleResolveOutcome::Found(record) = resolved else {
        return Err(format!("expected Found handle, got {resolved:?}").into());
    };
    assert_eq!(record.signed_reply().as_bytes(), claim_reply.as_bytes());
    let fan_reg = registrar_fan_out
        .resolve_handle(HandleResolveRequest { handle })
        .await?;
    assert_eq!(fan_reg.replies.len(), 1);

    // Relay RPC: context-mismatch refusal before network send
    let relay_client = app.selo_relay(host_aid.clone());
    let mut r_seed = [0x95u8; 32];
    let relay_kp = XWingKeyPair::from_seed(
        XWingKeyPurpose::RelayEnvelope,
        SecretSeed::from_bytes(&mut r_seed)?,
    );
    let relay_pk = relay_kp.public_key().clone();
    let relay_ring = XWingEncryptionKeyring::new(relay_kp);
    let command_id = CommandId::derive(
        client_principal.as_ref(),
        client_principal.as_ref(),
        b"ping",
    )?;
    let ctx = EnvelopeContext::new(
        client_principal.as_ref().clone(),
        client_principal.as_ref().clone(),
        command_id,
        WakeClass::UserActionRequired,
    );
    let mut rng = DeterministicRng::from_tag(b"selo.live.relay");
    let slot = SenderSigningSlot::single_key(&client_key_sign);
    let sealed = seal_relay(&ctx, &relay_pk, &slot, b"ping", &mut rng)?;
    let bound = BoundRelayEnvelope::new(ctx.clone(), sealed.clone())?;
    let mismatch_err = relay_client
        .enqueue_encrypted(fx.aid.clone(), bound, None, WakeClass::UserActionRequired)
        .await;
    assert!(matches!(
        mismatch_err,
        Err(RelayClientError::Wire {
            source: RpcWireError::EnvelopeContextMismatch
        })
    ));

    // Valid enqueue_encrypted -> fetch -> decrypt -> ack
    let wake_mismatch_bound = BoundRelayEnvelope::new(ctx.clone(), sealed.clone())?;
    let wake_mismatch_err = relay_client
        .enqueue_encrypted(
            client_principal.clone(),
            wake_mismatch_bound,
            None,
            WakeClass::BackgroundSync,
        )
        .await;
    assert!(matches!(
        wake_mismatch_err,
        Err(RelayClientError::Wire {
            source: RpcWireError::EnvelopeContextMismatch
        })
    ));

    // Caller impersonation on live RelayRpc::enqueue must be rejected
    let impersonate_ctx = EnvelopeContext::new(
        fx.aid.as_ref().clone(),
        client_principal.as_ref().clone(),
        CommandId::derive(fx.aid.as_ref(), client_principal.as_ref(), b"spoof")?,
        WakeClass::UserActionRequired,
    );
    let impersonate_req = RelayEnqueueRequest::new(&impersonate_ctx, sealed.clone(), None)?;
    let impersonate_out = relay_client.enqueue(impersonate_req).await?;
    assert!(matches!(
        impersonate_out,
        RelayEnqueueOutcome::Rejected(RelayRejection::UnauthorizedCaller)
    ));

    let bound_ok = BoundRelayEnvelope::new(ctx, sealed)?;
    let enq_out = relay_client
        .enqueue_encrypted(
            client_principal.clone(),
            bound_ok,
            None,
            WakeClass::UserActionRequired,
        )
        .await
        .map_err(|err| format!("enqueue failed: {err}"))?;
    let RelayEnqueueOutcome::Accepted(receipt) = enq_out else {
        return Err(format!("expected Accepted, got {enq_out:?}").into());
    };
    assert_eq!(receipt.seq_id(), 1);
    assert_eq!(receipt.disposition(), RelayEnqueueDisposition::Enqueued);

    // Cross-user fetch/ack must be refused by CallerContext principal check
    let spoof_fetch = relay_client
        .fetch(RelayFetchRequest::default_after(fx.aid.clone(), 0))
        .await?;
    assert!(matches!(
        spoof_fetch,
        RelayFetchOutcome::Rejected(RelayRejection::UnauthorizedCaller)
    ));
    let spoof_ack = relay_client
        .ack(RelayAckRequest::new(fx.aid.clone(), 1)?)
        .await?;
    assert!(matches!(
        spoof_ack,
        RelayAckOutcome::Rejected(RelayRejection::UnauthorizedCaller)
    ));

    // Owner fetch -> open_relay -> ack
    let fetch_out = relay_client
        .fetch(RelayFetchRequest::default_after(
            client_principal.clone(),
            0,
        ))
        .await?;
    let RelayFetchOutcome::Messages(fetched) = fetch_out else {
        return Err(format!("expected Messages, got {fetch_out:?}").into());
    };
    assert_eq!(fetched.envelopes().len(), 1);
    let item = &fetched.envelopes()[0];
    let Identifier::Basic(client_basic) = client_principal.as_ref() else {
        return Err("expected basic client principal".into());
    };
    let opened = open_relay(
        &item.envelope_context(&client_principal),
        &relay_ring,
        client_basic.into(),
        item.encrypted_envelope(),
    )?;
    assert_eq!(opened.plaintext(), b"ping");

    // RelayFanOutClient::fetch over live mTLS
    let relay_fan_out = app.remote_fan_out::<RelayRpc>(vec![host_aid.clone()])?;
    let fan_relay = relay_fan_out
        .fetch(RelayFetchRequest::default_after(
            client_principal.clone(),
            0,
        ))
        .await?;
    assert_eq!(fan_relay.replies.len(), 1);

    let ack_out = relay_client
        .ack(RelayAckRequest::new(client_principal, item.seq_id())?)
        .await?;
    let RelayAckOutcome::Acknowledged(ack_receipt) = ack_out else {
        return Err(format!("expected Acknowledged, got {ack_out:?}").into());
    };
    assert_eq!(ack_receipt.removed_count(), 1);

    app.shutdown().await?;
    server_app.shutdown().await?;
    Ok(())
}

fn assert_selo_mesh_ext<Actors: Registrations, Store, Id: MeshIdentity>(
    _app: &RunningApp<Actors, Store, bombay::remote::ConfiguredIdentity<Id>>,
) where
    RunningApp<Actors, Store, bombay::remote::ConfiguredIdentity<Id>>: SeloMeshExt<Identity = Id>,
{
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workers_and_supervise_expose_compile_and_start() -> TestOutcome {
    let (host_key, host_infra) = build_witness_pair(0xA1)?;
    let (host_key_witness, _) = build_witness_pair(0xA1)?;
    let mut trusted = BTreeSet::new();
    trusted.insert(host_infra.clone());
    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let mtls = build_loopback_mtls_material(0x43)?;
    let port = free_loopback_port()?;
    let mesh_identity = SeloMeshIdentity::bootstrap_infra(
        host_key,
        dir,
        Arc::new(StaticDelegationSource::empty()),
        AllowAllAuthority,
        SeloMeshConfig {
            deployment: name("selo-pool-test")?,
            tenant: name("selo-tenant")?,
            network: loopback_peer_network(&mtls, port),
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero")?,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: SELO_RPC_WIRE_LIMITS,
        },
        &trusted,
    )?;

    let app = App::new()
        .identity(mesh_identity)
        .actor(
            WitnessRpc::new(Arc::new(InMemoryWitnessPort::new(
                host_key_witness,
                host_infra.clone(),
            )))
            .workers(2)
            .expose(),
        )
        .actor(
            RegistrarRpc::new(Arc::new(InMemoryRegistrarPort::new(host_infra)))
                .supervise()
                .expose(),
        )
        .actor(
            RelayRpc::new(Arc::new(InMemoryRelayPort::default()))
                .workers(2)
                .expose(),
        )
        .start()
        .await?;

    assert_selo_mesh_ext(&app);
    app.shutdown().await?;
    Ok(())
}

#[test]
fn handle_claim_rejects_mismatched_signer_attachments_when_attrs_match() -> TestOutcome {
    let fx = build_controller_fixture(0xB1)?;
    let (basic_key, _basic_infra) = build_witness_pair(0xB2)?;
    let basic_aid = make_basic_principal(&basic_key)?;
    let (foreign_basic_key, foreign_basic_infra) = build_witness_pair(0xB3)?;
    let hosted = NormalizedHandle::parse("alice.dev@selo.id")?;
    let domain = NormalizedHandle::parse("alice.example.com")?;

    let basic_payload = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        basic_aid.to_qb64(),
        hosted.as_str()
    );
    // (a) Basic owner AID + matching attrs signed with -C by foreign basic key
    let foreign_c_reply = build_signed_nontrans_reply_frame(
        &foreign_basic_key,
        foreign_basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &basic_payload,
    )?;
    assert!(matches!(
        HandleClaimRequest::new(hosted.clone(), basic_aid.clone(), foreign_c_reply),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    // (b) Basic owner AID + matching attrs signed with -F transferable group
    let trans_for_basic_bytes = build_signed_transferable_reply_bytes(
        &fx.custody,
        &fx.aid,
        "0AAAAAAAAAAAAAAAAAAAAAAA",
        &fx.inception_said,
        HANDLE_CLAIM_ROUTE,
        &basic_payload,
    )?;
    let trans_for_basic = ReplyFrame::from_single_reply_default(trans_for_basic_bytes)?;
    assert!(matches!(
        HandleClaimRequest::new(hosted, basic_aid, trans_for_basic),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let trans_payload = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        fx.aid.to_qb64(),
        domain.as_str()
    );
    let fx_foreign = build_controller_fixture(0xB4)?;
    // (c) Transferable owner AID + matching attrs signed with -F by foreign transferable AID
    let foreign_f_bytes = build_signed_transferable_reply_bytes(
        &fx_foreign.custody,
        &fx_foreign.aid,
        "0AAAAAAAAAAAAAAAAAAAAAAA",
        &fx_foreign.inception_said,
        HANDLE_CLAIM_ROUTE,
        &trans_payload,
    )?;
    let foreign_f = ReplyFrame::from_single_reply_default(foreign_f_bytes)?;
    assert!(matches!(
        HandleClaimRequest::new(domain.clone(), fx.aid.clone(), foreign_f),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    // (d) Transferable owner AID + matching attrs signed with -C non-transferable couple
    let basic_for_trans = build_signed_nontrans_reply_frame(
        &foreign_basic_key,
        foreign_basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &trans_payload,
    )?;
    assert!(matches!(
        HandleClaimRequest::new(domain, fx.aid, basic_for_trans),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    Ok(())
}

#[test]
fn handle_claim_rejects_wrong_route_reversed_attrs_and_oversize() -> TestOutcome {
    let (basic_key, basic_infra) = build_witness_pair(0xB5)?;
    let basic_aid = make_basic_principal(&basic_key)?;
    let hosted = NormalizedHandle::parse("alice.dev@selo.id")?;
    let canonical = format!(
        "{{\"i\":\"{}\",\"handle\":\"{}\"}}",
        basic_aid.to_qb64(),
        hosted.as_str()
    );
    let wrong_route = build_signed_nontrans_reply_frame(
        &basic_key,
        basic_infra.as_basic_prefix(),
        "/selo/other/v1",
        &canonical,
    )?;
    assert!(matches!(
        HandleClaimRequest::new(hosted.clone(), basic_aid.clone(), wrong_route),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let reversed = format!(
        "{{\"handle\":\"{}\",\"i\":\"{}\"}}",
        hosted.as_str(),
        basic_aid.to_qb64()
    );
    let reversed_reply = build_signed_nontrans_reply_frame(
        &basic_key,
        basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &reversed,
    )?;
    assert!(matches!(
        HandleClaimRequest::new(hosted.clone(), basic_aid.clone(), reversed_reply),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let oversized = build_padded_nontrans_reply_frame(
        &basic_key,
        basic_infra.as_basic_prefix(),
        HANDLE_CLAIM_ROUTE,
        &canonical,
        64,
    )?;
    assert!(oversized.as_bytes().len() > MAX_HANDLE_CLAIM_REPLY_RPC_BYTES);
    assert!(matches!(
        HandleClaimRequest::new(hosted, basic_aid, oversized),
        Err(RpcWireError::SizeBound {
            limit: MAX_HANDLE_CLAIM_REPLY_RPC_BYTES
        })
    ));
    Ok(())
}

#[test]
fn wire_enums_reject_unknown_fields_in_struct_variants() -> TestOutcome {
    let (_w_key, w_aid) = build_witness_pair(0xB6)?;
    let bad_rejection = r#"{"Duplicity":{"sn":1,"extra":true}}"#;
    assert!(serde_json::from_str::<WitnessRejection>(bad_rejection).is_err());

    let bad_escrow = format!(
        r#"{{"Escrowed":{{"witness_aid":"{}","reason":"OutOfOrder","extra":1}}}}"#,
        w_aid.to_qb64()
    );
    assert!(serde_json::from_str::<WitnessSubmitOutcome>(&bad_escrow).is_err());

    let bad_kel_cursor = r#"{"More":{"next_sn":2,"extra":true}}"#;
    assert!(serde_json::from_str::<KelPageCursor>(bad_kel_cursor).is_err());

    let bad_reg_rejection = format!(
        r#"{{"HandleTaken":{{"existing_owner_aid":"{}","extra":1}}}}"#,
        w_aid.to_qb64()
    );
    assert!(serde_json::from_str::<RegistrarRejection>(&bad_reg_rejection).is_err());

    let bad_relay_cursor = r#"{"More":{"after_seq_id":1,"extra":1}}"#;
    assert!(serde_json::from_str::<RelayFetchCursor>(bad_relay_cursor).is_err());
    Ok(())
}

#[test]
fn reply_receipt_and_submit_frames_reject_unsigned_empty_and_oversized() -> TestOutcome {
    let fx = build_controller_fixture(0xB7)?;
    let body = RoutedBody::write_reply(
        "2026-12-20T15:00:00.000000+00:00",
        HANDLE_CLAIM_ROUTE,
        &format!(
            "{{\"i\":\"{}\",\"handle\":\"alice@selo.id\"}}",
            fx.aid.to_qb64()
        ),
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    assert!(matches!(
        ReplyFrame::from_single_reply_default(body.clone()),
        Err(RpcWireError::MissingSignature)
    ));

    let mut empty_f_reply = body;
    empty_f_reply.extend_from_slice(b"-FAB");
    empty_f_reply.extend_from_slice(fx.aid.to_qb64().as_bytes());
    empty_f_reply.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAA");
    empty_f_reply.extend_from_slice(fx.inception_said.to_qb64().as_bytes());
    empty_f_reply.extend_from_slice(b"-AAA");
    assert!(matches!(
        ReplyFrame::from_single_reply_default(empty_f_reply),
        Err(RpcWireError::EmptySignatureGroup)
    ));

    let (parsed, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let bare_rct = Receipt::new(
        parsed.event().prefix().clone(),
        parsed.event().sn(),
        parsed.event().said().clone(),
    )
    .serialize()?
    .as_bytes()
    .to_vec();
    assert!(matches!(
        ReceiptFrame::from_single_receipt_default(bare_rct),
        Err(RpcWireError::ReceiptParse { .. })
    ));

    let oversized_event = build_padded_event_frame(&fx, 70)?;
    assert!(oversized_event.as_bytes().len() > MAX_WITNESS_EVENT_RPC_BYTES);
    assert!(matches!(
        WitnessSubmitRequest::new(oversized_event),
        Err(RpcWireError::SizeBound {
            limit: MAX_WITNESS_EVENT_RPC_BYTES
        })
    ));
    Ok(())
}

#[test]
fn witness_ksn_rejects_mismatched_coordinates_establishment_fields_and_oversize() -> TestOutcome {
    let fx = build_controller_fixture(0xB8)?;
    let (w_key, w_aid) = build_witness_pair(0xB9)?;
    let (other_key, _) = build_witness_pair(0xBA)?;
    let est = KelCoordinate {
        sn: fx.inception_sn,
        said: fx.inception_said.clone(),
    };
    let (icp_msg, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let KeriEvent::Inception(icp) = icp_msg.event() else {
        return Err("expected inception event".into());
    };
    let vk = icp.keys()[0].to_qb64();
    let nxt = icp.next_keys()[0].to_qb64();
    let other_vk = other_key.current_verifying_key()?.to_qb64();
    let route = format!("/ksn/{}", fx.aid.to_qb64());
    let aid_str = fx.aid.to_qb64();
    let said_str = fx.inception_said.to_qb64();
    let ixn_said = fx.ixn_said.to_qb64();

    let bad_payloads = [
        // Mismatched sn
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"1\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // Mismatched said
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{ixn_said}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // Mismatched last_est_sn
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"1\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // Mismatched last_est_said
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{ixn_said}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // Mismatched event_type
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"ixn\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // C2: mismatched current key k
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{other_vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // C2: mismatched next-key commitment n
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
        ),
        // C2: forged delegator di on non-delegated inception
        format!(
            "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"{aid_str}\"}}"
        ),
    ];
    for payload in bad_payloads {
        let bad_ksn =
            build_signed_nontrans_reply_frame(&w_key, w_aid.as_basic_prefix(), &route, &payload)?;
        assert!(matches!(
            WitnessKeyState::new(
                w_aid.clone(),
                est.clone(),
                fx.inception_frame.clone(),
                Some(bad_ksn)
            ),
            Err(RpcWireError::MetadataFrameMismatch)
        ));
    }

    let valid_payload = format!(
        "{{\"vn\":[1,0],\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"\",\"d\":\"{said_str}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"icp\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"ee\":{{\"s\":\"0\",\"d\":\"{said_str}\",\"br\":[],\"ba\":[]}},\"di\":\"\"}}"
    );
    let oversized_ksn = build_padded_nontrans_reply_frame(
        &w_key,
        w_aid.as_basic_prefix(),
        &route,
        &valid_payload,
        24,
    )?;
    assert!(oversized_ksn.as_bytes().len() > MAX_KSN_REPLY_RPC_BYTES);
    assert!(matches!(
        WitnessKeyState::new(w_aid, est, fx.inception_frame, Some(oversized_ksn)),
        Err(RpcWireError::SizeBound {
            limit: MAX_KSN_REPLY_RPC_BYTES
        })
    ));
    Ok(())
}

#[test]
fn witness_kel_record_rejects_sn_count_and_size_violations() -> TestOutcome {
    let fx = build_controller_fixture(0xBB)?;
    let (w_key, w_aid) = build_witness_pair(0xBC)?;
    let rct0 = build_nontrans_receipt_frame(&w_key, &w_aid, &fx.inception_frame)?;

    assert!(matches!(
        WitnessKelRecord::new(9, fx.inception_frame.clone(), vec![]),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let too_many_rcts = vec![rct0; MAX_RECEIPTS_PER_KEL_RECORD + 1];
    assert!(matches!(
        WitnessKelRecord::new(0, fx.inception_frame.clone(), too_many_rcts),
        Err(RpcWireError::PageBudgetExceeded)
    ));
    let big_rct = build_padded_receipt_frame(&w_key, &w_aid, &fx.inception_frame, 12)?;
    assert!(matches!(
        WitnessKelRecord::new(0, fx.inception_frame, vec![big_rct; 6]),
        Err(RpcWireError::SizeBound {
            limit: MAX_WITNESS_KEL_RECORD_RPC_BYTES
        })
    ));
    Ok(())
}

#[test]
fn witness_kel_page_rejects_contiguity_count_and_size_violations() -> TestOutcome {
    let fx = build_controller_fixture(0xBB)?;
    let (w_key, w_aid) = build_witness_pair(0xBC)?;

    let rec0 = WitnessKelRecord::new(0, fx.inception_frame.clone(), vec![])?;
    assert!(matches!(
        WitnessKelPage::new(
            w_aid.clone(),
            fx.aid.clone(),
            vec![rec0.clone(), rec0.clone()],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let rec2 = WitnessKelRecord::new(2, fx.ixn2_frame.clone(), vec![])?;
    assert!(matches!(
        WitnessKelPage::new(
            w_aid.clone(),
            fx.aid.clone(),
            vec![rec0.clone(), rec2],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    assert!(matches!(
        WitnessKelPage::new(
            w_aid.clone(),
            fx.aid.clone(),
            vec![rec0; usize::from(MAX_KEL_PAGE_EVENTS) + 1],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::PageBudgetExceeded)
    ));
    let huge_event = build_padded_event_frame(&fx, 60)?;
    let huge_rec0 = WitnessKelRecord::new(0, huge_event, vec![])?;
    let big_rct1 = build_padded_receipt_frame(&w_key, &w_aid, &fx.ixn_frame, 14)?;
    let big_rct1_b = build_padded_receipt_frame(&w_key, &w_aid, &fx.ixn_frame, 14)?;
    let huge_rec1 = WitnessKelRecord::new(1, fx.ixn_frame, vec![big_rct1, big_rct1_b])?;
    assert!(huge_rec0.raw_byte_len() + huge_rec1.raw_byte_len() > MAX_KEL_PAGE_RAW_BYTES as usize);
    assert!(matches!(
        WitnessKelPage::new(
            w_aid,
            fx.aid,
            vec![huge_rec0, huge_rec1],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::PageBudgetExceeded)
    ));
    Ok(())
}

#[test]
fn relay_fetch_page_rejects_ordering_zero_seq_max_cursor_count_and_size() -> TestOutcome {
    let sender = build_controller_fixture(0xBD)?;
    let (_r_key, r_infra) = build_witness_pair(0xBE)?;
    let recipient_aid = PrincipalAid::from(r_infra.as_node_aid().clone());
    let mut msgs = Vec::new();
    for idx in 1..=8u64 {
        let payload = format!("msg-{idx}");
        let pair = seal_test_relay_pair(
            &sender,
            &recipient_aid,
            0x71,
            0x72,
            payload.as_bytes(),
            b"t",
            WakeClass::BackgroundSync,
        )?;
        msgs.push((idx, pair));
    }

    // seq_id == 0 rejected
    assert!(matches!(
        QueuedRelayMessage::new(0, &msgs[0].1.context, msgs[0].1.envelope.clone()),
        Err(RpcWireError::InvalidSequenceNumber)
    ));

    // Non-increasing seq_id with distinct command_ids rejected (equal and decreasing)
    let m1_at_2 = QueuedRelayMessage::new(2, &msgs[0].1.context, msgs[0].1.envelope.clone())?;
    let m2_at_2 = QueuedRelayMessage::new(2, &msgs[1].1.context, msgs[1].1.envelope.clone())?;
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![m1_at_2.clone(), m2_at_2],
            RelayFetchCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let m2_at_1 = QueuedRelayMessage::new(1, &msgs[1].1.context, msgs[1].1.envelope.clone())?;
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![m1_at_2, m2_at_1],
            RelayFetchCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // More { after_seq_id: u64::MAX } rejected
    let m_max = QueuedRelayMessage::new(u64::MAX, &msgs[0].1.context, msgs[0].1.envelope.clone())?;
    assert!(matches!(
        RelayFetchPage::new(
            recipient_aid.clone(),
            vec![m_max],
            RelayFetchCursor::More {
                after_seq_id: u64::MAX
            }
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    // > 7 items rejected
    let eight: Vec<QueuedRelayMessage> = msgs
        .into_iter()
        .map(|(idx, pair)| QueuedRelayMessage::new(idx, &pair.context, pair.envelope))
        .collect::<Result<_, _>>()?;
    assert!(matches!(
        RelayFetchPage::new(recipient_aid.clone(), eight, RelayFetchCursor::Complete),
        Err(RpcWireError::PageBudgetExceeded)
    ));

    // > 9_216 raw bytes rejected (2 large envelopes <= 7 KiB each)
    let big_a = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x75,
        0x76,
        &vec![0xAAu8; 4_200],
        b"t",
        WakeClass::BackgroundSync,
    )?;
    let big_b = seal_test_relay_pair(
        &sender,
        &recipient_aid,
        0x77,
        0x78,
        &vec![0xBBu8; 4_200],
        b"t",
        WakeClass::BackgroundSync,
    )?;
    let q_a = QueuedRelayMessage::new(1, &big_a.context, big_a.envelope)?;
    let q_b = QueuedRelayMessage::new(2, &big_b.context, big_b.envelope)?;
    assert!(
        q_a.encrypted_envelope().as_bytes().len() + q_b.encrypted_envelope().as_bytes().len()
            > MAX_RELAY_FETCH_RAW_BYTES as usize
    );
    assert!(matches!(
        RelayFetchPage::new(recipient_aid, vec![q_a, q_b], RelayFetchCursor::Complete),
        Err(RpcWireError::PageBudgetExceeded)
    ));
    Ok(())
}

fn sign_event_body_frame<S: Signer>(
    signer: &S,
    body: &[u8],
) -> Result<CesrFrame, Box<dyn std::error::Error>>
where
    S::Error: std::error::Error + 'static,
{
    let sig = signer.sign_indexed(body, 0, None)?;
    let mut framed = body.to_vec();
    framed.extend_from_slice(b"-AAB");
    framed.extend_from_slice(sig.to_qb64().as_bytes());
    Ok(CesrFrame::from_single_event_default(framed)?)
}

fn build_said_stamped_event_frame<S: Signer>(
    signer: &S,
    event_type: &str,
    rest_fields: &str,
) -> Result<CesrFrame, Box<dyn std::error::Error>>
where
    S::Error: std::error::Error + 'static,
{
    const DUMMY_SAID: &str = "############################################";
    let with_dummy_v = format!(
        "{{\"v\":\"KERI10JSON000000_\",\"t\":\"{event_type}\",\"d\":\"{DUMMY_SAID}\",{rest_fields}}}"
    );
    let len_hex = format!("{:06x}", with_dummy_v.len());
    let dummy_body = format!(
        "{{\"v\":\"KERI10JSON{len_hex}_\",\"t\":\"{event_type}\",\"d\":\"{DUMMY_SAID}\",{rest_fields}}}"
    );
    let said_matter = digest(DigestCode::Blake3_256, dummy_body.as_bytes())?;
    let body = dummy_body.replace(DUMMY_SAID, &said_matter.to_qb64());
    sign_event_body_frame(signer, body.as_bytes())
}

fn format_json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{item}\"");
    }
    out.push(']');
    out
}

#[derive(Clone, Copy)]
struct CustomKsn<'a> {
    subject: &'a str,
    sn_hex: &'a str,
    said: &'a str,
    event_type: &'a str,
    kt: &'a str,
    keys: &'a [String],
    nt: &'a str,
    next_keys: &'a [String],
    bt_hex: &'a str,
    witnesses: &'a [String],
    config: &'a [String],
    est_sn_hex: &'a str,
    est_said: &'a str,
    delegator: &'a str,
}

fn build_custom_ksn_reply(
    witness_key: &SoftwareKeyPair,
    witness_aid: &InfraNodeAid,
    ksn: &CustomKsn<'_>,
) -> Result<ReplyFrame, Box<dyn std::error::Error>> {
    let payload = format!(
        "{{\"vn\":[1,0],\"i\":\"{}\",\"s\":\"{}\",\"p\":\"\",\"d\":\"{}\",\"f\":\"0\",\"dt\":\"2026-12-20T15:00:00.000000+00:00\",\"et\":\"{}\",\"kt\":\"{}\",\"k\":{},\"nt\":\"{}\",\"n\":{},\"bt\":\"{}\",\"b\":{},\"c\":{},\"ee\":{{\"s\":\"{}\",\"d\":\"{}\",\"br\":[],\"ba\":[]}},\"di\":\"{}\"}}",
        ksn.subject,
        ksn.sn_hex,
        ksn.said,
        ksn.event_type,
        ksn.kt,
        format_json_str_array(ksn.keys),
        ksn.nt,
        format_json_str_array(ksn.next_keys),
        ksn.bt_hex,
        format_json_str_array(ksn.witnesses),
        format_json_str_array(ksn.config),
        ksn.est_sn_hex,
        ksn.est_said,
        ksn.delegator,
    );
    let route = format!("/ksn/{}", ksn.subject);
    build_signed_nontrans_reply_frame(witness_key, witness_aid.as_basic_prefix(), &route, &payload)
}

fn assert_ksn_cases_rejected(
    witness_key: &SoftwareKeyPair,
    witness_aid: &InfraNodeAid,
    est: &KelCoordinate,
    event_frame: &CesrFrame,
    cases: &[CustomKsn<'_>],
) -> TestOutcome {
    for case in cases {
        let bad_ksn = build_custom_ksn_reply(witness_key, witness_aid, case)?;
        assert!(matches!(
            WitnessKeyState::new(
                witness_aid.clone(),
                est.clone(),
                event_frame.clone(),
                Some(bad_ksn)
            ),
            Err(RpcWireError::MetadataFrameMismatch)
        ));
    }
    Ok(())
}

struct RotationFixture {
    frame: CesrFrame,
    said: EventSaid,
    verkey_qb64: String,
    next_digest_qb64: String,
}

fn build_rotation_frame_with_witnesses(
    fx: &TestControllerFixture,
    next_kp: &SoftwareKeyPair,
    w_keep: &InfraNodeAid,
    w_cut: &InfraNodeAid,
    w_add_a: &InfraNodeAid,
    w_add_b: &InfraNodeAid,
) -> Result<RotationFixture, Box<dyn std::error::Error>> {
    let next_vk = next_kp.current_verifying_key()?;
    let next_digest = Digest::from_matter(
        digest(DigestCode::Blake3_256, next_vk.to_qb64().as_bytes())?.into_static(),
    );
    let rot_event = RotationBuilder::new()
        .prefix(fx.aid.as_ref().clone())
        .prior_event_said(fx.inception_said.as_said().clone())
        .keys(vec![next_vk.clone()])
        .prior_witnesses(vec![
            w_keep.as_basic_prefix().clone(),
            w_cut.as_basic_prefix().clone(),
        ])
        .sn(1u128)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next_digest.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(vec![w_cut.as_basic_prefix().clone()])
        .witness_additions(vec![
            w_add_a.as_basic_prefix().clone(),
            w_add_b.as_basic_prefix().clone(),
        ])
        .witness_threshold(2)
        .build()?;
    let frame = sign_event_body_frame(next_kp, rot_event.as_bytes())?;
    let (rot_msg, _) = EventMessage::parse(frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let said = EventSaid::from_said(rot_msg.event().said().clone().into_static());
    Ok(RotationFixture {
        frame,
        said,
        verkey_qb64: next_vk.to_qb64(),
        next_digest_qb64: next_digest.as_matter().to_qb64(),
    })
}

#[test]
fn witness_ksn_validates_rotation_witness_deltas_and_delegator_rules() -> TestOutcome {
    let fx = build_controller_fixture(0xC1)?;
    let (w_key, w_aid) = build_witness_pair(0xC2)?;
    let (_, w_keep) = build_witness_pair(0xC3)?;
    let (_, w_cut) = build_witness_pair(0xC4)?;
    let (_, w_add_a) = build_witness_pair(0xC5)?;
    let (_, w_add_b) = build_witness_pair(0xC6)?;
    let next_kp = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0xC7,
    )?;
    let rot =
        build_rotation_frame_with_witnesses(&fx, &next_kp, &w_keep, &w_cut, &w_add_a, &w_add_b)?;
    let rot_est = KelCoordinate {
        sn: 1,
        said: rot.said.clone(),
    };
    let (aid_str, said_str, del_str) = (fx.aid.to_qb64(), rot.said.to_qb64(), w_keep.to_qb64());
    let (keys, next_keys) = (vec![rot.verkey_qb64], vec![rot.next_digest_qb64]);
    let valid_wits = vec![w_keep.to_qb64(), w_add_a.to_qb64(), w_add_b.to_qb64()];
    let swapped_wits = vec![w_keep.to_qb64(), w_add_b.to_qb64(), w_add_a.to_qb64()];
    let missing_add = vec![w_keep.to_qb64(), w_add_a.to_qb64()];
    let retained_cut = vec![
        w_cut.to_qb64(),
        w_keep.to_qb64(),
        w_add_a.to_qb64(),
        w_add_b.to_qb64(),
    ];
    let base = CustomKsn {
        subject: &aid_str,
        sn_hex: "1",
        said: &said_str,
        event_type: "rot",
        kt: "1",
        keys: &keys,
        nt: "1",
        next_keys: &next_keys,
        bt_hex: "2",
        witnesses: &valid_wits,
        config: &[],
        est_sn_hex: "1",
        est_said: &said_str,
        delegator: "",
    };

    let valid_ksn = build_custom_ksn_reply(&w_key, &w_aid, &base)?;
    let state = WitnessKeyState::new(
        w_aid.clone(),
        rot_est.clone(),
        rot.frame.clone(),
        Some(valid_ksn),
    )?;
    assert_eq!(state.latest_sn(), 1);
    assert_ksn_cases_rejected(
        &w_key,
        &w_aid,
        &rot_est,
        &rot.frame,
        &[
            CustomKsn {
                bt_hex: "1",
                ..base
            },
            CustomKsn {
                witnesses: &swapped_wits,
                ..base
            },
            CustomKsn {
                witnesses: &missing_add,
                ..base
            },
            CustomKsn {
                witnesses: &retained_cut,
                ..base
            },
            CustomKsn {
                delegator: &del_str,
                ..base
            },
        ],
    )
}

#[test]
fn witness_ksn_validates_dip_delegator_rules() -> TestOutcome {
    let delegator = build_controller_fixture(0xC8)?;
    let other_del = build_controller_fixture(0xC9)?;
    let (w_key, w_aid) = build_witness_pair(0xCA)?;
    let (_, w_one) = build_witness_pair(0xCB)?;
    let kp0 = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0xCD,
    )?;
    let vk0 = kp0.current_verifying_key()?;
    let d1 = Digest::from_matter(
        digest(DigestCode::Blake3_256, vk0.to_qb64().as_bytes())?.into_static(),
    );

    let dip_event = DelegatedInceptionBuilder::new(delegator.aid.as_ref().clone())
        .keys(vec![vk0.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w_one.as_basic_prefix().clone()])
        .witness_threshold(1)
        .build()?;
    let dip_frame = sign_event_body_frame(&kp0, dip_event.as_bytes())?;
    let (dip_msg, _) = EventMessage::parse(dip_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let dip_prefix = PrincipalAid::try_from(dip_msg.event().prefix().clone().into_static())?;
    let dip_digest = EventSaid::from_said(dip_msg.event().said().clone().into_static());
    let dip_est = KelCoordinate {
        sn: 0,
        said: dip_digest.clone(),
    };
    let dip_prefix_str = dip_prefix.to_qb64();
    let dip_digest_str = dip_digest.to_qb64();
    let del_str = delegator.aid.to_qb64();
    let other_del_str = other_del.aid.to_qb64();
    let keys0 = vec![vk0.to_qb64()];
    let next0 = vec![d1.as_matter().to_qb64()];
    let wits0 = vec![w_one.to_qb64()];
    let dip_base = CustomKsn {
        subject: &dip_prefix_str,
        sn_hex: "0",
        said: &dip_digest_str,
        event_type: "dip",
        kt: "1",
        keys: &keys0,
        nt: "1",
        next_keys: &next0,
        bt_hex: "1",
        witnesses: &wits0,
        config: &[],
        est_sn_hex: "0",
        est_said: &dip_digest_str,
        delegator: &del_str,
    };

    let valid_dip_ksn = build_custom_ksn_reply(&w_key, &w_aid, &dip_base)?;
    assert!(
        WitnessKeyState::new(
            w_aid.clone(),
            dip_est.clone(),
            dip_frame.clone(),
            Some(valid_dip_ksn)
        )
        .is_ok()
    );
    for bad_di in ["", other_del_str.as_str(), dip_prefix_str.as_str()] {
        let bad_ksn = build_custom_ksn_reply(
            &w_key,
            &w_aid,
            &CustomKsn {
                delegator: bad_di,
                ..dip_base
            },
        )?;
        assert!(matches!(
            WitnessKeyState::new(
                w_aid.clone(),
                dip_est.clone(),
                dip_frame.clone(),
                Some(bad_ksn)
            ),
            Err(RpcWireError::MetadataFrameMismatch)
        ));
    }
    Ok(())
}

struct DelegatedRotationFixture {
    prefix: PrincipalAid,
    frame: CesrFrame,
    digest: EventSaid,
    verkey_qb64: String,
    next_digest_qb64: String,
}

fn build_delegated_inception_and_rotation(
    delegator: &PrincipalAid,
    w_one: &InfraNodeAid,
    w_two: &InfraNodeAid,
) -> Result<DelegatedRotationFixture, Box<dyn std::error::Error>> {
    let kp0 = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0xCD,
    )?;
    let kp1 = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0xCE,
    )?;
    let vk0 = kp0.current_verifying_key()?;
    let vk1 = kp1.current_verifying_key()?;
    let d1 = Digest::from_matter(
        digest(DigestCode::Blake3_256, vk1.to_qb64().as_bytes())?.into_static(),
    );
    let dip_event = DelegatedInceptionBuilder::new(delegator.as_ref().clone())
        .keys(vec![vk0])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witnesses(vec![w_one.as_basic_prefix().clone()])
        .witness_threshold(1)
        .build()?;
    let dip_frame = sign_event_body_frame(&kp0, dip_event.as_bytes())?;
    let (dip_msg, _) = EventMessage::parse(dip_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let prefix = PrincipalAid::try_from(dip_msg.event().prefix().clone().into_static())?;
    let dip_digest = EventSaid::from_said(dip_msg.event().said().clone().into_static());
    let drt_event = DelegatedRotationBuilder::new()
        .prefix(prefix.as_ref().clone())
        .prior_event_said(dip_digest.as_said().clone())
        .keys(vec![vk1.clone()])
        .prior_witnesses(vec![w_one.as_basic_prefix().clone()])
        .sn(1u128)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![d1.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(vec![w_one.as_basic_prefix().clone()])
        .witness_additions(vec![w_two.as_basic_prefix().clone()])
        .witness_threshold(1)
        .build()?;
    let frame = sign_event_body_frame(&kp1, drt_event.as_bytes())?;
    let (drt_msg, _) = EventMessage::parse(frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let drt_digest = EventSaid::from_said(drt_msg.event().said().clone().into_static());
    Ok(DelegatedRotationFixture {
        prefix,
        frame,
        digest: drt_digest,
        verkey_qb64: vk1.to_qb64(),
        next_digest_qb64: d1.as_matter().to_qb64(),
    })
}

#[test]
fn witness_ksn_validates_drt_delegator_and_witness_rules() -> TestOutcome {
    let delegator = build_controller_fixture(0xC8)?;
    let (w_key, w_aid) = build_witness_pair(0xCA)?;
    let (_, w_one) = build_witness_pair(0xCB)?;
    let (_, w_two) = build_witness_pair(0xCC)?;
    let drt = build_delegated_inception_and_rotation(&delegator.aid, &w_one, &w_two)?;
    let drt_est = KelCoordinate {
        sn: 1,
        said: drt.digest.clone(),
    };
    let (dip_prefix_str, drt_digest_str, del_str) = (
        drt.prefix.to_qb64(),
        drt.digest.to_qb64(),
        delegator.aid.to_qb64(),
    );
    let (keys1, next0) = (vec![drt.verkey_qb64], vec![drt.next_digest_qb64]);
    let wits1 = vec![w_two.to_qb64()];
    let retained_wits = vec![w_one.to_qb64(), w_two.to_qb64()];
    let drt_base = CustomKsn {
        subject: &dip_prefix_str,
        sn_hex: "1",
        said: &drt_digest_str,
        event_type: "drt",
        kt: "1",
        keys: &keys1,
        nt: "1",
        next_keys: &next0,
        bt_hex: "1",
        witnesses: &wits1,
        config: &[],
        est_sn_hex: "1",
        est_said: &drt_digest_str,
        delegator: &del_str,
    };

    let valid_drt_ksn = build_custom_ksn_reply(&w_key, &w_aid, &drt_base)?;
    assert!(
        WitnessKeyState::new(
            w_aid.clone(),
            drt_est.clone(),
            drt.frame.clone(),
            Some(valid_drt_ksn)
        )
        .is_ok()
    );
    assert_ksn_cases_rejected(
        &w_key,
        &w_aid,
        &drt_est,
        &drt.frame,
        &[
            CustomKsn {
                delegator: "",
                ..drt_base
            },
            CustomKsn {
                delegator: &dip_prefix_str,
                ..drt_base
            },
            CustomKsn {
                witnesses: &retained_wits,
                ..drt_base
            },
        ],
    )
}

#[test]
fn witness_ksn_rejects_malformed_ixn_well_formedness() -> TestOutcome {
    let fx = build_controller_fixture(0xCF)?;
    let (w_key, w_aid) = build_witness_pair(0xCA)?;
    let (_, w_one) = build_witness_pair(0xCB)?;
    let kp0 = make_keypair(
        KeyAlgorithm::Ed25519,
        KeyTransferability::Transferable,
        0xCD,
    )?;
    let vk0 = kp0.current_verifying_key()?;
    let d1 = Digest::from_matter(
        digest(DigestCode::Blake3_256, vk0.to_qb64().as_bytes())?.into_static(),
    );
    let fx_est = KelCoordinate {
        sn: 0,
        said: fx.inception_said.clone(),
    };
    let fx_aid_str = fx.aid.to_qb64();
    let fx_ixn_said = fx.ixn_said.to_qb64();
    let fx_est_said = fx.inception_said.to_qb64();
    let keys0 = vec![vk0.to_qb64()];
    let next0 = vec![d1.as_matter().to_qb64()];
    let wits0 = vec![w_one.to_qb64()];
    let eo = vec!["EO".to_owned()];
    let dup_wits = vec![w_one.to_qb64(), w_one.to_qb64()];
    let trans_wits = vec![vk0.to_qb64()];
    let base = CustomKsn {
        subject: &fx_aid_str,
        sn_hex: "1",
        said: &fx_ixn_said,
        event_type: "ixn",
        kt: "1",
        keys: &keys0,
        nt: "1",
        next_keys: &next0,
        bt_hex: "0",
        witnesses: &[],
        config: &[],
        est_sn_hex: "0",
        est_said: &fx_est_said,
        delegator: "",
    };

    let ixn_bad = [
        CustomKsn {
            config: &eo,
            ..base
        },
        CustomKsn { kt: "0", ..base },
        CustomKsn { kt: "2", ..base },
        CustomKsn {
            next_keys: &[],
            ..base
        },
        CustomKsn {
            bt_hex: "1",
            witnesses: &dup_wits,
            ..base
        },
        CustomKsn {
            bt_hex: "1",
            witnesses: &trans_wits,
            ..base
        },
        CustomKsn {
            delegator: &fx_aid_str,
            ..base
        },
    ];
    for case in ixn_bad {
        let bad_ksn = build_custom_ksn_reply(&w_key, &w_aid, &case)?;
        assert!(matches!(
            WitnessKeyState::new(
                w_aid.clone(),
                fx_est.clone(),
                fx.ixn_frame.clone(),
                Some(bad_ksn)
            ),
            Err(RpcWireError::MetadataFrameMismatch)
        ));
    }
    for bad_bt in ["0", "2"] {
        let bad_ksn = build_custom_ksn_reply(
            &w_key,
            &w_aid,
            &CustomKsn {
                bt_hex: bad_bt,
                witnesses: &wits0,
                ..base
            },
        )?;
        assert!(matches!(
            WitnessKeyState::new(
                w_aid.clone(),
                fx_est.clone(),
                fx.ixn_frame.clone(),
                Some(bad_ksn)
            ),
            Err(RpcWireError::DiscoveryClaimParse { .. })
        ));
    }
    Ok(())
}

#[test]
fn witness_sn_domain_and_kel_prior_chaining_fail_closed() -> TestOutcome {
    let fx = build_controller_fixture(0xD1)?;
    let (_, w_aid) = build_witness_pair(0xD2)?;
    let (icp_msg, _) = EventMessage::parse(fx.inception_frame.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let KeriEvent::Inception(icp) = icp_msg.event() else {
        return Err("expected inception".into());
    };
    let vk = icp.keys()[0].to_qb64();
    let nxt = icp.next_keys()[0].to_qb64();
    let aid_str = fx.aid.to_qb64();
    let icp_said_str = fx.inception_said.to_qb64();

    let bad_icp_sn1 = build_said_stamped_event_frame(
        &fx.custody,
        "icp",
        &format!(
            "\"i\":\"############################################\",\"s\":\"1\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"b\":[],\"c\":[],\"a\":[]"
        ),
    )?;
    assert!(matches!(
        WitnessSubmitRequest::new(bad_icp_sn1.clone()),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    let (bad_icp_msg, _) = EventMessage::parse(bad_icp_sn1.as_bytes(), DEFAULT_MESSAGE_LIMITS)?;
    let bad_icp_said = EventSaid::from_said(bad_icp_msg.event().said().clone().into_static());
    assert!(matches!(
        WitnessKeyState::new(
            w_aid.clone(),
            KelCoordinate {
                sn: 1,
                said: bad_icp_said,
            },
            bad_icp_sn1.clone(),
            None
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    assert!(matches!(
        WitnessKelRecord::new(1, bad_icp_sn1, vec![]),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let bad_rot_sn0 = build_said_stamped_event_frame(
        &fx.custody,
        "rot",
        &format!(
            "\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"{icp_said_str}\",\"kt\":\"1\",\"k\":[\"{vk}\"],\"nt\":\"1\",\"n\":[\"{nxt}\"],\"bt\":\"0\",\"br\":[],\"ba\":[],\"a\":[]"
        ),
    )?;
    assert!(matches!(
        WitnessSubmitRequest::new(bad_rot_sn0.clone()),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    assert!(matches!(
        WitnessKelRecord::new(0, bad_rot_sn0, vec![]),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let bad_ixn_sn0 = build_said_stamped_event_frame(
        &fx.custody,
        "ixn",
        &format!("\"i\":\"{aid_str}\",\"s\":\"0\",\"p\":\"{icp_said_str}\",\"a\":[]"),
    )?;
    assert!(matches!(
        WitnessSubmitRequest::new(bad_ixn_sn0),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let forked_ixn = InteractionBuilder::new()
        .prefix(fx.aid.as_ref().clone())
        .prior_event_said(fx.ixn_said.as_said().clone())
        .sn(1u128)
        .build()?;
    let forked_frame = sign_event_body_frame(&fx.custody, forked_ixn.as_bytes())?;
    let rec0 = WitnessKelRecord::new(0, fx.inception_frame.clone(), vec![])?;
    let forked_rec1 = WitnessKelRecord::new(1, forked_frame, vec![])?;
    assert!(matches!(
        WitnessKelPage::new(
            w_aid,
            fx.aid,
            vec![rec0, forked_rec1],
            KelPageCursor::Complete
        ),
        Err(RpcWireError::MetadataFrameMismatch)
    ));
    Ok(())
}

#[test]
fn receipt_overflow_and_conflicting_claim_seals_fail_closed() -> TestOutcome {
    let fx = build_controller_fixture(0xD3)?;
    let (w_key, w_aid) = build_witness_pair(0xD8)?;
    let aid_str = fx.aid.to_qb64();
    let icp_said_str = fx.inception_said.to_qb64();

    let overflow_sn = Number::new(u128::from(u64::MAX) + 1);
    let overflow_rct_body = Receipt::new(
        fx.aid.as_ref().clone(),
        overflow_sn,
        fx.inception_said.as_said().clone(),
    )
    .serialize()?;
    let cigar = w_key.sign_unindexed(overflow_rct_body.as_bytes())?;
    let mut overflow_rct = overflow_rct_body.as_bytes().to_vec();
    overflow_rct.extend_from_slice(b"-CAB");
    overflow_rct.extend_from_slice(w_aid.to_qb64().as_bytes());
    overflow_rct.extend_from_slice(cigar.to_qb64().as_bytes());
    let overflow_frame = ReceiptFrame::from_single_receipt_default(overflow_rct)?;
    assert!(matches!(
        WitnessReceiptResponse::new(w_aid, overflow_frame),
        Err(RpcWireError::InvalidSequenceNumber)
    ));

    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let attrs = format!("{{\"i\":\"{aid_str}\",\"handle\":\"{}\"}}", handle.as_str());
    let body = RoutedBody::write_reply(
        "2026-12-20T15:00:00.000000+00:00",
        HANDLE_CLAIM_ROUTE,
        &attrs,
        DEFAULT_MESSAGE_LIMITS.json,
    )?;
    let sig = fx.custody.sign_indexed(&body, 0, None)?;
    let mut conflict_f = body.clone();
    conflict_f.extend_from_slice(b"-FAC");
    conflict_f.extend_from_slice(aid_str.as_bytes());
    conflict_f.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAA");
    conflict_f.extend_from_slice(icp_said_str.as_bytes());
    conflict_f.extend_from_slice(b"-AAB");
    conflict_f.extend_from_slice(sig.to_qb64().as_bytes());
    conflict_f.extend_from_slice(aid_str.as_bytes());
    conflict_f.extend_from_slice(b"0AAAAAAAAAAAAAAAAAAAAAAB");
    conflict_f.extend_from_slice(fx.ixn_said.to_qb64().as_bytes());
    conflict_f.extend_from_slice(b"-AAB");
    conflict_f.extend_from_slice(sig.to_qb64().as_bytes());
    let conflict_reply = ReplyFrame::from_single_reply_default(conflict_f)?;
    assert!(matches!(
        HandleClaimRequest::new(handle.clone(), fx.aid.clone(), conflict_reply),
        Err(RpcWireError::MetadataFrameMismatch)
    ));

    let mut overflow_f = body;
    overflow_f.extend_from_slice(b"-FAB");
    overflow_f.extend_from_slice(aid_str.as_bytes());
    overflow_f.extend_from_slice(b"0AAAAAAAAAAABAAAAAAAAAAA");
    overflow_f.extend_from_slice(icp_said_str.as_bytes());
    overflow_f.extend_from_slice(b"-AAB");
    overflow_f.extend_from_slice(sig.to_qb64().as_bytes());
    let overflow_reply = ReplyFrame::from_single_reply_default(overflow_f)?;
    assert!(matches!(
        HandleClaimRequest::new(handle, fx.aid, overflow_reply),
        Err(RpcWireError::InvalidSequenceNumber)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_two_hop_forwarding_propagates_caller_context_forwarding() -> TestOutcome {
    let (router_key, router_infra) = build_witness_pair(0xD4)?;
    let (host_key, host_infra) = build_witness_pair(0xD5)?;
    let (host_key_witness, _) = build_witness_pair(0xD5)?;
    let (host_key_grant, _) = build_witness_pair(0xD5)?;
    let (client_key, client_infra) = build_witness_pair(0xD6)?;
    let router_aid = router_infra.as_node_aid().clone();
    let host_aid = host_infra.as_node_aid().clone();
    let client_principal = PrincipalAid::from(client_infra.as_node_aid().clone());
    let fx = build_controller_fixture(0xD7)?;

    let mut trusted = BTreeSet::new();
    trusted.insert(router_infra.clone());
    trusted.insert(host_infra.clone());
    trusted.insert(client_infra);

    let dir = Arc::new(VerifiedKelDirectory::new(
        Verifier::new(VerificationPolicy::standard()),
        trusted.clone(),
        VerificationEpoch(1),
        AuthorityTime(10),
    ));
    let _ = dir.register_kel(&fx.kel_stream)?;
    let mtls = build_loopback_mtls_material(0x49)?;
    let port = free_loopback_port()?;
    let make_config = |network: Network| -> Result<SeloMeshConfig, Box<dyn std::error::Error>> {
        Ok(SeloMeshConfig {
            deployment: name("selo-fwd-test")?,
            tenant: name("selo-tenant")?,
            network,
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nonzero")?,
            proof_ttl_ticks: PROOF_TTL,
            wire_limits: SELO_RPC_WIRE_LIMITS,
        })
    };

    let router_identity = SeloMeshIdentity::bootstrap_infra(
        router_key,
        Arc::clone(&dir),
        Arc::new(StaticDelegationSource::empty()),
        AllowAllAuthority,
        make_config(loopback_peer_network(&mtls, port))?,
        &trusted,
    )?;
    let router_app = App::new()
        .identity(router_identity)
        .enable_forwarding()
        .start()
        .await?;

    let server_identity = SeloMeshIdentity::bootstrap_infra(
        host_key,
        Arc::clone(&dir),
        Arc::new(StaticDelegationSource::empty()),
        AllowAllAuthority,
        make_config(loopback_client_network(&mtls, port))?,
        &trusted,
    )?;
    let witness_port = Arc::new(InMemoryWitnessPort::new(
        host_key_witness,
        host_infra.clone(),
    ));
    let server_app = App::new()
        .identity(server_identity)
        .actor(WitnessRpc::new(Arc::clone(&witness_port) as Arc<dyn WitnessPort>).expose())
        .start()
        .await?;

    let client_identity = SeloMeshIdentity::bootstrap_infra(
        client_key,
        dir,
        Arc::new(HostGrantSource {
            host_key: host_key_grant,
        }),
        AllowAllAuthority,
        make_config(loopback_client_network(&mtls, port))?,
        &trusted,
    )?;
    let client_app = App::new().identity(client_identity).start().await?;

    let witness_client = client_app
        .selo_witness(host_aid)
        .via(router_aid.clone())
        .with_timeout(Duration::from_secs(5));
    let out = witness_client
        .submit_event(WitnessSubmitRequest::new(fx.inception_frame)?)
        .await?;
    assert!(matches!(out, WitnessSubmitOutcome::Receipted(_)));

    let contexts = witness_port.seen_contexts();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].caller.principal, client_principal);
    let forwarding = contexts[0]
        .forwarding
        .as_ref()
        .ok_or("expected two-hop forwarding provenance")?;
    assert_eq!(forwarding.hops().len(), 1);
    assert_eq!(forwarding.hops()[0].gateway, router_aid);

    client_app.shutdown().await?;
    server_app.shutdown().await?;
    router_app.shutdown().await?;
    Ok(())
}
