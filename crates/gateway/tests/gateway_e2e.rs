//! End-to-end security, cryptography, and live mTLS Zenoh verification for `selo-gateway`:
//! - H1: Authenticated `/oauth/authorize` (OS-CSPRNG challenge + KERI threshold signature +
//!   registered `client_id` / `redirect_uri`) + unauthenticated impersonation defect inversion;
//! - H2: `DPoP`-bound RFC 8693 delegated Token Exchange + unrelated-key defect inversion;
//! - H3: OS-CSPRNG non-repeating nonces across fresh actor restarts;
//! - H4: Live witness-resolved KELs rejecting stale `presented_tip_said` & rotated-out keys;
//! - H5: Multi-sig `2-of-2` threshold verification rejecting `1-of-2` signatures;
//! - H6: Offline Blindable TEL verifier binding `tel_event_json` to sealed SAID (swap attack fails);
//! - H7: Anchor-before-store & strictly monotonic TEL chains rejecting `sn=2 -> sn=1` rollbacks;
//! - M8: Hardware-backed `P-256` (`ES256`) `DPoP` + `ECDSA256r1` KERI verification;
//! - L5/L6: Normalized `iss`, `aud`/`jti`/`client_id` JWT claims, `Content-Type` & duplicate
//!   `CESR-ATTACHMENT` rejection.

#[allow(
    dead_code,
    reason = "reuses shared mTLS loopback mesh fixture across node, push, and gateway tests"
)]
#[path = "../../node/tests/mesh_support/mod.rs"]
mod mesh_support;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::num::NonZeroUsize;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::actors::external::{Outcome, Service};
use bombay::http::axum::body::{Body, to_bytes};
use bombay::http::types::{Method, Request, StatusCode, header};
use bombay::prelude::App;
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode, NoncerCode, SignatureCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number};
use cesr::crypto::{digest, verify as verify_cesr_sig};
use cesr_stream::encode::EncodeCount as _;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use keri_codec::{
    BlidCommitment as _, Deserialize as _, InceptionBuilder, JsonLimits, Serialize as _,
};
use keri_events::{
    BlidAttributeBlock, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate,
    Identifier, RegistryUpdateHeader, Said, Seal, SigningThreshold, TransactionDisclosure,
    TransactionState,
};
use mesh_support::{
    CALL_TIMEOUT, CONTROLLER_SEED, Fallible, GATEWAY_SEED, HUB_SEED, LoopbackDeployment,
    MeshPlacement, PHONE_SEED, TestOutcome, WITNESS_2_SEED, WITNESS_3_SEED, custody, infra_aid,
    infra_key, infra_node,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use selo_actors::{
    MailboxOwnerRefusal, RegistrarIngress, ResolveDeviceController, SoftwareWitnessSigner,
    StoreFault, WitnessAdmissionPolicy, WitnessIngress,
};
use selo_bombay::{DEVICE_DIRECTORY_ROLE, DeviceDirectoryPublication};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, InceptionConfig, KeyAlgorithm,
    KeyTransferability, SecretSeed, Signer, SoftwareCustody, SoftwareKeyPair, delegate_incept,
    incept, interact,
};
use selo_gateway::{
    AnchoredTelStatusProof, AuthorizationCodeIssue, CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE,
    DEFAULT_MAX_BODY_BYTES, GatewayRouterState, GatewayTokenSigner, JwkDocument, OAuthLedgerActor,
    OpenIdConfiguration, PkceVerifier, RegisteredClient, TOKEN_EXCHANGE_GRANT_TYPE,
    TelRegistryActor, TelSubmission, TokenResponse, VpChallenge, VpSubmission,
    VpVerificationReceipt, WitnessPoolClient, authorize_challenge_transcript, build_gateway_router,
    token_exchange_transcript, verify_anchored_tel_timeliness, verify_dpop_proof,
    verify_keri_threshold_signatures, vp_challenge_transcript,
};
use selo_node::{HubNodeConfig, RoutingMode, start_meshed_hub};
use selo_verify::{VerificationPolicy, Verifier};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::timeout;
use tower_service::Service as _;

async fn within<Work: Future>(work: Work) -> Fallible<Work::Output> {
    Ok(timeout(CALL_TIMEOUT, work).await?)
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

fn gateway_signer(seed_byte: u8) -> Fallible<GatewayTokenSigner> {
    let mut seed = [seed_byte; 32];
    let key = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?;
    // L5: trailing slash is normalized once at construction.
    Ok(GatewayTokenSigner::new("https://gw.selo.test/", key)?)
}

fn mint_eddsa_dpop_proof(
    device_key: &SoftwareKeyPair,
    method: &str,
    uri: &str,
    jti: &str,
) -> Fallible<(String, String)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let vk = device_key.current_verifying_key()?;
    let x = URL_SAFE_NO_PAD.encode(vk.as_matter().raw());
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let jkt = URL_SAFE_NO_PAD.encode(digest(DigestCode::SHA2_256, canonical.as_bytes())?.raw());
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": { "kty": "OKP", "crv": "Ed25519", "x": x }
    });
    let payload = json!({
        "jti": jti,
        "htm": method,
        "htu": uri,
        "iat": now
    });
    let head_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let body_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let signing_input = format!("{head_b64}.{body_b64}");
    let sig = device_key.sign_unindexed(signing_input.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.raw());
    Ok((format!("{signing_input}.{sig_b64}"), jkt))
}

fn mint_es256_dpop_proof(
    signing_key: &P256SigningKey,
    method: &str,
    uri: &str,
    jti: &str,
) -> Fallible<(String, String)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let encoded_point = signing_key.verifying_key().to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(encoded_point.x().ok_or("missing P-256 x")?);
    let y = URL_SAFE_NO_PAD.encode(encoded_point.y().ok_or("missing P-256 y")?);
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let jkt = URL_SAFE_NO_PAD.encode(digest(DigestCode::SHA2_256, canonical.as_bytes())?.raw());
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": { "kty": "EC", "crv": "P-256", "x": x, "y": y }
    });
    let payload = json!({
        "jti": jti,
        "htm": method,
        "htu": uri,
        "iat": now
    });
    let head_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let body_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let signing_input = format!("{head_b64}.{body_b64}");
    let sig: P256Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok((format!("{signing_input}.{sig_b64}"), jkt))
}

fn verify_jwt_against_jwks(jwt: &str, jwks: &JwkDocument) -> Fallible<Value> {
    let mut parts = jwt.split('.');
    let (Some(head_b64), Some(body_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed JWT".into());
    };
    let jwk = jwks.keys.first().ok_or("empty JWKS")?;
    let pk_raw = URL_SAFE_NO_PAD.decode(jwk.x.as_bytes())?;
    let sig_raw = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes())?;
    let verfer = MatterBuilder::new()
        .with_code(VerKeyCode::Ed25519)
        .with_raw(pk_raw)?
        .build()?;
    let sig = MatterBuilder::new()
        .with_code(SignatureCode::Ed25519Sig)
        .with_raw(sig_raw)?
        .build()?;
    let signing_input = format!("{head_b64}.{body_b64}");
    verify_cesr_sig(&verfer, signing_input.as_bytes(), &sig)?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body_b64.as_bytes())?)?;
    Ok(claims)
}

fn signed_device_role_publication(
    controller: &ControllerAid,
    establishment_sn: u16,
    establishment_said: &EventSaid,
    controller_custody: &SoftwareCustody,
    route: &str,
    device: &DeviceNodeAid,
    second: u8,
) -> Fallible<DeviceDirectoryPublication> {
    let payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        controller.to_qb64(),
        DEVICE_DIRECTORY_ROLE,
        device.to_qb64(),
    );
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
    let body = render(size, &said).into_bytes();
    let signature = controller_custody.sign_indexed(&body, 0, None)?;
    let sequence = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(u128::from(establishment_sn).to_be_bytes().to_vec())?
        .build()?;
    let group = TransIdxSigGroups::from_groups(&[(
        MatterBuilder::new().from_qualified_base64(controller.to_qb64().as_bytes())?,
        MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
        establishment_said.as_said().as_matter().clone(),
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
    )])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body;
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(DeviceDirectoryPublication {
        controller: controller.clone(),
        root_signed_reply: CesrFrame::new(Bytes::from(wire))?,
    })
}

async fn send_router(
    router: &bombay::http::Router,
    req: Request<Body>,
) -> Fallible<(StatusCode, bombay::http::types::HeaderMap, Vec<u8>)> {
    let mut svc = router.clone();
    let resp = svc.call(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await?.to_vec();
    Ok((status, headers, bytes))
}

fn json_post(uri: &str, body: &Value, dpop: Option<&str>) -> Fallible<Request<Body>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(proof) = dpop {
        builder = builder.header("dpop", proof);
    }
    Ok(builder.body(Body::from(serde_json::to_vec(body)?))?)
}

async fn request_challenge(router: &bombay::http::Router, audience: &str) -> Fallible<VpChallenge> {
    let (status, _, body) = send_router(
        router,
        json_post("/vp/challenge", &json!({ "audience": audience }), None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_slice(&body)?)
}

fn build_bup(
    registry: Said<'static>,
    prior: Said<'static>,
    sn: u128,
    cred_label: &[u8],
    state: &'static str,
    nonce_byte: u8,
) -> Fallible<(BlindableTelEvent<'static>, String, Said<'static>)> {
    let placeholder = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0u8; 32])?
            .build()?,
    );
    let cred_said = Said::from_matter(digest(DigestCode::Blake3_256, cred_label)?);
    let attr_nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(vec![nonce_byte; 32])?
        .build()?;
    let block = BlidAttributeBlock {
        uuid: attr_nonce,
        disclosure: TransactionDisclosure {
            acdc: Some(cred_said),
            state: Some(TransactionState::new(Cow::Borrowed(state))?),
        },
        binding: None,
    };
    let blid = block.blid(DigestCode::Blake3_256)?;
    let raw = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
        RegistryUpdateHeader {
            said: placeholder,
            registry,
            sn: Number::new(sn),
            prior,
            datetime: Cow::Borrowed("2026-10-01T00:00:01.000000+00:00"),
        },
        blid.clone(),
    )?);
    let bytes = raw.serialize()?;
    let parsed = BlindableTelEvent::deserialize(bytes.as_bytes(), JsonLimits::new(1024, 32))?;
    let json_text = String::from_utf8(bytes.as_bytes().to_vec())?;
    Ok((parsed, json_text, blid))
}

#[test]
fn dpop_rejects_off_curve_es256_y_and_crit_header_and_transcripts_are_domain_separated()
-> TestOutcome {
    let p256_key = P256SigningKey::from_slice(&[0x42_u8; 32])?;
    let token_uri = "https://gw.selo.test/oauth/token";
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    // Fake `y` with same parity MUST be rejected by full P-256 curve point validation!
    let encoded_pt = p256_key.verifying_key().to_encoded_point(false);
    let x_b64 = URL_SAFE_NO_PAD.encode(encoded_pt.x().ok_or("missing x")?);
    let mut fake_y = encoded_pt.y().ok_or("missing y")?.to_vec();
    fake_y[0] ^= 0xFF;
    let fake_y_b64 = URL_SAFE_NO_PAD.encode(&fake_y);
    let fake_header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": { "kty": "EC", "crv": "P-256", "x": x_b64, "y": fake_y_b64 }
    });
    let fake_payload = json!({ "jti": "fake-y", "htm": "POST", "htu": token_uri, "iat": now });
    let fake_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fake_header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fake_payload)?),
    );
    let fake_sig: P256Signature = p256_key.sign(fake_input.as_bytes());
    let fake_jwt = format!(
        "{fake_input}.{}",
        URL_SAFE_NO_PAD.encode(fake_sig.to_bytes())
    );
    assert!(verify_dpop_proof(&fake_jwt, "POST", token_uri, now).is_err());

    // Unknown `crit` header in DPoP JWS MUST be rejected!
    let crit_header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "crit": ["exp"],
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": x_b64,
            "y": URL_SAFE_NO_PAD.encode(encoded_pt.y().ok_or("missing y")?)
        }
    });
    let crit_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&crit_header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fake_payload)?),
    );
    let crit_sig: P256Signature = p256_key.sign(crit_input.as_bytes());
    let crit_jwt = format!(
        "{crit_input}.{}",
        URL_SAFE_NO_PAD.encode(crit_sig.to_bytes())
    );
    assert!(verify_dpop_proof(&crit_jwt, "POST", token_uri, now).is_err());

    // M-A: Domain-separated length-prefixed transcripts NEVER collide across flows even with colons!
    let vp_tr = vp_challenge_transcript("n1", "a:b:c:d", "E_SUB");
    let auth_tr = authorize_challenge_transcript("n1", "a", "b", "c", "d", "E_SUB");
    let exch_tr = token_exchange_transcript("n1", "a", "b", "c", "d", "E_SUB");
    assert_ne!(vp_tr, auth_tr);
    assert_ne!(vp_tr, exch_tr);
    assert_ne!(auth_tr, exch_tr);
    Ok(())
}

#[test]
fn hardware_p256_es256_dpop_and_multisig_threshold_and_csprng_nonces_hold() -> TestOutcome {
    // M8: Verify ES256 (EC P-256) DPoP proof & RFC 7638 EC thumbprint!
    let p256_key = P256SigningKey::from_slice(&[0x42_u8; 32])?;
    let token_uri = "https://gw.selo.test/oauth/token";
    let (es256_jwt, expected_jkt) = mint_es256_dpop_proof(&p256_key, "POST", token_uri, "es256-1")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let claims = verify_dpop_proof(&es256_jwt, "POST", token_uri, now)?;
    assert_eq!(claims.jkt, expected_jkt);

    // M8: Hardware P-256 KERI key (ECDSA256r1) verifies through verify_keri_threshold_signatures!
    let mut p256_seed = [0x51_u8; 32];
    let p256_custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Secp256r1,
        SecretSeed::from_bytes(&mut p256_seed)?,
    )?;
    let p256_incepted = incept(
        &p256_custody,
        &InceptionConfig::from_custody(&p256_custody)?,
    )?;
    let hardware_kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(p256_incepted.inception_frame.as_bytes())?;
    let msg = b"hardware-p256-challenge-transcript";
    let p256_sig = p256_custody.sign_indexed(msg, 0, None)?;
    verify_keri_threshold_signatures(&hardware_kel, msg, &[p256_sig.to_qb64()])?;

    // H5: 2-of-2 multi-sig AID rejects 1-of-2 signature and accepts 2-of-2 indexed signatures!
    let mut seed0 = [0x81_u8; 32];
    let mut seed1 = [0x82_u8; 32];
    let mut seed_next = [0x83_u8; 32];
    let kp0 =
        SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed0)?)?;
    let kp1 =
        SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed1)?)?;
    let kp_next = SoftwareKeyPair::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut seed_next)?,
    )?;
    let icp_ser = InceptionBuilder::new()
        .keys(vec![kp0.verifying_key(), kp1.verifying_key()])
        .threshold(SigningThreshold::Simple(2))
        .next_keys(vec![kp_next.pre_rotation_commitment()?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let icp_sig0 = kp0.sign_indexed(icp_ser.as_bytes(), 0, Some(0))?;
    let icp_sig1 = kp1.sign_indexed(icp_ser.as_bytes(), 1, Some(1))?;
    let sig_group = ControllerIdxSigs::from_indexed_signatures(&[icp_sig0, icp_sig1])?;
    let multi_frame = icp_ser.frame_v1(&sig_group, None)?;
    let multi_kel =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&multi_frame)?;
    let s0 = kp0.sign_indexed(msg, 0, None)?.to_qb64();
    let s1 = kp1.sign_indexed(msg, 1, None)?.to_qb64();
    // 1-of-2 MUST fail closed!
    assert!(verify_keri_threshold_signatures(&multi_kel, msg, std::slice::from_ref(&s0)).is_err());
    // 2-of-2 succeeds!
    verify_keri_threshold_signatures(&multi_kel, msg, &[s0, s1])?;

    // H3 + M-C: Stateless HMAC-SHA256 challenges never repeat across restarts AND allocate ZERO state!
    let signer = gateway_signer(0x62)?;
    let ledger_a = OAuthLedgerActor::new(signer.clone(), Vec::new());
    let ledger_b = OAuthLedgerActor::new(signer, Vec::new());
    let n1 = ledger_a.issue_challenge(String::from("https://rp.selo.test"))?;
    let n2 = ledger_b.issue_challenge(String::from("https://rp.selo.test"))?;
    assert_ne!(n1.nonce, n2.nonce);
    // 5,000 stateless challenge issuances NEVER hit capacity!
    for _ in 0..5_000 {
        let _ = ledger_a.issue_challenge(String::from("https://rp.selo.test"))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live mTLS gateway verification covering H1-H7, M5-M8, and L5-L6"
)]
async fn live_mtls_gateway_hardened_auth_tel_and_http_cesr() -> TestOutcome {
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

    let hub = Box::pin(within(start_meshed_hub(
        data_dir.path(),
        hub_cfg,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        StaticDeviceControllers {
            owners: BTreeMap::from([(phone.clone(), controller.clone())]),
        },
    )))
    .await??;

    let signer = gateway_signer(0x61)?;
    let clients = vec![RegisteredClient {
        client_id: String::from("selo-app"),
        redirect_uris: vec![String::from("https://app.selo.test/cb")],
    }];
    let gw_app = Box::pin(within(
        App::new()
            .identity(deployment.infra_mesh(GATEWAY_SEED, MeshPlacement::Connecting)?)
            .actor(OAuthLedgerActor::new(signer.clone(), clients))
            .actor(TelRegistryActor::default())
            .start(),
    ))
    .await??;

    let router = build_gateway_router(GatewayRouterState::new(
        gw_app.remote::<WitnessIngress>(hub_node.clone()),
        WitnessPoolClient::new(
            vec![gw_app.remote::<WitnessIngress>(hub_node.clone())],
            None,
        ),
        gw_app.remote::<RegistrarIngress>(hub_node),
        gw_app.actor::<OAuthLedgerActor, _>(),
        gw_app.actor::<TelRegistryActor, _>(),
        signer.clone(),
    ));

    // 1. OIDC Discovery verifies normalized issuer (L5), S256-only PKCE, EdDSA + ES256 DPoP (M8).
    let (status, _, body) = send_router(
        &router,
        Request::builder()
            .uri("/.well-known/openid-configuration")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let oidc: OpenIdConfiguration = serde_json::from_slice(&body)?;
    assert_eq!(oidc.issuer, "https://gw.selo.test");
    assert_eq!(oidc.code_challenge_methods_supported, vec!["S256"]);
    assert_eq!(
        oidc.dpop_signing_alg_values_supported,
        vec!["EdDSA", "ES256"]
    );

    let (status, _, body) = send_router(
        &router,
        Request::builder()
            .uri("/.well-known/jwks.json")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkDocument = serde_json::from_slice(&body)?;

    // 2. HTTP+CESR: wrong Content-Type -> 415; duplicate CESR-ATTACHMENT -> 400 (L6); valid split -> 200!
    let issuer_custody = custody(0x65)?;
    let mut issuer = incept(
        &issuer_custody,
        &InceptionConfig::from_custody(&issuer_custody)?,
    )?;
    let icp_bytes = issuer.inception_frame.as_bytes();
    let split_at = icp_bytes
        .iter()
        .position(|&byte| byte == b'-')
        .ok_or("expected CESR attachment marker `-`")?;
    let (icp_json_body, icp_cesr_attach) = icp_bytes.split_at(split_at);

    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(icp_json_body.to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .header(CESR_ATTACHMENT_HEADER, icp_cesr_attach)
            .header(CESR_ATTACHMENT_HEADER, icp_cesr_attach)
            .body(Body::from(icp_json_body.to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .header(CESR_ATTACHMENT_HEADER, icp_cesr_attach)
            .body(Body::from(icp_json_body.to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // 3. Blindable TEL (`rip` -> `bup` sn=1 "issued" -> `bup` sn=2 "revoked") via selo-verify
    //    `Seal::Event{i,s,d}` + H-B (rip required), H-C (superseded BLID -> 409), H6/H7 inversions!
    let placeholder = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0u8; 32])?
            .build()?,
    );
    let rip_nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(vec![0x11; 32])?
        .build()?;
    let rip_bytes = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        placeholder.clone(),
        rip_nonce,
        issuer.aid.as_identifier().clone(),
        Cow::Borrowed("2026-10-01T00:00:00.000000+00:00"),
    ))
    .serialize()?;
    let rip = BlindableTelEvent::deserialize(rip_bytes.as_bytes(), JsonLimits::new(1024, 32))?;
    let rip_json = String::from_utf8(rip_bytes.as_bytes().to_vec())?;
    let (bup1, bup1_json, bup1_blid) = build_bup(
        rip.said().clone(),
        rip.said().clone(),
        1,
        b"cred-42",
        "issued",
        0x22,
    )?;
    let (bup2, bup2_json, bup2_blid) = build_bup(
        rip.said().clone(),
        bup1.said().clone(),
        2,
        b"cred-42",
        "revoked",
        0x23,
    )?;

    // Anchor rip (sn=0), bup1 (sn=1), and bup2 (sn=2) via Seal::Event{i,s,d} at KEL sn=1, 2, 3!
    let issuer_kel_0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(issuer.inception_frame.as_bytes())?;
    let anchor_rip = interact(
        &mut issuer.controller,
        &issuer_custody,
        &issuer_kel_0,
        vec![Seal::Event {
            i: Identifier::SelfAddressing(rip.said().clone()),
            s: Number::new(0),
            d: rip.said().clone(),
        }],
    )?;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(anchor_rip.interaction_frame.as_bytes().to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let stream_01 = [
        issuer.inception_frame.as_bytes(),
        anchor_rip.interaction_frame.as_bytes(),
    ]
    .concat();
    let issuer_kel_1 =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&stream_01)?;
    issuer.controller.observe_kel(&issuer_kel_1)?;
    let anchor_1 = interact(
        &mut issuer.controller,
        &issuer_custody,
        &issuer_kel_1,
        vec![Seal::Event {
            i: Identifier::SelfAddressing(rip.said().clone()),
            s: Number::new(1),
            d: bup1.said().clone(),
        }],
    )?;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(anchor_1.interaction_frame.as_bytes().to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let stream_012 = [stream_01.as_slice(), anchor_1.interaction_frame.as_bytes()].concat();
    let issuer_kel_2 =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&stream_012)?;
    issuer.controller.observe_kel(&issuer_kel_2)?;
    let anchor_2 = interact(
        &mut issuer.controller,
        &issuer_custody,
        &issuer_kel_2,
        vec![Seal::Event {
            i: Identifier::SelfAddressing(rip.said().clone()),
            s: Number::new(2),
            d: bup2.said().clone(),
        }],
    )?;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(anchor_2.interaction_frame.as_bytes().to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // H-B defect inversion: submitting `bup1` BEFORE `rip` inception MUST fail with 409 Conflict!
    let sub1 = TelSubmission {
        subject_said: bup1_blid.to_qb64(),
        issuer_aid: issuer.aid.clone(),
        anchoring_kel_sn: selo_core::SequenceNo::new(2),
        tel_event_json: bup1_json.clone(),
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&sub1)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);

    // H7 defect inversion: wrong anchoring_kel_sn on `rip` MUST fail with 400!
    let unanchored_rip = TelSubmission {
        subject_said: rip.said().to_qb64(),
        issuer_aid: issuer.aid.clone(),
        anchoring_kel_sn: selo_core::SequenceNo::new(0),
        tel_event_json: rip_json.clone(),
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&unanchored_rip)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Register rip (sn=0) -> 201, bup1 (sn=1) -> 201!
    let sub_rip = TelSubmission {
        subject_said: rip.said().to_qb64(),
        issuer_aid: issuer.aid.clone(),
        anchoring_kel_sn: selo_core::SequenceNo::new(1),
        tel_event_json: rip_json.clone(),
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&sub_rip)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&sub1)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    // H1 defect inversion: EVEN BEFORE `bup2` is posted to `/tel/events` (simulating a
    // gateway restart or un-synced replica), the issuer's live witness KEL already seals
    // sn=2 (`bup2`), so GETting `bup1_blid` MUST fail closed with 409 Conflict!
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .uri(format!(
                "/tel/{}/status/{}",
                rip.said().to_qb64(),
                bup1_blid.to_qb64()
            ))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);

    let sub2 = TelSubmission {
        subject_said: bup2_blid.to_qb64(),
        issuer_aid: issuer.aid.clone(),
        anchoring_kel_sn: selo_core::SequenceNo::new(3),
        tel_event_json: bup2_json,
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&sub2)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    // H7 defect inversion: rolling back from sn=2 ("revoked") to sn=1 ("issued") -> 409 Conflict!
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&sub1)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);

    // H-C defect inversion: querying superseded sn=1 BLID (`bup1_blid`) after sn=2 revocation
    // MUST return 409 Conflict (NEVER serve revoked sn=1 record as valid 200 OK)!
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .uri(format!(
                "/tel/{}/status/{}",
                rip.said().to_qb64(),
                bup1_blid.to_qb64()
            ))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);

    // Fetch & verify sn=2 proof offline (full [rip, bup1, bup2] chain through selo-verify!),
    // then H1 + H6 defect inversions!
    let (status, _, tel_body) = send_router(
        &router,
        Request::builder()
            .uri(format!(
                "/tel/{}/status/{}",
                rip.said().to_qb64(),
                bup2_blid.to_qb64()
            ))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let proof: AnchoredTelStatusProof = serde_json::from_slice(&tel_body)?;
    assert_eq!(proof.registry_chain_json.len(), 3);
    verify_anchored_tel_timeliness(&proof, VerificationPolicy::standard())?;

    // H1 offline defect inversion: stale [rip, bup1] proof against the sn=3 KEL (which seals
    // sn=2) MUST be rejected offline with TelProofError::Superseded!
    let stale_bup1_proof = AnchoredTelStatusProof {
        tel: selo_gateway::TelEventRecord {
            registry_said: rip.said().to_qb64(),
            subject_said: bup1_blid.to_qb64(),
            issuer_aid: issuer.aid.clone(),
            tel_ilk: String::from("bup"),
            tel_event_said: selo_core::EventSaid::new(bup1.said().clone()),
            prior_tel_said: Some(selo_core::EventSaid::new(rip.said().clone())),
            tel_sn: 1,
            tel_event_json: bup1_json.clone(),
            anchoring_kel_sn: selo_core::SequenceNo::new(2),
        },
        registry_chain_json: vec![rip_json, bup1_json.clone()],
        anchoring_kel_frames_b64: proof.anchoring_kel_frames_b64.clone(),
        delegator_kel_chains_b64: Vec::new(),
    };
    assert!(matches!(
        verify_anchored_tel_timeliness(&stale_bup1_proof, VerificationPolicy::standard()),
        Err(selo_gateway::TelProofError::Superseded { head_sn: 2, .. })
    ));

    let mut swapped_json_proof = proof;
    swapped_json_proof.tel.tel_event_json = bup1_json;
    assert!(
        verify_anchored_tel_timeliness(&swapped_json_proof, VerificationPolicy::standard())
            .is_err()
    );

    // Parameterized OOBI role accepts `controller` and rejects unknown roles with 400!
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/controller", issuer.aid.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/unknown-role", issuer.aid.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Axum DefaultBodyLimit rejects payloads > DEFAULT_MAX_BODY_BYTES with 413 Payload Too Large!
    let oversize = vec![b'A'; DEFAULT_MAX_BODY_BYTES + 64];
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(oversize))?,
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 4. H1 + H4 + PKCE S256 + ES256 DPoP: authenticated /oauth/authorize!
    let (status, headers, oobi_bytes) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/witness", issuer.aid.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(CESR_CONTENT_TYPE)
    );
    let verified_oobi =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&oobi_bytes)?;
    assert_eq!(verified_oobi.state().sn().value(), 3);
    let sn0_said = verified_oobi.events()[0].coordinate().said().to_qb64();
    let tip_said = verified_oobi
        .events()
        .last()
        .ok_or("missing tip")?
        .coordinate()
        .said()
        .to_qb64();

    let verifier =
        PkceVerifier::parse("selo_valid_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ")?;
    let challenge = verifier.derive_s256_challenge()?;

    // H1 defect inversion: attacker signs with WRONG key -> 401 Unauthorized!
    let attacker_custody = custody(0x99)?;
    let ch_bad = request_challenge(&router, signer.issuer()).await?;
    let bad_transcript = authorize_challenge_transcript(
        &ch_bad.nonce,
        signer.issuer(),
        "selo-app",
        "https://app.selo.test/cb",
        challenge.as_str(),
        &issuer.aid.to_qb64(),
    );
    let bad_sig = attacker_custody
        .sign_indexed(bad_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "challenge_nonce": ch_bad.nonce,
                "client_id": "selo-app",
                "redirect_uri": "https://app.selo.test/cb",
                "subject_aid": issuer.aid.to_qb64(),
                "code_challenge": challenge.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": [bad_sig]
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // H1 defect inversion: unregistered redirect_uri -> 400 Bad Request!
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "challenge_nonce": ch_bad.nonce,
                "client_id": "selo-app",
                "redirect_uri": "https://evil.example/steal",
                "subject_aid": issuer.aid.to_qb64(),
                "code_challenge": challenge.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": []
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // H4 defect inversion: stale presented_tip_said (sn=0 while live witness is at sn=2) -> 403 Forbidden!
    let ch_auth = request_challenge(&router, signer.issuer()).await?;
    let auth_transcript = authorize_challenge_transcript(
        &ch_auth.nonce,
        signer.issuer(),
        "selo-app",
        "https://app.selo.test/cb",
        challenge.as_str(),
        &issuer.aid.to_qb64(),
    );
    let auth_sig = issuer_custody
        .sign_indexed(auth_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "challenge_nonce": ch_auth.nonce,
                "client_id": "selo-app",
                "redirect_uri": "https://app.selo.test/cb",
                "subject_aid": issuer.aid.to_qb64(),
                "presented_tip_said": sn0_said,
                "code_challenge": challenge.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": [auth_sig]
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Genuine authenticated /oauth/authorize -> 200 OK, redeemed with ES256 P-256 DPoP!
    let (status, _, auth_body) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "challenge_nonce": ch_auth.nonce,
                "client_id": "selo-app",
                "redirect_uri": "https://app.selo.test/cb",
                "subject_aid": issuer.aid.to_qb64(),
                "presented_tip_said": tip_said,
                "code_challenge": challenge.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": [auth_sig]
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let issued_code: AuthorizationCodeIssue = serde_json::from_slice(&auth_body)?;

    let p256_device = P256SigningKey::from_slice(&[0x77_u8; 32])?;
    let token_uri = "https://gw.selo.test/oauth/token";
    let (dpop_es256, es256_jkt) =
        mint_es256_dpop_proof(&p256_device, "POST", token_uri, "dpop-es256-1")?;
    let token_req = json!({
        "grant_type": "authorization_code",
        "code": issued_code.code,
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "code_verifier": "selo_valid_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    });
    let (status, _, token_body) = send_router(
        &router,
        json_post("/oauth/token", &token_req, Some(&dpop_es256))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let token_resp: TokenResponse = serde_json::from_slice(&token_body)?;
    assert_eq!(token_resp.dpop_jkt, es256_jkt);
    let claims = verify_jwt_against_jwks(&token_resp.access_token, &jwks)?;
    assert_eq!(claims["iss"], "https://gw.selo.test");
    assert_eq!(claims["aud"], "https://gw.selo.test");
    assert_eq!(claims["client_id"], "selo-app");
    assert!(claims["jti"].as_str().is_some_and(|j| j.len() >= 40));
    assert_eq!(claims["sub"], issuer.aid.to_qb64());
    assert_eq!(claims["cnf"]["jkt"], es256_jkt);

    // M-C: Bogus token request with fake code does NOT record DPoP jti (same jti still usable!)
    let (dpop_reusable, _) =
        mint_es256_dpop_proof(&p256_device, "POST", token_uri, "dpop-never-burned")?;
    let bogus_token_req = json!({
        "grant_type": "authorization_code",
        "code": "nonexistent-bogus-code",
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "code_verifier": "selo_valid_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    });
    let (status, _, _) = send_router(
        &router,
        json_post("/oauth/token", &bogus_token_req, Some(&dpop_reusable))?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Repeat with the exact same jti -> still 400 (NOT 401 ReplayedJti), proving 0 jti writes!
    let (status, _, _) = send_router(
        &router,
        json_post("/oauth/token", &bogus_token_req, Some(&dpop_reusable))?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // L5: Duplicate DPoP header MUST be rejected with 401 Unauthorized (RFC 9449 §4.3)!
    let dup_dpop_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/json")
        .header("dpop", &dpop_reusable)
        .header("dpop", &dpop_reusable)
        .body(Body::from(serde_json::to_vec(&bogus_token_req)?))?;
    let (status, _, _) = send_router(&router, dup_dpop_req).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // DPoP jti replay on a previously succeeded redemption MUST fail with 401!
    let (status, _, _) = send_router(
        &router,
        json_post("/oauth/token", &token_req, Some(&dpop_es256))?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. H2: RFC 8693 Delegated Token Exchange bound to live witness KELs + delegate signature over dpop.jkt!
    // Publish root controller KEL (icp + ixn anchor) and delegated phone KEL (`dip`) onto live witness!
    for frame_bytes in [
        household.controller_inception.as_bytes(),
        household.controller_anchor.as_bytes(),
    ] {
        let (status, _, _) = send_router(
            &router,
            Request::builder()
                .method(Method::POST)
                .uri("/cesr")
                .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
                .body(Body::from(frame_bytes.to_vec()))?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
    }
    let phone_custody = custody(PHONE_SEED)?;
    let mut phone_dip = delegate_incept(
        controller.clone(),
        &phone_custody,
        &InceptionConfig::from_custody(&phone_custody)?,
    )?;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(phone_dip.inception_frame.as_bytes().to_vec()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // Standing defect inversion 1: delegate NOT yet listed in controller BADA directory -> 403 Forbidden!
    let dpop_key = infra_key(0x75)?;
    let (dpop_unlisted, unlisted_jkt) =
        mint_eddsa_dpop_proof(&dpop_key, "POST", token_uri, "dpop-exch-unlisted")?;
    let ch_unlisted = request_challenge(&router, signer.issuer()).await?;
    let unlisted_transcript = token_exchange_transcript(
        &ch_unlisted.nonce,
        signer.issuer(),
        "selo-app",
        &unlisted_jkt,
        &controller.to_qb64(),
        &phone.to_qb64(),
    );
    let unlisted_sig = phone_custody
        .sign_indexed(unlisted_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/token",
            &json!({
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "client_id": "selo-app",
                "challenge_nonce": ch_unlisted.nonce,
                "root_aid": controller.to_qb64(),
                "delegate_aid": phone.to_qb64(),
                "delegate_signatures_qb64": [unlisted_sig]
            }),
            Some(&dpop_unlisted),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Register `phone` in controller's BADA directory via signed `/end/role/add`!
    let controller_custody = custody(CONTROLLER_SEED)?;
    let controller_icp_said = EventSaid::new(
        household.controller_kel.events()[0]
            .coordinate()
            .said()
            .clone()
            .into_static(),
    );
    let add_phone_pub = signed_device_role_publication(
        &controller,
        0,
        &controller_icp_said,
        &controller_custody,
        "/end/role/add",
        &phone,
        10,
    )?;
    let _verified_reply = Verifier::new(VerificationPolicy::standard()).judge_endpoint_role_reply(
        add_phone_pub.root_signed_reply.as_bytes(),
        Some(household.controller_kel.last_establishment_snapshot()),
        |_| None,
    )?;
    let _added = within(hub.registrar_ingress().publish_directory(add_phone_pub)).await???;

    // H2 defect inversion: attacker signs with unrelated key OR binds wrong DPoP key -> 401 Unauthorized!
    let (dpop_exch_bad, bad_jkt) =
        mint_eddsa_dpop_proof(&dpop_key, "POST", token_uri, "dpop-exch-bad")?;
    let ch_exch = request_challenge(&router, signer.issuer()).await?;
    let bad_exch_transcript = token_exchange_transcript(
        &ch_exch.nonce,
        signer.issuer(),
        "selo-app",
        &bad_jkt,
        &controller.to_qb64(),
        &phone.to_qb64(),
    );
    let forged_del_sig = attacker_custody
        .sign_indexed(bad_exch_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/token",
            &json!({
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "client_id": "selo-app",
                "challenge_nonce": ch_exch.nonce,
                "root_aid": controller.to_qb64(),
                "delegate_aid": phone.to_qb64(),
                "delegate_signatures_qb64": [forged_del_sig]
            }),
            Some(&dpop_exch_bad),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Genuine delegate signs token_exchange_transcript binding dpop.jkt -> 200 OK!
    let (dpop_exch_ok, ok_jkt) =
        mint_eddsa_dpop_proof(&dpop_key, "POST", token_uri, "dpop-exch-ok")?;
    let ok_exch_transcript = token_exchange_transcript(
        &ch_exch.nonce,
        signer.issuer(),
        "selo-app",
        &ok_jkt,
        &controller.to_qb64(),
        &phone.to_qb64(),
    );
    let real_del_sig = phone_custody
        .sign_indexed(ok_exch_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, exch_body) = send_router(
        &router,
        json_post(
            "/oauth/token",
            &json!({
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "client_id": "selo-app",
                "challenge_nonce": ch_exch.nonce,
                "root_aid": controller.to_qb64(),
                "delegate_aid": phone.to_qb64(),
                "delegate_signatures_qb64": [real_del_sig]
            }),
            Some(&dpop_exch_ok),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let exch_token: TokenResponse = serde_json::from_slice(&exch_body)?;
    let exch_claims = verify_jwt_against_jwks(&exch_token.access_token, &jwks)?;
    assert_eq!(exch_claims["sub"], controller.to_qb64());
    assert_eq!(exch_claims["act"]["sub"], phone.to_qb64());
    assert_eq!(exch_claims["cnf"]["jkt"], ok_jkt);

    // 6. H-E + M5: While `phone` is Listed, delegated (`dip`) AID works directly on OOBI,
    //    OpenID4VP 1.0, AND Blindable TEL with full offline delegator-chain verification!
    let (status, _, phone_oobi) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/witness", phone.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let verified_phone_oobi = Verifier::new(VerificationPolicy::standard())
        .verify_delegated_kel_stream(&phone_oobi, &household.controller_kel)?;

    // M5: Delegated `dip` issuer (`phone`) anchors a Blindable TEL `rip` in its KEL -> proof
    // includes `delegator_kel_chains_b64` and verifies offline via `verify_anchored_tel_timeliness`!
    let phone_rip_nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(vec![0x44; 32])?
        .build()?;
    let phone_tel_bytes = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        placeholder,
        phone_rip_nonce,
        phone.as_identifier().clone(),
        Cow::Borrowed("2026-10-01T00:00:05.000000+00:00"),
    ))
    .serialize()?;
    let phone_tel_incept =
        BlindableTelEvent::deserialize(phone_tel_bytes.as_bytes(), JsonLimits::new(1024, 32))?;
    let phone_tel_json = String::from_utf8(phone_tel_bytes.as_bytes().to_vec())?;
    let phone_anchor = interact(
        &mut phone_dip.controller,
        &phone_custody,
        &verified_phone_oobi,
        vec![Seal::Event {
            i: Identifier::SelfAddressing(phone_tel_incept.said().clone()),
            s: Number::new(0),
            d: phone_tel_incept.said().clone(),
        }],
    )?;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/cesr")
            .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
            .body(Body::from(
                phone_anchor.interaction_frame.as_bytes().to_vec(),
            ))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let phone_controller_aid = ControllerAid::new(phone.as_identifier().clone())?;
    let phone_tel_sub = TelSubmission {
        subject_said: phone_tel_incept.said().to_qb64(),
        issuer_aid: phone_controller_aid,
        anchoring_kel_sn: selo_core::SequenceNo::new(1),
        tel_event_json: phone_tel_json,
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&phone_tel_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, phone_tel_body) = send_router(
        &router,
        Request::builder()
            .uri(format!(
                "/tel/{}/status/{}",
                phone_tel_incept.said().to_qb64(),
                phone_tel_incept.said().to_qb64()
            ))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let phone_tel_proof: AnchoredTelStatusProof = serde_json::from_slice(&phone_tel_body)?;
    assert_eq!(phone_tel_proof.delegator_kel_chains_b64.len(), 1);
    verify_anchored_tel_timeliness(&phone_tel_proof, VerificationPolicy::standard())?;

    let dip_vp_ch = request_challenge(&router, "https://rp.selo.test").await?;
    let dip_vp_transcript =
        vp_challenge_transcript(&dip_vp_ch.nonce, &dip_vp_ch.audience, &phone.to_qb64());
    let dip_vp_sig = phone_custody
        .sign_indexed(dip_vp_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let dip_vp_sub = VpSubmission {
        nonce: dip_vp_ch.nonce,
        audience: dip_vp_ch.audience,
        presenter_aid: phone.to_qb64(),
        presented_tip_said: None,
        signatures_qb64: vec![dip_vp_sig],
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&dip_vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // Standing defect inversion 2 (`H1` + `F3`): withdraw `phone` via `/end/role/cut` ->
    // Token Exchange, `/oauth/authorize`, AND `/vp/verify` MUST all fail closed with 403!
    let cut_phone_pub = signed_device_role_publication(
        &controller,
        0,
        &controller_icp_said,
        &controller_custody,
        "/end/role/cut",
        &phone,
        11,
    )?;
    let _cut = within(hub.registrar_ingress().publish_directory(cut_phone_pub)).await???;
    let (dpop_cut, cut_jkt) = mint_eddsa_dpop_proof(&dpop_key, "POST", token_uri, "dpop-exch-cut")?;
    let ch_cut = request_challenge(&router, signer.issuer()).await?;
    let cut_transcript = token_exchange_transcript(
        &ch_cut.nonce,
        signer.issuer(),
        "selo-app",
        &cut_jkt,
        &controller.to_qb64(),
        &phone.to_qb64(),
    );
    let cut_sig = phone_custody
        .sign_indexed(cut_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/token",
            &json!({
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "client_id": "selo-app",
                "challenge_nonce": ch_cut.nonce,
                "root_aid": controller.to_qb64(),
                "delegate_aid": phone.to_qb64(),
                "delegate_signatures_qb64": [cut_sig]
            }),
            Some(&dpop_cut),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Withdrawn `phone` MUST also be refused on `/vp/verify` (403 Forbidden)!
    let cut_vp_ch = request_challenge(&router, "https://rp.selo.test").await?;
    let cut_vp_transcript =
        vp_challenge_transcript(&cut_vp_ch.nonce, &cut_vp_ch.audience, &phone.to_qb64());
    let cut_vp_sig = phone_custody
        .sign_indexed(cut_vp_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let cut_vp_sub = VpSubmission {
        nonce: cut_vp_ch.nonce,
        audience: cut_vp_ch.audience,
        presenter_aid: phone.to_qb64(),
        presented_tip_said: None,
        signatures_qb64: vec![cut_vp_sig],
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&cut_vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Withdrawn `phone` MUST also be refused on `/oauth/authorize` (403 Forbidden)!
    let cut_auth_ch = request_challenge(&router, signer.issuer()).await?;
    let cut_auth_transcript = authorize_challenge_transcript(
        &cut_auth_ch.nonce,
        signer.issuer(),
        "selo-app",
        "https://app.selo.test/cb",
        challenge.as_str(),
        &phone.to_qb64(),
    );
    let cut_auth_sig = phone_custody
        .sign_indexed(cut_auth_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "client_id": "selo-app",
                "redirect_uri": "https://app.selo.test/cb",
                "challenge_nonce": cut_auth_ch.nonce,
                "subject_aid": phone.to_qb64(),
                "code_challenge": challenge.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": [cut_auth_sig]
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 7. OpenID4VP 1.0 verified against witness-resolved KEL + nonce replay rejected!
    let vp_ch = request_challenge(&router, "https://rp.selo.test").await?;
    let vp_transcript =
        vp_challenge_transcript(&vp_ch.nonce, &vp_ch.audience, &issuer.aid.to_qb64());
    let vp_sig = issuer_custody
        .sign_indexed(vp_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let vp_sub = VpSubmission {
        nonce: vp_ch.nonce.clone(),
        audience: vp_ch.audience.clone(),
        presenter_aid: issuer.aid.to_qb64(),
        presented_tip_said: Some(tip_said),
        signatures_qb64: vec![vp_sig],
    };
    let (status, _, vp_body) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let vp_receipt: VpVerificationReceipt = serde_json::from_slice(&vp_body)?;
    assert_eq!(vp_receipt.presenter_aid, issuer.aid.to_qb64());

    // Nonce replay MUST fail with 400!
    let (status, _, _) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    within(gw_app.shutdown()).await??;
    Box::pin(within(hub.shutdown())).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "live 3-witness toad=2 mTLS quorum test proving H-A, H-E receipt pooling, and M-B offline witness tolerance"
)]
async fn three_witness_toad_2_receipt_pooling_tolerates_offline_witness_and_fails_closed_below_quorum()
-> TestOutcome {
    let dir_w1 = TempDir::new()?;
    let dir_w2 = TempDir::new()?;
    let deployment = LoopbackDeployment::establish()?;
    let household = deployment.household();
    let controller = household.controller.clone();
    let phone = household.phone.clone();

    let w1_aid = infra_aid(HUB_SEED)?;
    let w2_aid = infra_aid(WITNESS_2_SEED)?;
    let w3_aid = infra_aid(WITNESS_3_SEED)?;
    let w1_node = infra_node(HUB_SEED)?;
    let w2_node = infra_node(WITNESS_2_SEED)?;
    let w3_node = infra_node(WITNESS_3_SEED)?;

    let mut w1_cfg = HubNodeConfig::standard(w1_aid.clone());
    w1_cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    w1_cfg.routing = RoutingMode::ForwardingEnabled;
    let w1_hub = Box::pin(within(start_meshed_hub(
        dir_w1.path(),
        w1_cfg,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        StaticDeviceControllers {
            owners: BTreeMap::from([(phone.clone(), controller.clone())]),
        },
    )))
    .await??;

    let mut w2_cfg = HubNodeConfig::standard(w2_aid.clone());
    w2_cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    w2_cfg.routing = RoutingMode::DirectOnly;
    let w2_hub = Box::pin(within(start_meshed_hub(
        dir_w2.path(),
        w2_cfg,
        deployment.infra_mesh(WITNESS_2_SEED, MeshPlacement::Peer)?,
        SoftwareWitnessSigner::new(infra_key(WITNESS_2_SEED)?)?,
        StaticDeviceControllers {
            owners: BTreeMap::from([(phone.clone(), controller.clone())]),
        },
    )))
    .await??;

    // Witness 3 (`w3_node`) is intentionally NOT started (simulates an offline/faulty witness
    // inside a 3-witness pool with majority quorum = 2!).
    let signer = gateway_signer(0x63)?;
    let redirect_uri = "https://app.toad2.test/cb";
    let gw_app = Box::pin(within(
        App::new()
            .identity(deployment.infra_mesh(GATEWAY_SEED, MeshPlacement::Connecting)?)
            .actor(OAuthLedgerActor::new(
                signer.clone(),
                vec![RegisteredClient {
                    client_id: String::from("toad2-app"),
                    redirect_uris: vec![String::from(redirect_uri)],
                }],
            ))
            .actor(TelRegistryActor::default())
            .start(),
    ))
    .await??;

    let w1_remote = gw_app.remote::<WitnessIngress>(w1_node.clone());
    let w2_remote = gw_app.remote::<WitnessIngress>(w2_node.clone());
    let w3_remote = gw_app.remote::<WitnessIngress>(w3_node);
    let pool = WitnessPoolClient::new(
        vec![w1_remote.clone(), w2_remote.clone(), w3_remote],
        NonZeroUsize::new(2),
    );
    let router = build_gateway_router(GatewayRouterState::new(
        w1_remote.clone(),
        pool,
        gw_app.remote::<RegistrarIngress>(w1_node),
        gw_app.actor::<OAuthLedgerActor, _>(),
        gw_app.actor::<TelRegistryActor, _>(),
        signer.clone(),
    ));

    // Create a real `toad = 2` controller AID naming all 3 witnesses `[w1, w2, w3]`!
    let mut toad2_custody = custody(0x69)?;
    let cfg = InceptionConfig::from_custody(&toad2_custody)?.with_witnesses(
        vec![
            w1_aid.as_basic_prefix().clone(),
            w2_aid.as_basic_prefix().clone(),
            w3_aid.as_basic_prefix().clone(),
        ],
        Some(2),
    );
    let mut toad2_incepted = incept(&toad2_custody, &cfg)?;

    // Submit the `toad = 2` inception frame to w1 and w2 so each commits the KEL event AND
    // stores its own signed witness `rct` receipt in its ReceiptStore!
    let ack1 = within(w1_remote.submit(toad2_incepted.inception_frame.clone())).await???;
    let ack2 = within(w2_remote.submit(toad2_incepted.inception_frame.clone())).await???;
    assert!(matches!(ack1, selo_bombay::WitnessAck::Receipted { .. }));
    assert!(matches!(ack2, selo_bombay::WitnessAck::Receipted { .. }));

    // H-E + M-B: Gateway pools receipts across w1 & w2, discards offline w3, satisfies
    // `toad = 2` AND `min_quorum = 2`, and returns a complete receipted OOBI CESR stream!
    let (status, _, oobi_bytes) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/witness", toad2_incepted.aid.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    // Offline client verification of the returned OOBI stream MUST verify `toad = 2`!
    let verified_toad2 =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&oobi_bytes)?;
    assert_eq!(verified_toad2.state().witnesses().len(), 3);
    assert_eq!(verified_toad2.state().witness_threshold().value(), 2);

    // OpenID4VP 1.0 ALSO succeeds end-to-end for the `toad = 2` AID!
    let ch = request_challenge(&router, "https://rp.toad2.test").await?;
    let transcript =
        vp_challenge_transcript(&ch.nonce, &ch.audience, &toad2_incepted.aid.to_qb64());
    let sig = toad2_custody
        .sign_indexed(transcript.as_bytes(), 0, None)?
        .to_qb64();
    let vp_sub = VpSubmission {
        nonce: ch.nonce,
        audience: ch.audience,
        presenter_aid: toad2_incepted.aid.to_qb64(),
        presented_tip_said: None,
        signatures_qb64: vec![sig],
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // F3 + H1 defect inversion: submit an authenticated `rot` (`sn = 1`) ONLY to `w1` (1 of 2
    // receipts -> `WitnessTailStatus::PendingTail`), then verify BOTH `/vp/verify` and
    // `/oauth/authorize` signed by the pre-rotation key fail closed with 403 Forbidden!
    let rot_cmd = selo_core::RotationCommandId::new([0x6A; 16])?;
    let rot_plan = selo_core::RotationPlan::new(rot_cmd, KeyAlgorithm::Ed25519)
        .with_witness_changes(Vec::new(), Vec::new(), Some(2));
    let pending_rot = selo_core::prepare_rotation(
        &mut toad2_incepted.controller,
        &mut toad2_custody,
        &verified_toad2,
        &rot_plan,
    )?;
    let partial_ack = within(w1_remote.submit(pending_rot.rotation_frame().clone())).await???;
    assert!(matches!(
        partial_ack,
        selo_bombay::WitnessAck::Receipted { .. }
    ));

    let pt_vp_ch = request_challenge(&router, "https://rp.toad2.test").await?;
    let pt_vp_transcript = vp_challenge_transcript(
        &pt_vp_ch.nonce,
        &pt_vp_ch.audience,
        &toad2_incepted.aid.to_qb64(),
    );
    let pt_vp_sig = toad2_custody
        .sign_indexed(pt_vp_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let pt_vp_sub = VpSubmission {
        nonce: pt_vp_ch.nonce,
        audience: pt_vp_ch.audience,
        presenter_aid: toad2_incepted.aid.to_qb64(),
        presented_tip_said: None,
        signatures_qb64: vec![pt_vp_sig],
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&pt_vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let pt_auth_ch = request_challenge(&router, signer.issuer()).await?;
    let pt_pkce =
        PkceVerifier::parse("pending-tail-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz")?
            .derive_s256_challenge()?;
    let pt_auth_transcript = authorize_challenge_transcript(
        &pt_auth_ch.nonce,
        signer.issuer(),
        "toad2-app",
        redirect_uri,
        pt_pkce.as_str(),
        &toad2_incepted.aid.to_qb64(),
    );
    let pt_auth_sig = toad2_custody
        .sign_indexed(pt_auth_transcript.as_bytes(), 0, None)?
        .to_qb64();
    let (status, _, _) = send_router(
        &router,
        json_post(
            "/oauth/authorize",
            &json!({
                "client_id": "toad2-app",
                "redirect_uri": redirect_uri,
                "challenge_nonce": pt_auth_ch.nonce,
                "subject_aid": toad2_incepted.aid.to_qb64(),
                "code_challenge": pt_pkce.as_str(),
                "code_challenge_method": "S256",
                "signatures_qb64": [pt_auth_sig]
            }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // H-A defect inversion: shut down w2 so only 1 of 3 witnesses remains online (< quorum 2
    // AND < toad 2) -> gateway MUST fail closed with 502 Bad Gateway!
    Box::pin(within(w2_hub.shutdown())).await??;
    let (status, _, _) = send_router(
        &router,
        Request::builder()
            .uri(format!("/oobi/{}/witness", toad2_incepted.aid.to_qb64()))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    within(gw_app.shutdown()).await??;
    Box::pin(within(w1_hub.shutdown())).await??;
    Ok(())
}
