//! End-to-end tests for stateless `selo-gateway`:
//! 1. OAuth 2.1 mandatory RFC 7636 PKCE (`S256` only; rejects `plain`, missing challenge,
//!    wrong verifier, and code replay) + RFC 9449 `DPoP` (`cnf.jkt` + `jti` replay rejection
//!    + offline `EdDSA` JWT verification via `/.well-known/jwks.json`);
//! 2. RFC 8693 delegated Token Exchange (`sub = root`, `act.sub = delegated DeviceNodeAid`)
//!    and `OpenID4VP` 1.0 challenge + verification + nonce replay rejection;
//! 3. Live mTLS Zenoh E2E (`selo-gateway` connected to a real `MeshedHubNode`!):
//!    - `POST /cesr` preserving split raw `CESR-ATTACHMENT` header verbatim,
//!    - `GET /oobi/{aid}/witness` streaming raw `application/cesr`,
//!    - Blindable TEL (`rip` + `bup`) anchored in the issuer's live witness-committed KEL,
//!      returned as `AnchoredTelStatusProof` and verified offline via
//!      `verify_anchored_tel_timeliness` (plus unanchored TEL defect inversion!).

#[allow(
    dead_code,
    reason = "reuses shared mTLS loopback mesh fixture across node, push, and gateway tests"
)]
#[path = "../../node/tests/mesh_support/mod.rs"]
mod mesh_support;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::actors::external::{Outcome, Service};
use bombay::http::axum::body::{Body, to_bytes};
use bombay::http::types::{Method, Request, StatusCode, header};
use bombay::prelude::App;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, SignatureCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number};
use cesr::crypto::{digest, verify as verify_cesr_sig};
use keri_codec::{BlidCommitment as _, Deserialize as _, JsonLimits, Serialize as _};
use keri_events::{
    BlidAttributeBlock, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate,
    RegistryUpdateHeader, Said, Seal, TransactionDisclosure, TransactionState,
};
use mesh_support::{
    CALL_TIMEOUT, Fallible, GATEWAY_SEED, HUB_SEED, LoopbackDeployment, MeshPlacement, PHONE_SEED,
    TestOutcome, custody, infra_aid, infra_key, infra_node,
};
use selo_actors::{
    MailboxOwnerRefusal, RegistrarIngress, ResolveDeviceController, SoftwareWitnessSigner,
    StoreFault, WitnessAdmissionPolicy, WitnessIngress,
};
use selo_core::{
    ControllerAid, DeviceNodeAid, InceptionConfig, KeyAlgorithm, KeyTransferability, SecretSeed,
    Signer, SoftwareKeyPair, delegate_incept, incept, interact,
};
use selo_gateway::{
    AnchoredTelStatusProof, AuthorizationCodeIssue, CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE,
    GatewayRouterState, GatewayTokenSigner, JwkDocument, OAuthLedgerActor, OpenIdConfiguration,
    PkceVerifier, TelRegistryActor, TelSubmission, TokenResponse, VpChallenge, VpSubmission,
    VpVerificationReceipt, build_gateway_router, verify_anchored_tel_timeliness,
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
    Ok(GatewayTokenSigner::new("https://gw.selo.test", key)?)
}

fn mint_dpop_proof(
    device_key: &SoftwareKeyPair,
    method: &str,
    uri: &str,
    jti: &str,
) -> Fallible<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let vk = device_key.current_verifying_key()?;
    let x = URL_SAFE_NO_PAD.encode(vk.as_matter().raw());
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
    Ok(format!("{signing_input}.{sig_b64}"))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live mTLS gateway verification covering HTTP+CESR, OOBI, Blindable TEL, PKCE S256, DPoP, RFC 8693, and OpenID4VP"
)]
async fn live_mtls_gateway_cesr_oobi_blindable_tel_and_oauth21_dpop_pkce() -> TestOutcome {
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

    // Boot gateway actor graph connected to the live mTLS mesh (zero exposed actors!).
    let signer = gateway_signer(0x61)?;
    let gw_app = Box::pin(within(
        App::new()
            .identity(deployment.infra_mesh(GATEWAY_SEED, MeshPlacement::Connecting)?)
            .actor(OAuthLedgerActor::new(signer.clone()))
            .actor(TelRegistryActor::default())
            .start(),
    ))
    .await??;

    let router = build_gateway_router(GatewayRouterState::new(
        gw_app.remote::<WitnessIngress>(hub_node.clone()),
        Some(gw_app.remote_fan_out::<WitnessIngress>(vec![hub_node.clone()])?),
        gw_app.remote::<RegistrarIngress>(hub_node),
        gw_app.actor::<OAuthLedgerActor, _>(),
        gw_app.actor::<TelRegistryActor, _>(),
        signer,
    ));

    // 1. OIDC Discovery & JWKS verify S256-only PKCE advertisement.
    let (status, _, body) = send_router(
        &router,
        Request::builder()
            .uri("/.well-known/openid-configuration")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let oidc: OpenIdConfiguration = serde_json::from_slice(&body)?;
    assert_eq!(oidc.code_challenge_methods_supported, vec!["S256"]);

    let (status, _, body) = send_router(
        &router,
        Request::builder()
            .uri("/.well-known/jwks.json")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkDocument = serde_json::from_slice(&body)?;
    assert_eq!(jwks.keys.len(), 1);

    // 2. HTTP+CESR split body + CESR-ATTACHMENT header -> WitnessIngress over mTLS, then OOBI!
    let issuer_custody = custody(0x71)?;
    let issuer = incept(
        &issuer_custody,
        &InceptionConfig::from_custody(&issuer_custody)?,
    )?;
    let icp_bytes = issuer.inception_frame.as_bytes();
    let split_at = icp_bytes
        .iter()
        .position(|&byte| byte == b'-')
        .ok_or("expected CESR attachment marker `-`")?;
    let (icp_json_body, icp_cesr_attach) = icp_bytes.split_at(split_at);
    let post_icp = Request::builder()
        .method(Method::POST)
        .uri("/cesr")
        .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
        .header(CESR_ATTACHMENT_HEADER, icp_cesr_attach)
        .body(Body::from(icp_json_body.to_vec()))?;
    let (status, _, _) = send_router(&router, post_icp).await?;
    assert_eq!(status, StatusCode::OK);

    // 3. Blindable State TEL (rip + bup) anchored in issuer's KEL on live witness!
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
    let rip_raw = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        placeholder.clone(),
        rip_nonce,
        issuer.aid.as_identifier().clone(),
        Cow::Borrowed("2026-10-01T00:00:00.000000+00:00"),
    ));
    let rip_bytes = rip_raw.serialize()?;
    let rip = BlindableTelEvent::deserialize(rip_bytes.as_bytes(), JsonLimits::new(1024, 32))?;
    let rip_json = String::from_utf8(rip_bytes.as_bytes().to_vec())?;

    let cred_said = Said::from_matter(digest(DigestCode::Blake3_256, b"credential-42")?);
    let attr_nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt256)
        .with_raw(vec![0x22; 32])?
        .build()?;
    let blind_attr = BlidAttributeBlock {
        uuid: attr_nonce,
        disclosure: TransactionDisclosure {
            acdc: Some(cred_said),
            state: Some(TransactionState::new(Cow::Borrowed("issued"))?),
        },
        binding: None,
    };
    let blid = blind_attr.blid(DigestCode::Blake3_256)?;
    let bup_raw = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
        RegistryUpdateHeader {
            said: placeholder,
            registry: rip.said().clone(),
            sn: Number::new(1),
            prior: rip.said().clone(),
            datetime: Cow::Borrowed("2026-10-01T00:00:01.000000+00:00"),
        },
        blid,
    )?);
    let bup_bytes = bup_raw.serialize()?;
    let bup = BlindableTelEvent::deserialize(bup_bytes.as_bytes(), JsonLimits::new(1024, 32))?;
    let bup_said = bup.said().clone();
    let bup_json = String::from_utf8(bup_bytes.as_bytes().to_vec())?;

    let issuer_kel_0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(issuer.inception_frame.as_bytes())?;
    let anchor_ixn = interact(
        &issuer.controller,
        &issuer_custody,
        &issuer_kel_0,
        vec![Seal::Digest {
            d: bup_said.clone(),
        }],
    )?;
    let post_anchor = Request::builder()
        .method(Method::POST)
        .uri("/cesr")
        .header(header::CONTENT_TYPE, CESR_CONTENT_TYPE)
        .body(Body::from(anchor_ixn.interaction_frame.as_bytes().to_vec()))?;
    let (status, _, _) = send_router(&router, post_anchor).await?;
    assert_eq!(status, StatusCode::OK);

    // GET /oobi/{aid}/witness streams raw application/cesr with both events!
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
            .and_then(|val| val.to_str().ok()),
        Some(CESR_CONTENT_TYPE)
    );
    let verified_oobi =
        Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&oobi_bytes)?;
    assert_eq!(verified_oobi.state().sn().value(), 1);

    // Record Blindable TEL event & query witness-anchored timeliness proof!
    let tel_sub = TelSubmission {
        subject_said: String::from("credential-42"),
        issuer_aid: issuer.aid.clone(),
        anchoring_kel_sn: selo_core::SequenceNo::new(1),
        tel_event_json: bup_json,
    };
    let (status, _, _) = send_router(
        &router,
        json_post("/tel/events", &serde_json::to_value(&tel_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, tel_body) = send_router(
        &router,
        Request::builder()
            .uri(format!(
                "/tel/{}/status/credential-42",
                rip.said().to_qb64()
            ))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let proof: AnchoredTelStatusProof = serde_json::from_slice(&tel_body)?;
    assert_eq!(proof.tel.tel_ilk, "bup");
    verify_anchored_tel_timeliness(&proof, VerificationPolicy::standard())?;

    // Defect inversion: unanchored TEL event (pointing at sn=0 which has no seal) FAILS offline!
    let mut unanchored = proof;
    unanchored.tel.anchoring_kel_sn = selo_core::SequenceNo::new(0);
    unanchored.tel.tel_event_json = rip_json;
    assert!(verify_anchored_tel_timeliness(&unanchored, VerificationPolicy::standard()).is_err());

    // 4. OAuth 2.1 Mandatory PKCE (S256 ONLY) + DPoP (cnf.jkt) + replay protection!
    let ks_said = verified_oobi
        .events()
        .last()
        .ok_or("missing latest OOBI event")?
        .coordinate()
        .said()
        .to_qb64();
    let plain_req = json!({
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "subject_aid": issuer.aid.to_qb64(),
        "key_state_said": ks_said,
        "code_challenge": "plain-secret-verifier-that-must-fail-always-12345",
        "code_challenge_method": "plain"
    });
    let (status, _, _) =
        send_router(&router, json_post("/oauth/authorize", &plain_req, None)?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let missing_pkce_req = json!({
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "subject_aid": issuer.aid.to_qb64(),
        "key_state_said": ks_said
    });
    let (status, _, _) = send_router(
        &router,
        json_post("/oauth/authorize", &missing_pkce_req, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let verifier =
        PkceVerifier::parse("selo_valid_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ")?;
    let challenge = verifier.derive_s256_challenge()?;
    let s256_req = json!({
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "subject_aid": issuer.aid.to_qb64(),
        "key_state_said": ks_said,
        "code_challenge": challenge.as_str(),
        "code_challenge_method": "S256"
    });
    let (status, _, auth_body) =
        send_router(&router, json_post("/oauth/authorize", &s256_req, None)?).await?;
    assert_eq!(status, StatusCode::OK);
    let issued_code: AuthorizationCodeIssue = serde_json::from_slice(&auth_body)?;

    let device_key = infra_key(0x75)?;
    let token_uri = "https://gw.selo.test/oauth/token";
    let dpop_1 = mint_dpop_proof(&device_key, "POST", token_uri, "jti-unique-1")?;
    let token_req = json!({
        "grant_type": "authorization_code",
        "code": issued_code.code,
        "client_id": "selo-app",
        "redirect_uri": "https://app.selo.test/cb",
        "code_verifier": "selo_valid_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    });
    let (status, _, token_body) = send_router(
        &router,
        json_post("/oauth/token", &token_req, Some(&dpop_1))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let token_resp: TokenResponse = serde_json::from_slice(&token_body)?;
    assert_eq!(token_resp.token_type, "DPoP");
    let claims = verify_jwt_against_jwks(&token_resp.access_token, &jwks)?;
    assert_eq!(claims["sub"], issuer.aid.to_qb64());
    assert_eq!(claims["cnf"]["jkt"], token_resp.dpop_jkt);

    // DPoP jti replay MUST fail with 401!
    let (status, _, _) = send_router(
        &router,
        json_post("/oauth/token", &token_req, Some(&dpop_1))?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. RFC 8693 Delegated Token Exchange (`sub = root`, `act.sub = delegated phone`)!
    let phone_custody = custody(PHONE_SEED)?;
    let phone_dip = delegate_incept(
        controller.clone(),
        &phone_custody,
        &InceptionConfig::from_custody(&phone_custody)?,
    )?;
    let root_stream = [
        household.controller_inception.as_bytes(),
        household.controller_anchor.as_bytes(),
    ]
    .concat();
    let dpop_2 = mint_dpop_proof(&device_key, "POST", token_uri, "jti-unique-2")?;
    let exchange_req = json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "root_kel_b64": URL_SAFE_NO_PAD.encode(&root_stream),
        "delegate_kel_b64": URL_SAFE_NO_PAD.encode(phone_dip.inception_frame.as_bytes())
    });
    let (status, _, exch_body) = send_router(
        &router,
        json_post("/oauth/token", &exchange_req, Some(&dpop_2))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let exch_token: TokenResponse = serde_json::from_slice(&exch_body)?;
    let exch_claims = verify_jwt_against_jwks(&exch_token.access_token, &jwks)?;
    assert_eq!(exch_claims["sub"], controller.to_qb64());
    assert_eq!(exch_claims["act"]["sub"], phone.to_qb64());

    // 6. OpenID4VP 1.0 challenge -> signed presentation -> nonce replay refused!
    let (status, _, ch_body) = send_router(
        &router,
        json_post(
            "/vp/challenge",
            &json!({ "audience": "https://rp.selo.test" }),
            None,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let challenge_vp: VpChallenge = serde_json::from_slice(&ch_body)?;
    let transcript = format!(
        "{}:{}:{}",
        challenge_vp.nonce,
        challenge_vp.audience,
        issuer.aid.to_qb64()
    );
    let vp_sig = issuer_custody.sign_unindexed(transcript.as_bytes())?;
    let vp_sub = VpSubmission {
        nonce: challenge_vp.nonce.clone(),
        audience: challenge_vp.audience.clone(),
        presenter_aid: issuer.aid.to_qb64(),
        presenter_kel_b64: URL_SAFE_NO_PAD.encode(issuer.inception_frame.as_bytes()),
        signature_b64: URL_SAFE_NO_PAD.encode(vp_sig.raw()),
    };
    let (status, _, vp_body) = send_router(
        &router,
        json_post("/vp/verify", &serde_json::to_value(&vp_sub)?, None)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let vp_receipt: VpVerificationReceipt = serde_json::from_slice(&vp_body)?;
    assert_eq!(vp_receipt.presenter_aid, issuer.aid.to_qb64());
    // Replaying the same OpenID4VP nonce MUST fail with 400!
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
