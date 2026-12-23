//! Stateless Axum HTTP router and Bombay `BA-13` `App::serve_client_ingress` wiring
//! for `selo-gateway` (outbound-only `NetworkLayout::Client`, zero `.expose()`d actors,
//! zero local database).
//!
//! Resolves full, independently paged, receipt-pooled, `selo-verify`-verified KELs from the
//! witness quorum (supporting `toad >= 1` and delegated `dip` AIDs), enforces pre-KEL
//! stateless challenge MAC checks (`M-C`), and delegates all Blindable TEL FSM transitions
//! to `selo-verify`.

use std::net::SocketAddr;
use std::num::NonZeroUsize;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::ServeError;
use bombay::http::extract::{Path as HttpPath, State};
use bombay::http::response::{IntoResponse, Response};
use bombay::http::routing::{get, post};
use bombay::http::types::{HeaderMap, HeaderValue, StatusCode, header};
use bombay::http::{Json, Router};
use bombay::ports::identity::NodeAid;
use bombay::prelude::{ActorRef, App};
use bombay::remote::{MeshIdentity, RemoteRef};
use bytes::Bytes;
use selo_actors::{RegistrarIngress, WitnessIngress};
use selo_bombay::{HandleResolution, NormalizedHandle, WitnessAck};
use selo_core::{ControllerAid, DeviceNodeAid};
use selo_verify::{VerificationPolicy, Verifier};
use serde::{Deserialize, Serialize};

use crate::cesr_http::{
    CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CesrHttpError, combine_cesr_body_and_attachment,
    validate_cesr_content_type,
};
use crate::oauth::{
    GatewayTokenSigner, OAuthError, OAuthLedgerActor, PkceChallengeMethod, PkceS256Challenge,
    RedeemAuthorizationCode, RegisteredClient, TOKEN_EXCHANGE_GRANT_TYPE,
    VerifiedAuthorizationCodeSpec, VerifiedTokenExchangeSpec, VpSubmission, VpVerificationReceipt,
    authorize_challenge_transcript, current_unix_secs, token_exchange_transcript,
    verify_dpop_proof, verify_keri_threshold_signatures, vp_challenge_transcript,
};
use crate::tel::{
    AnchoredTelStatusProof, TelProofError, TelRegistryActor, TelSubmission,
    parse_tel_registry_said, verify_head_not_superseded_in_kel, verify_tel_transition,
};
use crate::witness_pool::{KelResolutionError, WitnessPoolClient};

/// Configuration for a stateless `selo-gateway` edge node.
#[derive(Clone)]
pub struct GatewayConfig {
    /// Socket address on which `App::serve_client_ingress` listens for HTTP/OOBI/OAuth.
    pub listen_addr: SocketAddr,
    /// Primary witness node for `POST /cesr` submissions.
    pub primary_witness: NodeAid,
    /// Witness pool queried independently to completion for OOBI, TEL, and OAuth KEL resolution.
    pub witness_pool: Vec<NodeAid>,
    /// Minimum independently verified witness responses required (`None` defaults to majority).
    pub min_witness_quorum: Option<NonZeroUsize>,
    /// Registrar node for `/handles/{handle}` resolution.
    pub registrar: NodeAid,
    /// Gateway `EdDSA` JWT issuer & signing key.
    pub token_signer: GatewayTokenSigner,
    /// Registered OAuth 2.1 clients and their exact allowed redirect URIs.
    pub registered_clients: Vec<RegisteredClient>,
}

/// Shared cloneable Axum state referencing strictly typed Bombay actor/remote handles.
pub struct GatewayRouterState<Id: MeshIdentity + 'static> {
    witness: RemoteRef<WitnessIngress, Id>,
    witness_pool: WitnessPoolClient<Id>,
    registrar: RemoteRef<RegistrarIngress, Id>,
    oauth: ActorRef<OAuthLedgerActor>,
    tel: ActorRef<TelRegistryActor>,
    signer: GatewayTokenSigner,
}

impl<Id: MeshIdentity + 'static> Clone for GatewayRouterState<Id> {
    fn clone(&self) -> Self {
        Self {
            witness: self.witness.clone(),
            witness_pool: self.witness_pool.clone(),
            registrar: self.registrar.clone(),
            oauth: self.oauth.clone(),
            tel: self.tel.clone(),
            signer: self.signer.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> GatewayRouterState<Id> {
    /// Construct gateway router state from live Bombay remote/local handles.
    #[must_use]
    pub const fn new(
        witness: RemoteRef<WitnessIngress, Id>,
        witness_pool: WitnessPoolClient<Id>,
        registrar: RemoteRef<RegistrarIngress, Id>,
        oauth: ActorRef<OAuthLedgerActor>,
        tel: ActorRef<TelRegistryActor>,
        signer: GatewayTokenSigner,
    ) -> Self {
        Self {
            witness,
            witness_pool,
            registrar,
            oauth,
            tel,
            signer,
        }
    }
}

#[derive(Serialize)]
struct GatewayErrorBody {
    error: &'static str,
}

fn error_response(status: StatusCode, message: &'static str) -> Response {
    (status, Json(GatewayErrorBody { error: message })).into_response()
}

fn kel_error_response(err: KelResolutionError) -> Response {
    match err {
        KelResolutionError::NotFound => error_response(StatusCode::NOT_FOUND, "AID not found"),
        KelResolutionError::Conflict => {
            error_response(StatusCode::BAD_GATEWAY, "witness pool KEL conflict")
        }
        KelResolutionError::BackendUnavailable => {
            error_response(StatusCode::BAD_GATEWAY, "witness pool unavailable")
        }
        KelResolutionError::Overloaded => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway verification pool overloaded",
        ),
    }
}

fn oauth_error_response(err: &OAuthError) -> Response {
    match err {
        OAuthError::Dpop(_) | OAuthError::InvalidProofSignature { .. } => {
            error_response(StatusCode::UNAUTHORIZED, "authentication proof rejected")
        }
        OAuthError::InvalidDelegationProof { .. } | OAuthError::StaleKeyState => {
            error_response(StatusCode::FORBIDDEN, "delegation or key state rejected")
        }
        OAuthError::CapacityExceeded => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "gateway at capacity")
        }
        OAuthError::SigningFailed { .. }
        | OAuthError::EntropyUnavailable { .. }
        | OAuthError::ClockUnavailable => {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "gateway internal error")
        }
        OAuthError::MissingOrInvalidPkceChallenge { .. }
        | OAuthError::UnsupportedCodeChallengeMethod { .. }
        | OAuthError::InvalidPkceVerifier
        | OAuthError::UnregisteredClient
        | OAuthError::InvalidAuthorizationCode
        | OAuthError::AuthorizationBindingMismatch
        | OAuthError::InvalidChallenge => {
            error_response(StatusCode::BAD_REQUEST, "invalid OAuth request")
        }
    }
}

fn tel_error_response(err: &TelProofError) -> Response {
    match err {
        TelProofError::InvalidTelEvent { .. } | TelProofError::UnanchoredTimelinessProof { .. } => {
            error_response(StatusCode::BAD_REQUEST, "invalid or unanchored TEL event")
        }
        TelProofError::RollbackOrForkRejected { .. } => {
            error_response(StatusCode::CONFLICT, "TEL rollback or fork rejected")
        }
        TelProofError::Superseded { .. } => {
            error_response(StatusCode::CONFLICT, "TEL subject superseded by newer head")
        }
        TelProofError::NotFound { .. } => {
            error_response(StatusCode::NOT_FOUND, "TEL status record not found")
        }
        TelProofError::CapacityExceeded => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "TEL registry at capacity")
        }
    }
}

#[derive(Deserialize)]
struct AuthorizeHttpRequest {
    challenge_nonce: String,
    client_id: String,
    redirect_uri: String,
    subject_aid: String,
    #[serde(default)]
    presented_tip_said: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    signatures_qb64: Vec<String>,
}

#[derive(Deserialize)]
struct TokenHttpRequest {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    challenge_nonce: Option<String>,
    #[serde(default)]
    root_aid: Option<String>,
    #[serde(default)]
    delegate_aid: Option<String>,
    #[serde(default)]
    delegate_signatures_qb64: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct VpChallengeHttpRequest {
    audience: String,
}

#[derive(Serialize)]
struct CesrSubmissionAck {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_b64: Option<String>,
}

async fn openid_config_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
) -> Response {
    Json(state.signer.openid_configuration()).into_response()
}

async fn jwks_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
) -> Response {
    Json(state.signer.jwks_document()).into_response()
}

async fn post_cesr_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|val| val.to_str().ok());
    if let Err(CesrHttpError::UnsupportedMediaType) = validate_cesr_content_type(content_type) {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/cesr",
        );
    }

    let mut attachments = headers.get_all(CESR_ATTACHMENT_HEADER).iter();
    let attachment = attachments.next().map(HeaderValue::as_bytes);
    if attachments.next().is_some() {
        return error_response(StatusCode::BAD_REQUEST, "duplicate CESR-ATTACHMENT header");
    }

    let frame = match combine_cesr_body_and_attachment(&body, attachment) {
        Ok(frame) => frame,
        Err(_err) => return error_response(StatusCode::BAD_REQUEST, "invalid CESR frame"),
    };
    match state.witness.submit(frame).await {
        Ok(Ok(WitnessAck::Receipted { receipt })) => Json(CesrSubmissionAck {
            status: "receipted",
            receipt_b64: Some(URL_SAFE_NO_PAD.encode(receipt.as_bytes())),
        })
        .into_response(),
        Ok(Ok(WitnessAck::Escrowed { .. })) => (
            StatusCode::ACCEPTED,
            Json(CesrSubmissionAck {
                status: "escrowed",
                receipt_b64: None,
            }),
        )
            .into_response(),
        Ok(Err(_refusal)) => error_response(StatusCode::BAD_REQUEST, "witness refused event"),
        Err(_err) => error_response(StatusCode::BAD_GATEWAY, "witness mesh unavailable"),
    }
}

async fn oobi_witness_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath(raw_aid): HttpPath<String>,
) -> Response {
    let Ok(subject) = ControllerAid::parse(&raw_aid) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid controller AID");
    };
    let resolved = match state.witness_pool.resolve_verified_kel(&subject).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let mut stream = Vec::new();
    for frame in &resolved.frames {
        stream.extend_from_slice(frame.as_bytes());
    }
    let mut response = Response::new(bombay::http::axum::body::Body::from(stream));
    *response.status_mut() = StatusCode::OK;
    let _ = response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CESR_CONTENT_TYPE),
    );
    response
}

async fn resolve_handle_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath(raw_handle): HttpPath<String>,
) -> Response {
    let Ok(handle) = NormalizedHandle::parse(&raw_handle) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid handle syntax");
    };
    match state.registrar.resolve_handle(handle).await {
        Ok(Ok(HandleResolution::Claimed { record })) => Json(record).into_response(),
        Ok(Ok(HandleResolution::Unclaimed)) => {
            error_response(StatusCode::NOT_FOUND, "handle is not claimed")
        }
        Ok(Err(_refusal)) => error_response(StatusCode::BAD_REQUEST, "registrar refused query"),
        Err(_err) => error_response(StatusCode::BAD_GATEWAY, "registrar mesh unavailable"),
    }
}

async fn record_tel_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(submission): Json<TelSubmission>,
) -> Response {
    let registry_said = match parse_tel_registry_said(&submission.tel_event_json) {
        Ok(said) => said,
        Err(err) => return tel_error_response(&err),
    };
    let existing = match state.tel.registry_head_snapshot(registry_said).await {
        Ok(snapshot) => snapshot,
        Err(_err) => {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "TEL actor unavailable");
        }
    };
    let resolved = match state
        .witness_pool
        .resolve_verified_kel(&submission.issuer_aid)
        .await
    {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let verified_kel = resolved.verified;
    let verified_transition = match state
        .witness_pool
        .run_bounded(move || {
            verify_tel_transition(
                &submission,
                &verified_kel,
                existing.as_ref(),
                VerificationPolicy::standard(),
            )
        })
        .await
    {
        Ok(Ok(transition)) => transition,
        Ok(Err(err)) => return tel_error_response(&err),
        Err(err) => return kel_error_response(err),
    };
    match state
        .tel
        .commit_verified_transition(verified_transition)
        .await
    {
        Ok(Ok(record)) => (StatusCode::CREATED, Json(record)).into_response(),
        Ok(Err(err)) => tel_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "TEL actor unavailable"),
    }
}

async fn tel_status_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath((registry_said, subject_said)): HttpPath<(String, String)>,
) -> Response {
    let hit = match state
        .tel
        .lookup_tel_event(registry_said, subject_said)
        .await
    {
        Ok(Ok(hit)) => hit,
        Ok(Err(err)) => return tel_error_response(&err),
        Err(_err) => {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "TEL actor unavailable");
        }
    };
    let resolved = match state
        .witness_pool
        .resolve_verified_kel(&hit.head.issuer_aid)
        .await
    {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    // H1: Fail closed with 409 Conflict if the issuer's live witness-verified KEL ALREADY
    // seals a newer TEL transition (s > hit.head.tel_sn), even after gateway restart or on a
    // replica that never received the revocation event!
    if let Err(err) = verify_head_not_superseded_in_kel(&resolved.verified, &hit.head) {
        return tel_error_response(&err);
    }
    let anchoring_kel_frames_b64 = resolved
        .frames
        .iter()
        .map(|frame| URL_SAFE_NO_PAD.encode(frame.as_bytes()))
        .collect();
    let delegator_kel_chains_b64 = resolved
        .delegator_chain_frames
        .iter()
        .map(|chain| {
            chain
                .iter()
                .map(|frame| URL_SAFE_NO_PAD.encode(frame.as_bytes()))
                .collect()
        })
        .collect();
    Json(AnchoredTelStatusProof {
        tel: hit.head,
        registry_chain_json: hit.registry_chain_json,
        anchoring_kel_frames_b64,
        delegator_kel_chains_b64,
    })
    .into_response()
}

async fn oauth_authorize_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(req): Json<AuthorizeHttpRequest>,
) -> Response {
    let Some(raw_method) = req.code_challenge_method.as_deref() else {
        return oauth_error_response(&OAuthError::MissingOrInvalidPkceChallenge {
            reason: String::from("code_challenge_method missing"),
        });
    };
    if let Err(err) = PkceChallengeMethod::parse(raw_method) {
        return oauth_error_response(&err);
    }
    let Some(raw_challenge) = req.code_challenge else {
        return oauth_error_response(&OAuthError::MissingOrInvalidPkceChallenge {
            reason: String::from("code_challenge missing"),
        });
    };
    let pkce_challenge = match PkceS256Challenge::parse(raw_challenge) {
        Ok(challenge) => challenge,
        Err(err) => return oauth_error_response(&err),
    };
    let Ok(subject) = ControllerAid::parse(&req.subject_aid) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid subject AID");
    };
    match state
        .oauth
        .validate_client(req.client_id.clone(), Some(req.redirect_uri.clone()))
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
    // M-C: verify stateless challenge MAC + non-consumption BEFORE hitting witness pool!
    match state
        .oauth
        .check_challenge_unused(
            req.challenge_nonce.clone(),
            state.signer.issuer().to_owned(),
        )
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }

    // H1/H4/H5: resolve authoritative KEL from witnesses and verify threshold signature off-actor!
    let resolved = match state.witness_pool.resolve_verified_kel(&subject).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    if let Some(claimed_tip) = req.presented_tip_said.as_deref()
        && claimed_tip != resolved.tip_said.to_qb64()
    {
        return oauth_error_response(&OAuthError::StaleKeyState);
    }
    let transcript = authorize_challenge_transcript(
        &req.challenge_nonce,
        state.signer.issuer(),
        &req.client_id,
        &req.redirect_uri,
        pkce_challenge.as_str(),
        &req.subject_aid,
    );
    let sigs = req.signatures_qb64;
    let verified_kel = resolved.verified;
    match state
        .witness_pool
        .run_bounded(move || {
            verify_keri_threshold_signatures(&verified_kel, transcript.as_bytes(), &sigs)
        })
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(err) => return kel_error_response(err),
    }

    let spec = VerifiedAuthorizationCodeSpec {
        challenge_nonce: req.challenge_nonce,
        client_id: req.client_id,
        redirect_uri: req.redirect_uri,
        subject,
        key_state_said: resolved.tip_said,
        pkce_challenge,
    };
    match state
        .oauth
        .issue_authenticated_authorization_code(spec)
        .await
    {
        Ok(Ok(issued)) => Json(issued).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
}

async fn handle_token_exchange<Id: MeshIdentity + 'static>(
    state: &GatewayRouterState<Id>,
    req: TokenHttpRequest,
    dpop: crate::oauth::DpopProofClaims,
) -> Response {
    let (Some(client_id), Some(challenge_nonce), Some(raw_root), Some(raw_delegate), Some(sigs)) = (
        req.client_id,
        req.challenge_nonce,
        req.root_aid,
        req.delegate_aid,
        req.delegate_signatures_qb64,
    ) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "token-exchange requires client_id, challenge_nonce, root_aid, delegate_aid, and delegate_signatures_qb64",
        );
    };
    let Ok(root_aid) = ControllerAid::parse(&raw_root) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid root_aid");
    };
    let Ok(delegate_controller_aid) = ControllerAid::parse(&raw_delegate) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid delegate_aid");
    };
    let Ok(delegate_aid) = DeviceNodeAid::new(delegate_controller_aid.as_identifier().clone())
    else {
        return error_response(StatusCode::BAD_REQUEST, "invalid delegate device AID");
    };
    match state.oauth.validate_client(client_id.clone(), None).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
    // M-C: verify stateless challenge MAC + non-consumption BEFORE hitting witness pool!
    match state
        .oauth
        .check_challenge_unused(challenge_nonce.clone(), state.signer.issuer().to_owned())
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }

    // H2/H4/H5: resolve BOTH authoritative KELs from witnesses, verify delegation chain, and
    // verify delegate threshold signature binding dpop.jkt!
    let root_resolved = match state.witness_pool.resolve_verified_kel(&root_aid).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let delegate_resolved = match state
        .witness_pool
        .resolve_verified_delegated_kel(&delegate_controller_aid, root_resolved.verified.clone())
        .await
    {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let transcript = token_exchange_transcript(
        &challenge_nonce,
        state.signer.issuer(),
        &client_id,
        &dpop.jkt,
        &raw_root,
        &raw_delegate,
    );
    let root_kel = root_resolved.verified;
    let delegate_kel = delegate_resolved.verified;
    match state
        .witness_pool
        .run_bounded(move || {
            let verifier = Verifier::new(VerificationPolicy::standard());
            let _chain = verifier
                .verify_delegation_chain(&delegate_kel, &[&root_kel])
                .map_err(|err| OAuthError::InvalidDelegationProof {
                    reason: err.to_string(),
                })?;
            verify_keri_threshold_signatures(&delegate_kel, transcript.as_bytes(), &sigs)
        })
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(err) => return kel_error_response(err),
    }

    let spec = VerifiedTokenExchangeSpec {
        challenge_nonce,
        client_id,
        root_aid,
        key_state_said: root_resolved.tip_said,
        delegate_aid,
        dpop,
    };
    match state.oauth.complete_delegated_token_exchange(spec).await {
        Ok(Ok(token)) => Json(token).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
}

async fn oauth_token_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    headers: HeaderMap,
    Json(req): Json<TokenHttpRequest>,
) -> Response {
    // L5: RFC 9449 §4.3 requires rejecting requests with missing OR duplicate DPoP headers.
    let mut dpop_headers = headers.get_all("dpop").iter();
    let Some(first_dpop) = dpop_headers.next() else {
        return error_response(StatusCode::UNAUTHORIZED, "missing DPoP header");
    };
    if dpop_headers.next().is_some() {
        return error_response(StatusCode::UNAUTHORIZED, "duplicate DPoP header");
    }
    let Ok(dpop_raw) = first_dpop.to_str() else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid DPoP header");
    };
    let now = match current_unix_secs() {
        Ok(now) => now,
        Err(err) => return oauth_error_response(&err),
    };
    let expected_uri = format!("{}/oauth/token", state.signer.issuer());
    let dpop = match verify_dpop_proof(dpop_raw, "POST", &expected_uri, now) {
        Ok(claims) => claims,
        Err(err) => return oauth_error_response(&OAuthError::Dpop(err)),
    };

    match req.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(client_id), Some(redirect_uri), Some(code_verifier)) =
                (req.code, req.client_id, req.redirect_uri, req.code_verifier)
            else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "authorization_code grant requires code, client_id, redirect_uri, and code_verifier",
                );
            };
            let redeem = RedeemAuthorizationCode {
                code,
                client_id,
                redirect_uri,
                code_verifier,
                dpop,
            };
            match state.oauth.redeem_authorization_code(redeem).await {
                Ok(Ok(token)) => Json(token).into_response(),
                Ok(Err(err)) => oauth_error_response(&err),
                Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
            }
        }
        TOKEN_EXCHANGE_GRANT_TYPE => handle_token_exchange(&state, req, dpop).await,
        _ => error_response(StatusCode::BAD_REQUEST, "unsupported grant_type"),
    }
}

async fn vp_challenge_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(req): Json<VpChallengeHttpRequest>,
) -> Response {
    match state.oauth.issue_challenge(req.audience).await {
        Ok(Ok(challenge)) => Json(challenge).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
}

async fn vp_verify_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(submission): Json<VpSubmission>,
) -> Response {
    let Ok(presenter) = ControllerAid::parse(&submission.presenter_aid) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid presenter AID");
    };
    // M-C: verify stateless challenge MAC + non-consumption BEFORE hitting witness pool!
    match state
        .oauth
        .check_challenge_unused(submission.nonce.clone(), submission.audience.clone())
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }

    let resolved = match state.witness_pool.resolve_verified_kel(&presenter).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    if let Some(claimed_tip) = submission.presented_tip_said.as_deref()
        && claimed_tip != resolved.tip_said.to_qb64()
    {
        return oauth_error_response(&OAuthError::StaleKeyState);
    }

    let transcript = vp_challenge_transcript(
        &submission.nonce,
        &submission.audience,
        &submission.presenter_aid,
    );
    let sigs = submission.signatures_qb64;
    let verified_kel = resolved.verified;
    match state
        .witness_pool
        .run_bounded(move || {
            verify_keri_threshold_signatures(&verified_kel, transcript.as_bytes(), &sigs)
        })
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(err) => return kel_error_response(err),
    }

    match state
        .oauth
        .consume_vp_challenge(submission.nonce.clone(), submission.audience)
        .await
    {
        Ok(Ok(())) => Json(VpVerificationReceipt {
            presenter_aid: submission.presenter_aid,
            key_state_said: resolved.tip_said.to_qb64(),
            nonce: submission.nonce,
        })
        .into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
}

/// Build the stateless Axum [`Router`] for `selo-gateway`.
pub fn build_gateway_router<Id: MeshIdentity + 'static>(state: GatewayRouterState<Id>) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(openid_config_endpoint::<Id>),
        )
        .route("/.well-known/jwks.json", get(jwks_endpoint::<Id>))
        .route("/cesr", post(post_cesr_endpoint::<Id>))
        .route("/oobi/{aid}/witness", get(oobi_witness_endpoint::<Id>))
        .route("/handles/{handle}", get(resolve_handle_endpoint::<Id>))
        .route("/tel/events", post(record_tel_endpoint::<Id>))
        .route(
            "/tel/{registry_said}/status/{subject_said}",
            get(tel_status_endpoint::<Id>),
        )
        .route("/oauth/authorize", post(oauth_authorize_endpoint::<Id>))
        .route("/oauth/token", post(oauth_token_endpoint::<Id>))
        .route("/vp/challenge", post(vp_challenge_endpoint::<Id>))
        .route("/vp/verify", post(vp_verify_endpoint::<Id>))
        .with_state(state)
}

/// Failure starting or serving `selo-gateway` over Bombay `BA-13` `App::serve_client_ingress`.
#[derive(Debug, thiserror::Error)]
pub enum GatewayServeError {
    /// Witness pool configuration was invalid (empty or duplicate entries after normalization).
    #[error("gateway witness pool configuration invalid: {reason}")]
    InvalidWitnessPool {
        /// Diagnostic description.
        reason: String,
    },
    /// Bombay client-ingress server failed to start, bind, enforce `NetworkLayout::Client`,
    /// or shut down cleanly.
    #[error("Bombay client-ingress server error: {0}")]
    Serve(#[from] ServeError),
}

/// Run the stateless `selo-gateway` HTTP edge using Bombay `BA-13`
/// [`App::serve_client_ingress`].
///
/// # Errors
/// Returns [`GatewayServeError`] if `witness_pool` is empty, `identity` is not
/// `NetworkLayout::Client`, binding fails, or serving/shutdown fails.
pub async fn serve_gateway<Id>(config: GatewayConfig, identity: Id) -> Result<(), GatewayServeError>
where
    Id: MeshIdentity + 'static,
{
    let GatewayConfig {
        listen_addr,
        primary_witness,
        witness_pool,
        min_witness_quorum,
        registrar,
        token_signer,
        registered_clients,
    } = config;
    let mut pool_targets = Vec::new();
    for target in witness_pool {
        if !pool_targets.contains(&target) {
            pool_targets.push(target);
        }
    }
    if pool_targets.is_empty() {
        return Err(GatewayServeError::InvalidWitnessPool {
            reason: String::from("witness_pool must contain at least one witness NodeAid"),
        });
    }
    if let Some(quorum) = min_witness_quorum
        && quorum.get() > pool_targets.len()
    {
        return Err(GatewayServeError::InvalidWitnessPool {
            reason: format!(
                "min_witness_quorum ({}) exceeds unique witness_pool size ({})",
                quorum.get(),
                pool_targets.len()
            ),
        });
    }
    let signer_for_router = token_signer.clone();
    let app = App::new()
        .identity(identity)
        .actor(OAuthLedgerActor::new(token_signer, registered_clients))
        .actor(TelRegistryActor::default());
    app.serve_client_ingress(listen_addr, move |running| {
        let witness = running.remote::<WitnessIngress>(primary_witness);
        let pool_refs: Vec<RemoteRef<WitnessIngress, Id>> = pool_targets
            .into_iter()
            .map(|peer| running.remote::<WitnessIngress>(peer))
            .collect();
        let pool = WitnessPoolClient::new(pool_refs, min_witness_quorum);
        let registrar_ref = running.remote::<RegistrarIngress>(registrar);
        let oauth = running.actor::<OAuthLedgerActor, _>();
        let tel = running.actor::<TelRegistryActor, _>();
        let state =
            GatewayRouterState::new(witness, pool, registrar_ref, oauth, tel, signer_for_router);
        build_gateway_router(state)
    })
    .await?;
    Ok(())
}
