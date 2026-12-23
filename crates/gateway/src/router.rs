//! Stateless Axum HTTP router and Bombay `BA-13` `App::serve_client_ingress` wiring
//! for `selo-gateway` (outbound-only `NetworkLayout::Client`, zero `.expose()`d actors,
//! zero local database).

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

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
use bombay::remote::{MeshIdentity, RemoteFanOutRef, RemoteRef};
use bytes::Bytes;
use selo_actors::{RegistrarIngress, WitnessIngress};
use selo_bombay::{
    HandleResolution, KelRange, KelRangeLimit, KelRangeQuery, NormalizedHandle, WitnessAck,
};
use selo_core::{ControllerAid, EventSaid, SequenceNo};
use serde::{Deserialize, Serialize};

use crate::cesr_http::{
    CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, combine_cesr_body_and_attachment,
};
use crate::oauth::{
    AuthorizationCodeSpec, GatewayTokenSigner, OAuthError, OAuthLedgerActor, PkceChallengeMethod,
    PkceS256Challenge, RedeemAuthorizationCode, TOKEN_EXCHANGE_GRANT_TYPE, TokenExchangeSpec,
    VpSubmission, verify_dpop_proof,
};
use crate::tel::{AnchoredTelStatusProof, TelRegistryActor, TelSubmission};

/// Configuration for a stateless `selo-gateway` edge node.
#[derive(Clone)]
pub struct GatewayConfig {
    /// Socket address on which `App::serve_client_ingress` listens for HTTP/OOBI/OAuth.
    pub listen_addr: SocketAddr,
    /// Primary witness node for `POST /cesr` submissions.
    pub primary_witness: NodeAid,
    /// Witness pool queried via read-only `RemoteFanOutRef<WitnessIngress>` for OOBI & TEL proofs.
    pub witness_pool: Vec<NodeAid>,
    /// Registrar node for `/handles/{handle}` resolution.
    pub registrar: NodeAid,
    /// Gateway `EdDSA` JWT issuer & signing key.
    pub token_signer: GatewayTokenSigner,
}

/// Shared cloneable Axum state referencing strictly typed Bombay actor/remote handles.
pub struct GatewayRouterState<Id: MeshIdentity + 'static> {
    witness: RemoteRef<WitnessIngress, Id>,
    witness_pool: Option<RemoteFanOutRef<WitnessIngress, Id>>,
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
        witness_pool: Option<RemoteFanOutRef<WitnessIngress, Id>>,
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

    async fn query_best_kel_range(&self, query: KelRangeQuery) -> Result<Option<KelRange>, String> {
        if let Some(pool) = &self.witness_pool {
            let outcome = pool
                .query_kel_range(query)
                .await
                .map_err(|err| err.to_string())?;
            return Ok(outcome
                .replies
                .into_iter()
                .filter_map(|reply| reply.output.ok())
                .max_by_key(|range| range.frames().frames().len()));
        }
        match self.witness.query_kel_range(query).await {
            Ok(Ok(range)) => Ok(Some(range)),
            Ok(Err(_refusal)) => Ok(None),
            Err(err) => Err(err.to_string()),
        }
    }
}

#[derive(Serialize)]
struct GatewayErrorBody {
    error: String,
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(GatewayErrorBody {
            error: message.into(),
        }),
    )
        .into_response()
}

fn oauth_error_response(err: &OAuthError) -> Response {
    let status = match err {
        OAuthError::Dpop(_) | OAuthError::InvalidVpSignature { .. } => StatusCode::UNAUTHORIZED,
        OAuthError::InvalidDelegationProof { .. } => StatusCode::FORBIDDEN,
        OAuthError::SigningFailed { .. } | OAuthError::ClockUnavailable => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        OAuthError::MissingOrInvalidPkceChallenge
        | OAuthError::UnsupportedCodeChallengeMethod { .. }
        | OAuthError::InvalidPkceVerifier
        | OAuthError::InvalidAuthorizationCode
        | OAuthError::AuthorizationBindingMismatch
        | OAuthError::InvalidVpChallenge => StatusCode::BAD_REQUEST,
    };
    error_response(status, err.to_string())
}

#[derive(Deserialize)]
struct AuthorizeHttpRequest {
    client_id: String,
    redirect_uri: String,
    subject_aid: String,
    key_state_said: String,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

#[derive(Deserialize)]
struct TokenHttpRequest {
    grant_type: String,
    code: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    root_kel_b64: Option<String>,
    delegate_kel_b64: Option<String>,
}

#[derive(Deserialize)]
struct VpChallengeHttpRequest {
    audience: String,
}

#[derive(Serialize)]
struct CesrSubmitSummary {
    status: &'static str,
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

async fn cesr_submit_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let attachment = headers
        .get(CESR_ATTACHMENT_HEADER)
        .map(HeaderValue::as_bytes);
    let frame = match combine_cesr_body_and_attachment(&body, attachment) {
        Ok(frame) => frame,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };
    match state.witness.submit(frame).await {
        Ok(Ok(WitnessAck::Receipted { receipt })) => (
            StatusCode::OK,
            Json(CesrSubmitSummary {
                status: "receipted",
                receipt_b64: Some(URL_SAFE_NO_PAD.encode(receipt.as_bytes())),
            }),
        )
            .into_response(),
        Ok(Ok(WitnessAck::Escrowed { .. })) => (
            StatusCode::ACCEPTED,
            Json(CesrSubmitSummary {
                status: "escrowed",
                receipt_b64: None,
            }),
        )
            .into_response(),
        Ok(Err(refusal)) => error_response(StatusCode::CONFLICT, format!("{refusal:?}")),
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

async fn oobi_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath((aid_raw, role)): HttpPath<(String, String)>,
) -> Response {
    if !matches!(role.as_str(), "witness" | "controller" | "agent") {
        return error_response(StatusCode::BAD_REQUEST, "unsupported OOBI role");
    }
    let subject = match ControllerAid::parse(&aid_raw) {
        Ok(aid) => aid,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let Ok(limit) = KelRangeLimit::new(64) else {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid range limit");
    };
    let query = KelRangeQuery {
        subject,
        from_sn: SequenceNo::new(0),
        limit,
    };
    let best_range = match state.query_best_kel_range(query).await {
        Ok(Some(range)) => range,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "AID not found on witness pool"),
        Err(err) => return error_response(StatusCode::BAD_GATEWAY, err),
    };
    let mut stream = Vec::new();
    for frame in best_range.frames().frames() {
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
    let handle = match NormalizedHandle::parse(&raw_handle) {
        Ok(handle) => handle,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };
    match state.registrar.resolve_handle(handle).await {
        Ok(Ok(HandleResolution::Claimed { record })) => Json(record).into_response(),
        Ok(Ok(HandleResolution::Unclaimed)) => {
            error_response(StatusCode::NOT_FOUND, "handle is not claimed")
        }
        Ok(Err(refusal)) => error_response(StatusCode::BAD_REQUEST, format!("{refusal:?}")),
        Err(err) => error_response(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

async fn record_tel_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(submission): Json<TelSubmission>,
) -> Response {
    match state.tel.record_tel_event(submission).await {
        Ok(Ok(record)) => (StatusCode::CREATED, Json(record)).into_response(),
        Ok(Err(err)) => error_response(StatusCode::BAD_REQUEST, err.to_string()),
        Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn tel_status_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath((registry_said, subject_said)): HttpPath<(String, String)>,
) -> Response {
    let tel = match state
        .tel
        .lookup_tel_event(registry_said, subject_said)
        .await
    {
        Ok(Ok(record)) => record,
        Ok(Err(err)) => return error_response(StatusCode::NOT_FOUND, err.to_string()),
        Err(err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let Ok(limit) = KelRangeLimit::new(64) else {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid range limit");
    };
    let query = KelRangeQuery {
        subject: tel.issuer_aid.clone(),
        from_sn: SequenceNo::new(0),
        limit,
    };
    let kel_range = match state.query_best_kel_range(query).await {
        Ok(Some(range)) => range,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "issuer anchoring KEL not found on witness pool",
            );
        }
        Err(err) => return error_response(StatusCode::BAD_GATEWAY, err),
    };
    let anchoring_kel_frames_b64 = kel_range
        .frames()
        .frames()
        .iter()
        .map(|frame| URL_SAFE_NO_PAD.encode(frame.as_bytes()))
        .collect();
    let proof = AnchoredTelStatusProof {
        tel,
        anchoring_kel_frames_b64,
    };
    Json(proof).into_response()
}

async fn oauth_authorize_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(req): Json<AuthorizeHttpRequest>,
) -> Response {
    let Some(raw_method) = req.code_challenge_method.as_deref() else {
        return oauth_error_response(&OAuthError::MissingOrInvalidPkceChallenge);
    };
    if let Err(err) = PkceChallengeMethod::parse(raw_method) {
        return oauth_error_response(&err);
    }
    let Some(raw_challenge) = req.code_challenge else {
        return oauth_error_response(&OAuthError::MissingOrInvalidPkceChallenge);
    };
    let pkce_challenge = match PkceS256Challenge::parse(raw_challenge) {
        Ok(challenge) => challenge,
        Err(err) => return oauth_error_response(&err),
    };
    let subject = match ControllerAid::parse(&req.subject_aid) {
        Ok(aid) => aid,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let key_state_said = match EventSaid::parse(&req.key_state_said) {
        Ok(said) => said,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let spec = AuthorizationCodeSpec {
        client_id: req.client_id,
        redirect_uri: req.redirect_uri,
        subject,
        key_state_said,
        pkce_challenge,
    };
    match state.oauth.issue_authorization_code(spec).await {
        Ok(Ok(issued)) => Json(issued).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn oauth_token_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    headers: HeaderMap,
    Json(req): Json<TokenHttpRequest>,
) -> Response {
    let now_unix = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs(),
        Err(_) => return oauth_error_response(&OAuthError::ClockUnavailable),
    };
    let Some(dpop_raw) = headers.get("dpop").and_then(|val| val.to_str().ok()) else {
        return error_response(StatusCode::UNAUTHORIZED, "missing mandatory DPoP header");
    };
    let token_uri = format!(
        "{}/oauth/token",
        state.signer.issuer().trim_end_matches('/')
    );
    let dpop = match verify_dpop_proof(dpop_raw, "POST", &token_uri, now_unix) {
        Ok(claims) => claims,
        Err(err) => return oauth_error_response(&OAuthError::Dpop(err)),
    };

    if req.grant_type == "authorization_code" {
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
        return match state.oauth.redeem_authorization_code(redeem).await {
            Ok(Ok(token)) => Json(token).into_response(),
            Ok(Err(err)) => oauth_error_response(&err),
            Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        };
    }

    if req.grant_type == TOKEN_EXCHANGE_GRANT_TYPE {
        let (Some(root_b64), Some(delegate_b64)) = (req.root_kel_b64, req.delegate_kel_b64) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "token-exchange grant requires root_kel_b64 and delegate_kel_b64",
            );
        };
        let (Ok(root_kel_cesr), Ok(delegate_kel_cesr)) = (
            URL_SAFE_NO_PAD.decode(root_b64.as_bytes()),
            URL_SAFE_NO_PAD.decode(delegate_b64.as_bytes()),
        ) else {
            return error_response(StatusCode::BAD_REQUEST, "invalid base64url KEL stream");
        };
        let spec = TokenExchangeSpec {
            root_kel_cesr,
            delegate_kel_cesr,
            dpop,
        };
        return match state.oauth.exchange_delegated_token(spec).await {
            Ok(Ok(token)) => Json(token).into_response(),
            Ok(Err(err)) => oauth_error_response(&err),
            Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        };
    }

    error_response(StatusCode::BAD_REQUEST, "unsupported OAuth grant_type")
}

async fn vp_challenge_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(req): Json<VpChallengeHttpRequest>,
) -> Response {
    match state.oauth.issue_vp_challenge(req.audience).await {
        Ok(Ok(challenge)) => Json(challenge).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn vp_verify_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(submission): Json<VpSubmission>,
) -> Response {
    match state.oauth.verify_vp_submission(submission).await {
        Ok(Ok(receipt)) => Json(receipt).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

/// Build the complete Axum [`Router`] for `selo-gateway`.
pub fn build_gateway_router<Id: MeshIdentity + 'static>(state: GatewayRouterState<Id>) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(openid_config_endpoint::<Id>),
        )
        .route("/.well-known/jwks.json", get(jwks_endpoint::<Id>))
        .route("/cesr", post(cesr_submit_endpoint::<Id>))
        .route("/oobi/{aid}/{role}", get(oobi_endpoint::<Id>))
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

/// Failure starting or serving [`serve_gateway`].
#[derive(Debug, thiserror::Error)]
pub enum GatewayServeError {
    /// Bombay `App::serve_client_ingress` bind, layout, startup, serving, or shutdown failed.
    #[error("Bombay client ingress serve failed: {0}")]
    Serve(#[from] ServeError),
}

/// Run stateless `selo-gateway` via Bombay `BA-13` [`App::serve_client_ingress`].
///
/// Compile-time guaranteed to expose zero mesh actors (`NoExposedActors`) and runtime
/// verified to join the mesh strictly as `NetworkLayout::Client`.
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
        registrar,
        token_signer,
    } = config;
    let mut pool_targets = Vec::new();
    for target in witness_pool {
        if !pool_targets.contains(&target) {
            pool_targets.push(target);
        }
    }
    if pool_targets.is_empty() {
        pool_targets.push(primary_witness.clone());
    }
    let signer_for_router = token_signer.clone();
    let app = App::new()
        .identity(identity)
        .actor(OAuthLedgerActor::new(token_signer))
        .actor(TelRegistryActor::default());
    app.serve_client_ingress(listen_addr, move |running| {
        let witness = running.remote::<WitnessIngress>(primary_witness);
        let pool = running.remote_fan_out::<WitnessIngress>(pool_targets).ok();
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
