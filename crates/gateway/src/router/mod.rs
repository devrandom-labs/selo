//! Stateless Axum HTTP router and Bombay `BA-13` `App::serve_client_ingress` wiring
//! for `selo-gateway` (outbound-only `NetworkLayout::Client`, zero `.expose()`d actors,
//! zero local database).
//!
//! Resolves full, independently paged, receipt-pooled, `selo-verify`-verified KELs from the
//! witness quorum (supporting `toad >= 1` and delegated `dip` AIDs), enforces pre-KEL
//! stateless challenge MAC checks (`M-C`), and delegates all Blindable TEL FSM transitions
//! to `selo-verify`.

mod oauth_endpoints;
mod standing;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::ServeError;
use bombay::http::axum::BoxError;
use bombay::http::axum::error_handling::HandleErrorLayer;
use bombay::http::extract::{DefaultBodyLimit, Path as HttpPath, State};
use bombay::http::response::{IntoResponse, Response};
use bombay::http::routing::{get, post};
use bombay::http::types::{HeaderMap, HeaderValue, StatusCode, header};
use bombay::http::{Json, Router};
use bombay::ports::identity::NodeAid;
use bombay::prelude::{ActorRef, App};
use bombay::remote::{MeshIdentity, RemoteRef};
use bytes::Bytes;
use selo_actors::{KelResolutionError, RegistrarIngress, WitnessIngress, WitnessPoolClient};
use selo_bombay::{
    HandleResolution, NormalizedHandle, RegistrarRefusal, WitnessAck, WitnessRefusal,
};
use selo_core::ControllerAid;
use selo_verify::VerificationPolicy;
use serde::Serialize;
use tower::ServiceBuilder;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::timeout::TimeoutLayer;

use crate::cesr_http::{
    CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CesrHttpError, combine_cesr_body_and_attachment,
    validate_cesr_content_type,
};
use crate::oauth::{GatewayTokenSigner, OAuthError, OAuthLedgerActor, RegisteredClient};
use crate::tel::{
    AnchoredTelStatusProof, TelProofError, TelRegistryActor, TelSubmission,
    parse_tel_registry_said, verify_head_not_superseded_in_kel, verify_tel_transition,
};

use self::oauth_endpoints::{
    oauth_authorize_endpoint, oauth_token_endpoint, vp_challenge_endpoint, vp_verify_endpoint,
};
use self::standing::verify_resolved_subject_standing;

/// Default maximum HTTP request body size (`512 KiB`) enforced via Axum [`DefaultBodyLimit`].
pub const DEFAULT_MAX_BODY_BYTES: usize = 512 * 1024;

/// Default end-to-end HTTP request timeout (`30s`) enforced via Tower [`TimeoutLayer`].
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum concurrent in-flight HTTP requests enforced via Tower
/// [`GlobalConcurrencyLimitLayer`].
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;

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
    pub(super) witness_pool: WitnessPoolClient<Id>,
    pub(super) registrar: RemoteRef<RegistrarIngress, Id>,
    pub(super) oauth: ActorRef<OAuthLedgerActor>,
    tel: ActorRef<TelRegistryActor>,
    pub(super) signer: GatewayTokenSigner,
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

pub(super) fn error_response(status: StatusCode, message: &'static str) -> Response {
    (status, Json(GatewayErrorBody { error: message })).into_response()
}

pub(super) fn kel_error_response(err: KelResolutionError) -> Response {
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

pub(super) fn oauth_error_response(err: &OAuthError) -> Response {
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

fn witness_refusal_response(refusal: &WitnessRefusal) -> Response {
    match refusal {
        WitnessRefusal::Duplicitous { .. } => error_response(
            StatusCode::CONFLICT,
            "conflicting event already recorded at sequence number",
        ),
        WitnessRefusal::InvalidEvent => {
            error_response(StatusCode::BAD_REQUEST, "witness rejected invalid event")
        }
        WitnessRefusal::UnknownSubject => {
            error_response(StatusCode::NOT_FOUND, "controller is unknown to witness")
        }
        WitnessRefusal::QuotaExceeded => error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "witness caller quota exceeded",
        ),
        WitnessRefusal::CommitUncertain => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "witness commit outcome uncertain; retry safely",
        ),
        WitnessRefusal::Unavailable => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "witness unavailable")
        }
    }
}

async fn handle_middleware_error(err: BoxError) -> Response {
    if err.is::<tower::timeout::error::Elapsed>() {
        error_response(StatusCode::REQUEST_TIMEOUT, "gateway request timed out")
    } else {
        error_response(StatusCode::SERVICE_UNAVAILABLE, "gateway overloaded")
    }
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
        Ok(Err(refusal)) => witness_refusal_response(&refusal),
        Err(_err) => error_response(StatusCode::BAD_GATEWAY, "witness mesh unavailable"),
    }
}

async fn oobi_role_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    HttpPath((raw_aid, role)): HttpPath<(String, String)>,
) -> Response {
    if !matches!(role.as_str(), "witness" | "controller") {
        return error_response(
            StatusCode::BAD_REQUEST,
            "unsupported OOBI role; expected 'witness' or 'controller'",
        );
    }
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
        Ok(Err(RegistrarRefusal::Unavailable | RegistrarRefusal::CommitUncertain)) => {
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "registrar temporarily unavailable",
            )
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
    if let Err(response) = verify_resolved_subject_standing(&state, &resolved).await {
        return response;
    }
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

/// Build the stateless Axum [`Router`] for `selo-gateway`, enforcing body-size,
/// concurrency, and request-timeout boundaries strictly via standard Axum & Tower layers.
pub fn build_gateway_router<Id: MeshIdentity + 'static>(state: GatewayRouterState<Id>) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(openid_config_endpoint::<Id>),
        )
        .route("/.well-known/jwks.json", get(jwks_endpoint::<Id>))
        .route("/cesr", post(post_cesr_endpoint::<Id>))
        .route("/oobi/{aid}/{role}", get(oobi_role_endpoint::<Id>))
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
        .layer(DefaultBodyLimit::max(DEFAULT_MAX_BODY_BYTES))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(handle_middleware_error))
                .layer(TimeoutLayer::new(DEFAULT_REQUEST_TIMEOUT))
                .layer(GlobalConcurrencyLimitLayer::new(
                    DEFAULT_MAX_CONCURRENT_REQUESTS,
                )),
        )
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
