//! Stateless Axum HTTP router and Bombay `BA-13` `App::serve_client_ingress` wiring
//! for `selo-gateway` (outbound-only `NetworkLayout::Client`, zero `.expose()`d actors,
//! zero local database).
//!
//! Resolves full, paged, `selo-verify`-verified KELs from the witness pool (rejecting
//! truncated or conflicting witness logs fail-closed) and executes all cryptographic
//! signature & delegation checks off the ephemeral [`OAuthLedgerActor`].

use std::net::SocketAddr;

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
    HandleResolution, KelRangeLimit, KelRangeQuery, NormalizedHandle, RangeCompleteness, WitnessAck,
};
use selo_core::{CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, SequenceNo};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;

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
    validate_and_build_tel_record,
};

/// Page size per witness KEL range request (`64` events per page).
const KEL_PAGE_LIMIT: u16 = 64;

/// Upper bound on pages fetched for a single KEL (`256 * 64 = 16,384` events).
const MAX_KEL_PAGES: usize = 256;

/// Configuration for a stateless `selo-gateway` edge node.
#[derive(Clone)]
pub struct GatewayConfig {
    /// Socket address on which `App::serve_client_ingress` listens for HTTP/OOBI/OAuth.
    pub listen_addr: SocketAddr,
    /// Primary witness node for `POST /cesr` submissions.
    pub primary_witness: NodeAid,
    /// Witness pool queried via read-only `RemoteFanOutRef<WitnessIngress>` for OOBI & KEL resolution.
    pub witness_pool: Vec<NodeAid>,
    /// Registrar node for `/handles/{handle}` resolution.
    pub registrar: NodeAid,
    /// Gateway `EdDSA` JWT issuer & signing key.
    pub token_signer: GatewayTokenSigner,
    /// Registered OAuth 2.1 clients and their exact allowed redirect URIs.
    pub registered_clients: Vec<RegisteredClient>,
}

/// Verified full KEL fetched to completion from the witness pool.
struct ResolvedWitnessKel {
    frames: Vec<CesrFrame>,
    verified: VerifiedKel,
    tip_said: EventSaid,
}

#[derive(Clone, Copy)]
enum KelResolutionError {
    NotFound,
    Conflict,
    Truncated,
    BackendUnavailable,
}

/// Shared cloneable Axum state referencing strictly typed Bombay actor/remote handles.
pub struct GatewayRouterState<Id: MeshIdentity + 'static> {
    witness: RemoteRef<WitnessIngress, Id>,
    witness_pool: RemoteFanOutRef<WitnessIngress, Id>,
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
        witness_pool: RemoteFanOutRef<WitnessIngress, Id>,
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

    /// Page `subject`'s KEL frames to completion across the witness pool, rejecting
    /// truncated or empty streams fail-closed.
    async fn fetch_complete_kel_candidates(
        &self,
        subject: &ControllerAid,
    ) -> Result<Vec<Vec<CesrFrame>>, KelResolutionError> {
        let Ok(limit) = KelRangeLimit::new(KEL_PAGE_LIMIT) else {
            return Err(KelResolutionError::BackendUnavailable);
        };
        let mut per_witness: Vec<Vec<CesrFrame>> = Vec::new();
        let mut cursor = SequenceNo::new(0);
        let mut completed = false;

        for _page in 0..MAX_KEL_PAGES {
            let query = KelRangeQuery {
                subject: subject.clone(),
                from_sn: cursor,
                limit,
            };
            let outcome = self
                .witness_pool
                .query_kel_range(query)
                .await
                .map_err(|_err| KelResolutionError::BackendUnavailable)?;

            if per_witness.is_empty() {
                per_witness.resize_with(outcome.replies.len(), Vec::new);
            }
            let mut next_resume: Option<SequenceNo> = None;
            for (slot, reply) in outcome.replies.into_iter().enumerate() {
                let Ok(range) = reply.output else {
                    continue;
                };
                if let Some(bucket) = per_witness.get_mut(slot) {
                    bucket.extend(range.frames().frames().iter().cloned());
                }
                if let RangeCompleteness::More { resume_from } = range.completeness() {
                    next_resume = match next_resume {
                        Some(existing) if existing.value() <= resume_from.value() => Some(existing),
                        _ => Some(resume_from),
                    };
                }
            }
            match next_resume {
                Some(resume_from) if resume_from.value() > cursor.value() => {
                    cursor = resume_from;
                }
                Some(_) => return Err(KelResolutionError::Truncated),
                None => {
                    completed = true;
                    break;
                }
            }
        }
        if !completed {
            return Err(KelResolutionError::Truncated);
        }

        let candidates: Vec<Vec<CesrFrame>> = per_witness
            .into_iter()
            .filter(|frames| !frames.is_empty())
            .collect();
        if candidates.is_empty() {
            return Err(KelResolutionError::NotFound);
        }
        Ok(candidates)
    }

    /// Page `subject`'s KEL to completion across the witness pool, verify every returned
    /// stream through `selo-verify` on the blocking pool, reject equivocating witness logs
    /// or truncated streams fail-closed, and return the highest consistent verified KEL.
    async fn resolve_verified_kel(
        &self,
        subject: &ControllerAid,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let candidates = self.fetch_complete_kel_candidates(subject).await?;
        let expected_subject = subject.clone();
        spawn_blocking(move || select_consistent_verified_kel(&expected_subject, None, candidates))
            .await
            .map_err(|_join| KelResolutionError::BackendUnavailable)?
    }

    /// Page a delegated `subject`'s KEL (`dip`/`drt`) to completion across the witness pool
    /// and verify every candidate against the authoritative `delegator_kel`.
    async fn resolve_verified_delegated_kel(
        &self,
        subject: &ControllerAid,
        delegator_kel: VerifiedKel,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let candidates = self.fetch_complete_kel_candidates(subject).await?;
        let expected_subject = subject.clone();
        spawn_blocking(move || {
            select_consistent_verified_kel(&expected_subject, Some(&delegator_kel), candidates)
        })
        .await
        .map_err(|_join| KelResolutionError::BackendUnavailable)?
    }
}

fn select_consistent_verified_kel(
    expected_subject: &ControllerAid,
    delegator_kel: Option<&VerifiedKel>,
    candidates: Vec<Vec<CesrFrame>>,
) -> Result<ResolvedWitnessKel, KelResolutionError> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut verified_candidates: Vec<(Vec<CesrFrame>, VerifiedKel)> = Vec::new();
    for frames in candidates {
        let mut raw_stream = Vec::new();
        for frame in &frames {
            raw_stream.extend_from_slice(frame.as_bytes());
        }
        let verified_result = match delegator_kel {
            Some(root) => verifier.verify_delegated_kel_stream(&raw_stream, root),
            None => verifier.verify_kel_stream(&raw_stream),
        };
        let Ok(kel_view) = verified_result else {
            return Err(KelResolutionError::Conflict);
        };
        let Ok(prefix) = ControllerAid::new(kel_view.state().prefix().clone().into_static()) else {
            return Err(KelResolutionError::Conflict);
        };
        if &prefix != expected_subject {
            return Err(KelResolutionError::Conflict);
        }
        verified_candidates.push((frames, kel_view));
    }

    // Check pairwise prefix agreement across all witness responses; fail closed on equivocation.
    for (idx, (_, left)) in verified_candidates.iter().enumerate() {
        for (_, right) in verified_candidates.iter().skip(idx + 1) {
            let shared = left.events().len().min(right.events().len());
            for pos in 0..shared {
                if left.events()[pos].coordinate().said() != right.events()[pos].coordinate().said()
                {
                    return Err(KelResolutionError::Conflict);
                }
            }
        }
    }

    let (best_frames, best_kel) = verified_candidates
        .into_iter()
        .max_by_key(|(_, kel)| kel.events().len())
        .ok_or(KelResolutionError::NotFound)?;
    let tip = best_kel
        .events()
        .last()
        .ok_or(KelResolutionError::NotFound)?;
    let tip_said = EventSaid::new(tip.coordinate().said().clone());
    Ok(ResolvedWitnessKel {
        frames: best_frames,
        verified: best_kel,
        tip_said,
    })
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
        KelResolutionError::Truncated => {
            error_response(StatusCode::BAD_GATEWAY, "witness KEL stream truncated")
        }
        KelResolutionError::BackendUnavailable => {
            error_response(StatusCode::BAD_GATEWAY, "witness pool unavailable")
        }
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
    let resolved = match state.resolve_verified_kel(&subject).await {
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
    let resolved = match state.resolve_verified_kel(&submission.issuer_aid).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let verified_record = match validate_and_build_tel_record(&submission, &resolved.verified) {
        Ok(record) => record,
        Err(err) => return tel_error_response(&err),
    };
    match state.tel.store_verified_tel_record(verified_record).await {
        Ok(Ok(record)) => (StatusCode::CREATED, Json(record)).into_response(),
        Ok(Err(err)) => tel_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "TEL actor unavailable"),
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
        Ok(Err(err)) => return tel_error_response(&err),
        Err(_err) => {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "TEL actor unavailable");
        }
    };
    let resolved = match state.resolve_verified_kel(&tel.issuer_aid).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let anchoring_kel_frames_b64 = resolved
        .frames
        .iter()
        .map(|frame| URL_SAFE_NO_PAD.encode(frame.as_bytes()))
        .collect();
    Json(AnchoredTelStatusProof {
        tel,
        anchoring_kel_frames_b64,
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

    // H1/H4/H5: resolve authoritative KEL from witnesses and verify threshold signature off-actor!
    let resolved = match state.resolve_verified_kel(&subject).await {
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
    let sig_check = spawn_blocking(move || {
        verify_keri_threshold_signatures(&verified_kel, transcript.as_bytes(), &sigs)
    })
    .await;
    match sig_check {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_join) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "verification worker failed",
            );
        }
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

    // H2/H4/H5: resolve BOTH authoritative KELs from witnesses, verify delegation chain, and
    // verify delegate threshold signature binding dpop.jkt!
    let root_resolved = match state.resolve_verified_kel(&root_aid).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    let delegate_resolved = match state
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
    let proof_check = spawn_blocking(move || {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let _chain = verifier
            .verify_delegation_chain(&delegate_kel, &[&root_kel])
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;
        verify_keri_threshold_signatures(&delegate_kel, transcript.as_bytes(), &sigs)
    })
    .await;
    match proof_check {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_join) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "verification worker failed",
            );
        }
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
    let Some(dpop_raw) = headers.get("dpop").and_then(|val| val.to_str().ok()) else {
        return error_response(StatusCode::UNAUTHORIZED, "missing DPoP header");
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
    let resolved = match state.resolve_verified_kel(&presenter).await {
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
    let sig_check = spawn_blocking(move || {
        verify_keri_threshold_signatures(&verified_kel, transcript.as_bytes(), &sigs)
    })
    .await;
    match sig_check {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return oauth_error_response(&err),
        Err(_join) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "verification worker failed",
            );
        }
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
    let signer_for_router = token_signer.clone();
    let app = App::new()
        .identity(identity)
        .actor(OAuthLedgerActor::new(token_signer, registered_clients))
        .actor(TelRegistryActor::default());
    app.serve_client_ingress(listen_addr, move |running| {
        let witness = running.remote::<WitnessIngress>(primary_witness);
        let Ok(pool) = running.remote_fan_out::<WitnessIngress>(pool_targets) else {
            // `pool_targets` was deduplicated and validated non-empty above; return fail-closed
            // 503 router if the runtime ever rejects fan-out setup.
            return Router::new().fallback(|| async {
                error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "gateway witness fan-out unavailable",
                )
            });
        };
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
