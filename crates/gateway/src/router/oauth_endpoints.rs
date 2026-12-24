//! OAuth 2.1 (`PKCE` `S256` + `DPoP` + RFC 8693 Token Exchange) and `OpenID4VP` 1.0
//! HTTP endpoints for `selo-gateway`.

use bombay::http::Json;
use bombay::http::extract::State;
use bombay::http::response::{IntoResponse, Response};
use bombay::http::types::{HeaderMap, StatusCode};
use bombay::remote::MeshIdentity;
use selo_actors::WitnessTailStatus;
use selo_core::{ControllerAid, DeviceNodeAid};
use selo_verify::{VerificationPolicy, Verifier};
use serde::Deserialize;

use crate::oauth::{
    DpopProofClaims, OAuthError, PkceChallengeMethod, PkceS256Challenge, RedeemAuthorizationCode,
    TOKEN_EXCHANGE_GRANT_TYPE, VerifiedAuthorizationCodeSpec, VerifiedTokenExchangeSpec,
    VpSubmission, VpVerificationReceipt, authorize_challenge_transcript, current_unix_secs,
    token_exchange_transcript, verify_dpop_proof, verify_keri_threshold_signatures,
    vp_challenge_transcript,
};

use super::standing::{verify_delegate_standing, verify_resolved_subject_standing};
use super::{GatewayRouterState, error_response, kel_error_response, oauth_error_response};

#[derive(Deserialize)]
pub(super) struct AuthorizeHttpRequest {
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
pub(super) struct TokenHttpRequest {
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
pub(super) struct VpChallengeHttpRequest {
    audience: String,
}

struct ParsedTokenExchange {
    client_id: String,
    challenge_nonce: String,
    raw_root: String,
    raw_delegate: String,
    root_aid: ControllerAid,
    delegate_controller_aid: ControllerAid,
    delegate_aid: DeviceNodeAid,
    sigs: Vec<String>,
}

fn parse_token_exchange_request(req: TokenHttpRequest) -> Result<ParsedTokenExchange, Response> {
    let (Some(client_id), Some(challenge_nonce), Some(raw_root), Some(raw_delegate), Some(sigs)) = (
        req.client_id,
        req.challenge_nonce,
        req.root_aid,
        req.delegate_aid,
        req.delegate_signatures_qb64,
    ) else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "token-exchange requires client_id, challenge_nonce, root_aid, delegate_aid, and delegate_signatures_qb64",
        ));
    };
    let Ok(root_aid) = ControllerAid::parse(&raw_root) else {
        return Err(error_response(StatusCode::BAD_REQUEST, "invalid root_aid"));
    };
    let Ok(delegate_controller_aid) = ControllerAid::parse(&raw_delegate) else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid delegate_aid",
        ));
    };
    let Ok(delegate_aid) = DeviceNodeAid::new(delegate_controller_aid.as_identifier().clone())
    else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid delegate device AID",
        ));
    };
    Ok(ParsedTokenExchange {
        client_id,
        challenge_nonce,
        raw_root,
        raw_delegate,
        root_aid,
        delegate_controller_aid,
        delegate_aid,
        sigs,
    })
}

pub(super) async fn oauth_authorize_endpoint<Id: MeshIdentity + 'static>(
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

    // H1/H4/H5 + F3 + N5: resolve authoritative KEL from witnesses, enforce Clean witness
    // tails (subject + ancestors) and active registrar standing, then verify threshold signature.
    let resolved = match state.witness_pool.resolve_verified_kel(&subject).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    if let Err(response) = verify_resolved_subject_standing(&state, &resolved).await {
        return response;
    }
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
    dpop: DpopProofClaims,
) -> Response {
    let parsed = match parse_token_exchange_request(req) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    let ParsedTokenExchange {
        client_id,
        challenge_nonce,
        raw_root,
        raw_delegate,
        root_aid,
        delegate_controller_aid,
        delegate_aid,
        sigs,
    } = parsed;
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

    // H2/H4/H5: resolve BOTH authoritative KELs from witnesses, require Clean witness tails,
    // verify the delegate device is actively Listed (not Withdrawn/Unlisted) at the registrar,
    // verify delegation chain, and verify delegate threshold signature binding dpop.jkt!
    let root_resolved = match state.witness_pool.resolve_verified_kel(&root_aid).await {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    if !matches!(root_resolved.tail_status, WitnessTailStatus::Clean)
        || !matches!(root_resolved.ancestor_tail_status, WitnessTailStatus::Clean)
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "root key state has an unwitnessed pending tail",
        );
    }
    let delegate_resolved = match state
        .witness_pool
        .resolve_verified_delegated_kel(&delegate_controller_aid, root_resolved.verified.clone())
        .await
    {
        Ok(resolved) => resolved,
        Err(err) => return kel_error_response(err),
    };
    if !matches!(delegate_resolved.tail_status, WitnessTailStatus::Clean) {
        return error_response(
            StatusCode::FORBIDDEN,
            "delegate key state has an unwitnessed pending tail",
        );
    }
    if let Err(response) = verify_delegate_standing(state, &root_aid, &delegate_aid).await {
        return response;
    }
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

pub(super) async fn oauth_token_endpoint<Id: MeshIdentity + 'static>(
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
            // N5: Validate active code binding first (pre-KEL), then re-check live witness
            // tail & registrar standing before minting so a device withdrawn during the
            // 60-second code window cannot redeem a 300-second token.
            let peeked = match state
                .oauth
                .peek_authorization_code_subject(
                    code.clone(),
                    client_id.clone(),
                    redirect_uri.clone(),
                    dpop.jti.clone(),
                )
                .await
            {
                Ok(Ok(peeked)) => peeked,
                Ok(Err(err)) => return oauth_error_response(&err),
                Err(_err) => {
                    return error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable");
                }
            };
            let resolved = match state
                .witness_pool
                .resolve_verified_kel(&peeked.subject)
                .await
            {
                Ok(resolved) => resolved,
                Err(err) => return kel_error_response(err),
            };
            if let Err(response) = verify_resolved_subject_standing(&state, &resolved).await {
                return response;
            }
            if resolved.tip_said != peeked.key_state_said {
                return oauth_error_response(&OAuthError::StaleKeyState);
            }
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

pub(super) async fn vp_challenge_endpoint<Id: MeshIdentity + 'static>(
    State(state): State<GatewayRouterState<Id>>,
    Json(req): Json<VpChallengeHttpRequest>,
) -> Response {
    match state.oauth.issue_challenge(req.audience).await {
        Ok(Ok(challenge)) => Json(challenge).into_response(),
        Ok(Err(err)) => oauth_error_response(&err),
        Err(_err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "OAuth unavailable"),
    }
}

pub(super) async fn vp_verify_endpoint<Id: MeshIdentity + 'static>(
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
    if let Err(response) = verify_resolved_subject_standing(&state, &resolved).await {
        return response;
    }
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
