//! Stateless `selo-gateway` HTTP+CESR, OOBI, Blindable TEL, and OAuth 2.1 edge service
//! (`HLD §2 & §6`).
//!
//! Runs strictly on Bombay `BA-13` `App::serve_client_ingress` (`NetworkLayout::Client`,
//! zero `.expose()`d mesh actors, zero local database dependencies):
//! - Raw HTTP+CESR ingress (`POST /cesr`) preserving split `CESR-ATTACHMENT` headers verbatim
//!   and enforcing `Content-Type: application/cesr`;
//! - OOBI witness resolution (`GET /oobi/{aid}/witness`) paging full KELs to completion across
//!   the witness pool, verifying via `selo-verify`, and rejecting conflicts fail-closed;
//! - Blindable State TEL (`rip`/`upd`/`bup` + `BLID`) verified against live witness anchors
//!   before indexing, enforcing monotonic chains and offline [`verify_anchored_tel_timeliness`];
//! - Authenticated OAuth 2.1 with OS-CSPRNG challenges, registered clients, mandatory `S256`
//!   `PKCE`, `EdDSA` + hardware `ES256` (P-256) `DPoP` (`cnf.jkt` + `jti` replay cache),
//!   `DPoP`-bound RFC 8693 delegated Token Exchange, and multi-sig threshold `OpenID4VP` 1.0.

mod cesr_http;
mod oauth;
mod router;
mod tel;

pub use cesr_http::{
    CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CesrHttpError, combine_cesr_body_and_attachment,
    validate_cesr_content_type,
};
pub use oauth::{
    AccessTokenMintRequest, AuthorizationCodeIssue, DpopProofClaims, DpopVerificationError,
    GatewayTokenSigner, JwkDocument, JwkEntry, OAuthError, OAuthLedgerActor, OpenIdConfiguration,
    PkceChallengeMethod, PkceS256Challenge, PkceVerifier, RedeemAuthorizationCode,
    RegisteredClient, TOKEN_EXCHANGE_GRANT_TYPE, TokenResponse, VerifiedAuthorizationCodeSpec,
    VerifiedTokenExchangeSpec, VpChallenge, VpSubmission, VpVerificationReceipt,
    authorize_challenge_transcript, generate_random_token, token_exchange_transcript,
    verify_dpop_proof, verify_keri_threshold_signatures, vp_challenge_transcript,
};
pub use router::{
    GatewayConfig, GatewayRouterState, GatewayServeError, build_gateway_router, serve_gateway,
};
pub use tel::{
    AnchoredTelStatusProof, TelEventRecord, TelProofError, TelRegistryActor, TelSubmission,
    validate_and_build_tel_record, verify_anchored_tel_timeliness,
};
