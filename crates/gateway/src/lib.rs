//! Stateless edge HTTP+CESR, OOBI, Blindable TEL, and OAuth 2.1 / `DPoP` / PKCE gateway
//! (`selo-gateway`, HLD §6 & LLD §4.3.5).
//!
//! Runs strictly on Bombay's outbound-only `NetworkLayout::Client` via
//! [`bombay::App::serve_client_ingress`] (`BA-13`) with zero `.expose()`d mesh actors
//! and zero local database (`fjall`/`postgres`/`sqlx` forbidden).

mod cesr_http;
mod oauth;
mod router;
mod tel;

pub use cesr_http::{
    CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CesrHttpError, combine_cesr_body_and_attachment,
    verify_kram_timeliness,
};
pub use oauth::{
    AuthorizationCodeIssue, AuthorizationCodeSpec, DpopProofClaims, DpopVerificationError,
    GatewayTokenSigner, JwkDocument, JwkEntry, OAuthError, OAuthLedgerActor, OpenIdConfiguration,
    PkceChallengeMethod, PkceS256Challenge, PkceVerifier, TOKEN_EXCHANGE_GRANT_TYPE,
    TokenExchangeSpec, TokenResponse, VpChallenge, VpSubmission, VpVerificationReceipt,
    verify_dpop_proof,
};
pub use router::{
    GatewayConfig, GatewayRouterState, GatewayServeError, build_gateway_router, serve_gateway,
};
pub use tel::{
    AnchoredTelStatusProof, TelEventRecord, TelProofError, TelRegistryActor, TelSubmission,
    verify_anchored_tel_timeliness,
};
