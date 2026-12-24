//! Stateless `selo-gateway` HTTP+CESR, OOBI, Blindable TEL, and OAuth 2.1 edge service
//! (`HLD §2 & §6`).
//!
//! Runs strictly on Bombay `BA-13` `App::serve_client_ingress` (`NetworkLayout::Client`,
//! zero `.expose()`d mesh actors, zero local database dependencies):
//! - Raw HTTP+CESR ingress (`POST /cesr`) preserving split `CESR-ATTACHMENT` headers verbatim
//!   and enforcing `Content-Type: application/cesr`;
//! - OOBI witness resolution (`GET /oobi/{aid}/witness`) paging each witness independently to
//!   completion for both KEL frames and witness-signed receipts, pooling receipts for
//!   `toad >= 1` AIDs, resolving delegated `dip` AIDs, discarding faulty witnesses, and
//!   rejecting divergent verified histories fail-closed;
//! - Blindable State TEL (`rip`/`upd`/`bup` + `BLID`) verified strictly via `selo-verify`
//!   (`incept_blindable_registry` / `advance_blindable_registry`), enforcing `rip`-first
//!   issuer continuity, fail-closed `409 Conflict` on superseded historical BLIDs, per-issuer
//!   quotas that never block revocations on existing registries, and full-chain offline
//!   [`verify_anchored_tel_timeliness`];
//! - Authenticated OAuth 2.1 with stateless HMAC-SHA256 challenges, domain-separated
//!   length-prefixed transcripts, registered clients, mandatory `S256` `PKCE`, `EdDSA` +
//!   hardware `ES256` (P-256) `DPoP` (`cnf.jkt` + DoS-safe `jti` replay cache), `DPoP`-bound
//!   RFC 8693 delegated Token Exchange, and multi-sig threshold `OpenID4VP` 1.0.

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
    GatewayTokenSigner, JwkDocument, JwkEntry, OAuthClock, OAuthError, OAuthLedgerActor,
    OpenIdConfiguration, PkceChallengeMethod, PkceS256Challenge, PkceVerifier,
    RedeemAuthorizationCode, RegisteredClient, TOKEN_EXCHANGE_GRANT_TYPE, TokenResponse,
    VerifiedAuthorizationCodeSpec, VerifiedTokenExchangeSpec, VpChallenge, VpSubmission,
    VpVerificationReceipt, authorize_challenge_transcript, generate_random_token,
    token_exchange_transcript, verify_dpop_proof, verify_keri_threshold_signatures,
    vp_challenge_transcript,
};
pub use router::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_REQUEST_TIMEOUT,
    GatewayConfig, GatewayRouterState, GatewayServeError, build_gateway_router, serve_gateway,
};
pub use selo_actors::{
    DEFAULT_MAX_CONCURRENT_VERIFICATIONS, DEFAULT_QUORUM_GRACE, DEFAULT_WITNESS_FETCH_TIMEOUT,
    WitnessPoolClient, default_witness_quorum,
};
pub use tel::{
    AnchoredTelStatusProof, RegistryHeadSnapshot, TelEventRecord, TelLookupHit, TelProofError,
    TelRegistryActor, TelSubmission, VerifiedTelTransition, parse_tel_registry_said,
    verify_anchored_tel_timeliness, verify_head_not_superseded_in_kel, verify_tel_transition,
};
