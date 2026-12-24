//! OAuth 2.1, mandatory RFC 7636 `PKCE` (`S256` only), RFC 9449 `DPoP` (`EdDSA` + `ES256`),
//! RFC 8693 delegated Token Exchange, and `OpenID4VP` 1.0 ephemeral state actor.
//!
//! All heavy KEL resolution and cryptographic verification executes off-actor in the HTTP
//! edge layer; [`OAuthLedgerActor`] performs strictly O(1) state transitions over bounded,
//! DoS-safe ephemeral tables (refusing when full instead of evicting live nonces, codes,
//! or active `DPoP` `jti` replay entries) backed by OS CSPRNG tokens.

mod crypto;

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::time::{SystemTime, UNIX_EPOCH};

use selo_core::{ControllerAid, DeviceNodeAid, EventSaid};
use serde::{Deserialize, Serialize};

pub use self::crypto::{
    AccessTokenMintRequest, DpopProofClaims, GatewayTokenSigner, JwkDocument, JwkEntry,
    OpenIdConfiguration, PkceChallengeMethod, PkceS256Challenge, PkceVerifier, TokenResponse,
    authorize_challenge_transcript, generate_random_token, token_exchange_transcript,
    verify_dpop_proof, verify_keri_threshold_signatures, vp_challenge_transcript,
};

/// RFC 8693 OAuth 2.0 Token Exchange grant type URI.
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// Default maximum ephemeral authorization codes retained in [`OAuthLedgerActor`].
const DEFAULT_MAX_AUTH_CODES: usize = 4_096;

/// Default maximum `DPoP` `jti` entries retained for replay protection.
const DEFAULT_MAX_DPOP_JTIS: usize = 8_192;

/// Default maximum consumed stateless challenge tokens retained until expiry for replay
/// prevention (unauthenticated `/vp/challenge` issuance allocates ZERO state).
const DEFAULT_MAX_CONSUMED_CHALLENGES: usize = 8_192;

/// Default lifetime of an authorization code (`60s`).
const DEFAULT_AUTH_CODE_TTL_SECS: u64 = 60;

/// Default lifetime of a single-use challenge nonce (`120s`).
const DEFAULT_CHALLENGE_TTL_SECS: u64 = 120;

/// Default lifetime of an issued access token (`300s`).
pub(crate) const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 300;

/// Allowed clock skew on `DPoP` `iat` timestamps (`60s`).
pub(crate) const DPOP_MAX_SKEW_SECS: u64 = 60;

/// Maximum accepted length of a `DPoP` `jti` string (`128` printable ASCII bytes).
pub(crate) const MAX_DPOP_JTI_LEN: usize = 128;

/// Maximum accepted length of `audience` / `client_id` / `redirect_uri` fields.
const MAX_FIELD_LEN: usize = 512;

/// Registered OAuth 2.1 client metadata validated strictly before code or token issuance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisteredClient {
    /// Registered `client_id`.
    pub client_id: String,
    /// Exact allowed redirect URIs for authorization-code flows.
    pub redirect_uris: Vec<String>,
}

/// OAuth 2.1 / `PKCE` / `DPoP` / Token Exchange / `OpenID4VP` failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OAuthError {
    /// RFC 7636 `PKCE` `code_challenge` is missing or malformed.
    #[error("mandatory PKCE S256 code_challenge is missing or malformed: {reason}")]
    MissingOrInvalidPkceChallenge {
        /// Diagnostic description.
        reason: String,
    },
    /// RFC 7636 `code_challenge_method` is not `S256` (`plain` is forbidden).
    #[error("unsupported PKCE code_challenge_method `{method}`; only S256 is accepted")]
    UnsupportedCodeChallengeMethod {
        /// Unsupported method supplied by the caller.
        method: String,
    },
    /// RFC 7636 `code_verifier` failed charset/length bounds or `S256` hash match.
    #[error("PKCE S256 code_verifier did not match the bound challenge")]
    InvalidPkceVerifier,
    /// `client_id` is unregistered or `redirect_uri` is not allowlisted for that client.
    #[error("unregistered OAuth client or disallowed redirect_uri")]
    UnregisteredClient,
    /// Authorization code is unknown, already redeemed, or expired.
    #[error("authorization code is unknown, already consumed, or expired")]
    InvalidAuthorizationCode,
    /// Client ID or redirect URI did not match the issued authorization code.
    #[error("client_id or redirect_uri mismatch for authorization code")]
    AuthorizationBindingMismatch,
    /// RFC 9449 `DPoP` proof verification or replay check failed.
    #[error("DPoP proof rejected: {0}")]
    Dpop(#[from] DpopVerificationError),
    /// RFC 8693 delegated token exchange proof failed KERI delegation verification.
    #[error("delegated token exchange failed KERI delegation verification: {reason}")]
    InvalidDelegationProof {
        /// Diagnostic description from `selo-verify`.
        reason: String,
    },
    /// Challenge nonce is unknown, replayed, expired, or bound to a different audience.
    #[error("challenge nonce is invalid, expired, or replayed")]
    InvalidChallenge,
    /// KERI threshold signature proof failed verification against the witness-resolved KEL.
    #[error("KERI signature proof verification failed: {reason}")]
    InvalidProofSignature {
        /// Diagnostic description.
        reason: String,
    },
    /// Caller-supplied KEL tip is stale relative to the authoritative witness-resolved KEL.
    #[error("presented key state is stale relative to witness-resolved KEL")]
    StaleKeyState,
    /// Ephemeral table reached capacity with unexpired entries; refusing fail-closed.
    #[error("gateway ephemeral ledger is at capacity; retry later")]
    CapacityExceeded,
    /// Token signing or encoding failed.
    #[error("gateway JWT signing failed: {reason}")]
    SigningFailed {
        /// Diagnostic description.
        reason: String,
    },
    /// Operating system CSPRNG failed.
    #[error("OS CSPRNG entropy unavailable: {reason}")]
    EntropyUnavailable {
        /// Diagnostic description.
        reason: String,
    },
    /// System clock could not be read or overflowed.
    #[error("system clock unavailable")]
    ClockUnavailable,
}

/// Failure verifying an RFC 9449 `DPoP` (`dpop+jwt`) proof header.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DpopVerificationError {
    /// Compact JWS format or base64url/JSON decoding failed.
    #[error("DPoP proof is malformed: {detail}")]
    MalformedJws {
        /// Diagnostic description.
        detail: String,
    },
    /// Header `typ` was not `dpop+jwt` or `alg` was neither `EdDSA` nor `ES256`.
    #[error("DPoP header requires typ=dpop+jwt and alg in [EdDSA, ES256]")]
    InvalidHeader,
    /// Embedded `jwk` was missing or did not match the declared `alg`.
    #[error("DPoP header requires a valid OKP Ed25519 or EC P-256 public jwk")]
    InvalidJwk,
    /// `DPoP` signature did not verify under the embedded `jwk`.
    #[error("DPoP JWS signature failed verification")]
    InvalidSignature,
    /// `htm` or `htu` did not match the target HTTP request.
    #[error("DPoP htm/htu claim did not match the HTTP request")]
    RequestMismatch,
    /// `iat` was outside the allowed freshness window.
    #[error("DPoP iat timestamp outside freshness window")]
    StaleTimestamp,
    /// `jti` was empty, overlong, malformed, or already observed (replay rejected).
    #[error("DPoP jti missing, malformed, or replayed")]
    ReplayedJti,
}

/// Request to register one authenticated OAuth 2.1 authorization code after the edge
/// layer has verified the controller's KERI threshold signature against its live KEL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthorizationCodeSpec {
    /// Single-use OS-CSPRNG challenge nonce bound to the gateway issuer.
    pub challenge_nonce: String,
    /// Registered OAuth client identifier.
    pub client_id: String,
    /// Allowlisted redirect URI bound to the code.
    pub redirect_uri: String,
    /// Witness-verified `ControllerAid` subject.
    pub subject: ControllerAid,
    /// Witness-verified tip `EventSaid` of the subject's KEL.
    pub key_state_said: EventSaid,
    /// Mandatory RFC 7636 `S256` `PKCE` challenge.
    pub pkce_challenge: PkceS256Challenge,
}

/// Issued single-use OAuth 2.1 authorization code.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationCodeIssue {
    /// OS-CSPRNG single-use authorization code.
    pub code: String,
    /// Lifetime in seconds.
    pub expires_in: u64,
}

/// Subject and KEL tip bound to an active authorization code, returned before redemption
/// so the gateway can re-verify live standing and reject post-rotation stale codes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedCodeSubject {
    /// Subject controller or delegated device AID.
    pub subject: ControllerAid,
    /// Verified KEL tip SAID at authorization time.
    pub key_state_said: EventSaid,
}

/// Request to redeem an authorization code with `PKCE` `code_verifier` and `DPoP` proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedeemAuthorizationCode {
    /// Authorization code issued by `/oauth/authorize`.
    pub code: String,
    /// Client ID that must match the issued code.
    pub client_id: String,
    /// Redirect URI that must match the issued code.
    pub redirect_uri: String,
    /// RFC 7636 `PKCE` `code_verifier`.
    pub code_verifier: String,
    /// Verified `DPoP` proof claims for this `/oauth/token` call.
    pub dpop: DpopProofClaims,
}

/// Request to finalize an RFC 8693 delegated token exchange after the edge layer has
/// resolved both KELs from the witness pool, verified the delegation chain, and verified
/// the delegate's KERI threshold signature over the `DPoP`-bound transcript.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTokenExchangeSpec {
    /// Single-use OS-CSPRNG challenge nonce bound to the gateway issuer.
    pub challenge_nonce: String,
    /// Registered OAuth client identifier.
    pub client_id: String,
    /// Witness-verified root controller AID (`sub`).
    pub root_aid: ControllerAid,
    /// Witness-verified root KEL tip SAID (`key_state_said`).
    pub key_state_said: EventSaid,
    /// Witness-verified delegated device/agent AID (`act.sub`).
    pub delegate_aid: DeviceNodeAid,
    /// Verified `DPoP` proof claims for this `/oauth/token` call.
    pub dpop: DpopProofClaims,
}

/// Issued `OpenID4VP` 1.0 / OAuth challenge nonce.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpChallenge {
    /// Single-use 256-bit OS-CSPRNG challenge nonce.
    pub nonce: String,
    /// Expected verifier audience.
    pub audience: String,
    /// Expiration Unix seconds.
    pub expires_at: u64,
}

/// Submitted `OpenID4VP` 1.0 presentation verified against the witness-resolved KEL.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpSubmission {
    /// Challenge nonce previously issued by `/vp/challenge`.
    pub nonce: String,
    /// Verifier audience matching the challenge.
    pub audience: String,
    /// Presenter's `ControllerAid`.
    pub presenter_aid: String,
    /// Optional claimed latest KEL event SAID; if supplied, must match the witness-resolved tip.
    #[serde(default)]
    pub presented_tip_said: Option<String>,
    /// Indexed CESR `qb64` signatures (`Siger`s) meeting the presenter's current signing threshold
    /// over [`vp_challenge_transcript`] (domain-separated length-prefixed `"selo-oid4vp-v1"`).
    pub signatures_qb64: Vec<String>,
}

/// Verified `OpenID4VP` 1.0 presentation receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpVerificationReceipt {
    /// Verified presenter `ControllerAid`.
    pub presenter_aid: String,
    /// Verified latest event SAID of the presenter's witness-resolved KEL.
    pub key_state_said: String,
    /// Consumed OS-CSPRNG nonce.
    pub nonce: String,
}

#[derive(Clone)]
struct PendingAuthCode {
    client_id: String,
    redirect_uri: String,
    subject: ControllerAid,
    key_state_said: EventSaid,
    pkce_challenge: PkceS256Challenge,
    expires_at: u64,
}

/// Injected clock function reading Unix seconds for [`OAuthLedgerActor`] transitions.
pub type OAuthClock = fn() -> Result<u64, OAuthError>;

pub(crate) fn current_unix_secs() -> Result<u64, OAuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_err| OAuthError::ClockUnavailable)
}

/// Pure Bombay actor holding strictly bounded, DoS-safe ephemeral OAuth 2.1 authorization
/// codes, `DPoP` `jti` replay windows, registered clients, and consumed stateless-challenge
/// replay guards (zero locks, zero local DB, zero memory allocated on `/vp/challenge`).
pub struct OAuthLedgerActor {
    signer: GatewayTokenSigner,
    clients: BTreeMap<String, Vec<String>>,
    codes: BTreeMap<String, PendingAuthCode>,
    seen_jtis: BTreeMap<String, u64>,
    consumed_challenges: BTreeMap<String, u64>,
    max_codes: NonZeroUsize,
    max_jtis: NonZeroUsize,
    max_consumed_challenges: NonZeroUsize,
    clock: OAuthClock,
}

impl OAuthLedgerActor {
    /// Construct an ephemeral OAuth ledger actor backed by `signer` and `clients`.
    #[must_use]
    pub fn new(signer: GatewayTokenSigner, clients: Vec<RegisteredClient>) -> Self {
        Self::with_clock(signer, clients, current_unix_secs)
    }

    /// Construct an ephemeral OAuth ledger actor with an explicit injected clock function.
    #[must_use]
    pub fn with_clock(
        signer: GatewayTokenSigner,
        clients: Vec<RegisteredClient>,
        clock: OAuthClock,
    ) -> Self {
        let clients = clients
            .into_iter()
            .map(|client| (client.client_id, client.redirect_uris))
            .collect();
        Self {
            signer,
            clients,
            codes: BTreeMap::new(),
            seen_jtis: BTreeMap::new(),
            consumed_challenges: BTreeMap::new(),
            max_codes: NonZeroUsize::new(DEFAULT_MAX_AUTH_CODES).unwrap_or(NonZeroUsize::MIN),
            max_jtis: NonZeroUsize::new(DEFAULT_MAX_DPOP_JTIS).unwrap_or(NonZeroUsize::MIN),
            max_consumed_challenges: NonZeroUsize::new(DEFAULT_MAX_CONSUMED_CHALLENGES)
                .unwrap_or(NonZeroUsize::MIN),
            clock,
        }
    }

    fn now_unix(&self) -> Result<u64, OAuthError> {
        (self.clock)()
    }

    fn check_registered_client(
        &self,
        client_id: &str,
        redirect_uri: Option<&str>,
    ) -> Result<(), OAuthError> {
        let Some(allowed_uris) = self.clients.get(client_id) else {
            return Err(OAuthError::UnregisteredClient);
        };
        if let Some(uri) = redirect_uri
            && !allowed_uris.iter().any(|allowed| allowed == uri)
        {
            return Err(OAuthError::UnregisteredClient);
        }
        Ok(())
    }

    fn check_challenge_unused_inner(
        &self,
        nonce: &str,
        expected_audience: &str,
        now: u64,
    ) -> Result<u64, OAuthError> {
        let expires_at = self
            .signer
            .verify_stateless_challenge(nonce, expected_audience, now)?;
        if self.consumed_challenges.contains_key(nonce) {
            return Err(OAuthError::InvalidChallenge);
        }
        Ok(expires_at)
    }

    fn consume_challenge_inner(
        &mut self,
        nonce: &str,
        expected_audience: &str,
        now: u64,
    ) -> Result<(), OAuthError> {
        let expires_at = self.check_challenge_unused_inner(nonce, expected_audience, now)?;
        self.consumed_challenges.retain(|_k, exp| now <= *exp);
        if self.consumed_challenges.len() >= self.max_consumed_challenges.get() {
            return Err(OAuthError::CapacityExceeded);
        }
        let _ = self
            .consumed_challenges
            .insert(nonce.to_owned(), expires_at);
        Ok(())
    }

    fn is_dpop_jti_active(&self, jti: &str, now: u64) -> Result<bool, OAuthError> {
        let replay_window = DPOP_MAX_SKEW_SECS
            .checked_mul(2)
            .ok_or(OAuthError::ClockUnavailable)?;
        Ok(self.seen_jtis.get(jti).is_some_and(|&seen_at| {
            now.checked_sub(seen_at)
                .is_none_or(|age| age <= replay_window)
        }))
    }

    fn record_dpop_jti(&mut self, jti: &str, now: u64) -> Result<(), OAuthError> {
        let replay_window = DPOP_MAX_SKEW_SECS
            .checked_mul(2)
            .ok_or(OAuthError::ClockUnavailable)?;
        // Prune strictly expired JTIs first; never evict active replay-window entries!
        self.seen_jtis.retain(|_key, &mut seen_at| {
            now.checked_sub(seen_at)
                .is_none_or(|age| age <= replay_window)
        });
        if self.seen_jtis.contains_key(jti) {
            return Err(OAuthError::Dpop(DpopVerificationError::ReplayedJti));
        }
        if self.seen_jtis.len() >= self.max_jtis.get() {
            return Err(OAuthError::CapacityExceeded);
        }
        let _ = self.seen_jtis.insert(jti.to_owned(), now);
        Ok(())
    }
}

#[bombay::actor]
impl OAuthLedgerActor {
    /// Verify `client_id` (and optional `redirect_uri`) is registered without mutating state.
    ///
    /// # Errors
    /// Returns [`OAuthError::UnregisteredClient`] if the client or redirect URI is disallowed.
    pub fn validate_client(
        &self,
        client_id: String,
        redirect_uri: Option<String>,
    ) -> Result<(), OAuthError> {
        self.check_registered_client(&client_id, redirect_uri.as_deref())
    }

    /// Cheap pre-KEL-resolution check verifying a stateless challenge's MAC, expiry,
    /// audience, and non-consumption (`M-C`: blocks witness-pool `DoS` on bogus challenges).
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidChallenge`] if invalid, expired, wrong audience, or reused.
    pub fn check_challenge_unused(
        &self,
        nonce: String,
        expected_audience: String,
    ) -> Result<(), OAuthError> {
        let now = self.now_unix()?;
        let _ = self.check_challenge_unused_inner(&nonce, &expected_audience, now)?;
        Ok(())
    }

    /// Issue a fresh stateless HMAC-SHA256-authenticated challenge bound to `audience`
    /// (`M-C`: allocates zero actor memory and cannot be exhausted by unauthenticated floods).
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidChallenge`] if `audience` is empty or overlong.
    pub fn issue_challenge(&self, audience: String) -> Result<VpChallenge, OAuthError> {
        if audience.is_empty() || audience.len() > MAX_FIELD_LEN {
            return Err(OAuthError::InvalidChallenge);
        }
        let now = self.now_unix()?;
        self.signer
            .mint_stateless_challenge(&audience, now, DEFAULT_CHALLENGE_TTL_SECS)
    }

    /// Atomically consume a single-use challenge nonce after off-actor `OpenID4VP` verification.
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidChallenge`] if unknown, expired, replayed, or audience mismatched.
    pub fn consume_vp_challenge(
        &mut self,
        nonce: String,
        expected_audience: String,
    ) -> Result<(), OAuthError> {
        let now = self.now_unix()?;
        self.consume_challenge_inner(&nonce, &expected_audience, now)
    }

    /// Consume the controller's single-use auth challenge and issue an OS-CSPRNG
    /// authorization code bound to the witness-verified subject, registered client,
    /// redirect URI, and `PKCE` `S256` challenge.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if client validation, challenge consumption, or capacity fails.
    pub fn issue_authenticated_authorization_code(
        &mut self,
        spec: VerifiedAuthorizationCodeSpec,
    ) -> Result<AuthorizationCodeIssue, OAuthError> {
        self.check_registered_client(&spec.client_id, Some(&spec.redirect_uri))?;
        let now = self.now_unix()?;
        let issuer = self.signer.issuer().to_owned();
        self.consume_challenge_inner(&spec.challenge_nonce, &issuer, now)?;

        self.codes.retain(|_k, entry| now <= entry.expires_at);
        if self.codes.len() >= self.max_codes.get() {
            return Err(OAuthError::CapacityExceeded);
        }
        let code = generate_random_token()?;
        let expires_at = now
            .checked_add(DEFAULT_AUTH_CODE_TTL_SECS)
            .ok_or(OAuthError::ClockUnavailable)?;
        let _ = self.codes.insert(
            code.clone(),
            PendingAuthCode {
                client_id: spec.client_id,
                redirect_uri: spec.redirect_uri,
                subject: spec.subject,
                key_state_said: spec.key_state_said,
                pkce_challenge: spec.pkce_challenge,
                expires_at,
            },
        );
        Ok(AuthorizationCodeIssue {
            code,
            expires_in: DEFAULT_AUTH_CODE_TTL_SECS,
        })
    }

    /// Read-only pre-redemption lookup returning the subject [`ControllerAid`] bound to an
    /// active, unexpired authorization code matching `(client_id, redirect_uri)` (`N5`).
    ///
    /// Does not consume the code or record a `DPoP` `jti`, so the caller can re-verify live
    /// witness tail status and registrar standing before minting a token.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if the code is missing, expired, or bound to a different client
    /// or redirect URI.
    pub fn peek_authorization_code_subject(
        &self,
        code: String,
        client_id: String,
        redirect_uri: String,
        dpop_jti: String,
    ) -> Result<AuthorizedCodeSubject, OAuthError> {
        let now = self.now_unix()?;
        if self.is_dpop_jti_active(&dpop_jti, now)? {
            return Err(OAuthError::Dpop(DpopVerificationError::ReplayedJti));
        }
        let pending = self
            .codes
            .get(&code)
            .ok_or(OAuthError::InvalidAuthorizationCode)?;
        if now > pending.expires_at {
            return Err(OAuthError::InvalidAuthorizationCode);
        }
        if pending.client_id != client_id || pending.redirect_uri != redirect_uri {
            return Err(OAuthError::AuthorizationBindingMismatch);
        }
        Ok(AuthorizedCodeSubject {
            subject: pending.subject.clone(),
            key_state_said: pending.key_state_said.clone(),
        })
    }

    /// Consume an authorization code after verifying `PKCE` `S256` and single-use `DPoP` `jti`,
    /// minting a `DPoP`-bound `EdDSA` `at+jwt`.
    ///
    /// Validates code existence, binding, and `PKCE` BEFORE recording `DPoP` `jti` (`M-C`)
    /// so unauthenticated bogus token requests can never fill the `jti` replay table.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if `DPoP` replay, code lookup, `PKCE` `S256`, or signing fails.
    pub fn redeem_authorization_code(
        &mut self,
        request: RedeemAuthorizationCode,
    ) -> Result<TokenResponse, OAuthError> {
        let now = self.now_unix()?;
        // Read-only replay check first (returns 401 on replay without mutating seen_jtis).
        if self.is_dpop_jti_active(&request.dpop.jti, now)? {
            return Err(OAuthError::Dpop(DpopVerificationError::ReplayedJti));
        }

        // Validate authorization code, binding, and PKCE S256 BEFORE recording jti (M-C)!
        let pending = self
            .codes
            .get(&request.code)
            .ok_or(OAuthError::InvalidAuthorizationCode)?;
        if now > pending.expires_at {
            let _ = self.codes.remove(&request.code);
            return Err(OAuthError::InvalidAuthorizationCode);
        }
        if pending.client_id != request.client_id || pending.redirect_uri != request.redirect_uri {
            return Err(OAuthError::AuthorizationBindingMismatch);
        }
        let verifier = PkceVerifier::parse(request.code_verifier)?;
        verifier.verify_against(&pending.pkce_challenge)?;

        self.record_dpop_jti(&request.dpop.jti, now)?;
        let pending = self
            .codes
            .remove(&request.code)
            .ok_or(OAuthError::InvalidAuthorizationCode)?;

        self.signer.mint_dpop_token(&AccessTokenMintRequest {
            subject: &pending.subject,
            key_state_said: &pending.key_state_said,
            audience: self.signer.issuer(),
            client_id: &pending.client_id,
            dpop_jkt: &request.dpop.jkt,
            delegated_actor: None,
            now_unix: now,
        })
    }

    /// Consume the delegate's single-use challenge nonce and `DPoP` `jti` after off-actor
    /// delegation chain & threshold signature verification, minting an RFC 8693 `DPoP`-bound
    /// delegated access token (`sub = root`, `act.sub = delegate`).
    ///
    /// # Errors
    /// Returns [`OAuthError`] if client validation, challenge replay, `DPoP` replay, or signing fails.
    pub fn complete_delegated_token_exchange(
        &mut self,
        request: VerifiedTokenExchangeSpec,
    ) -> Result<TokenResponse, OAuthError> {
        self.check_registered_client(&request.client_id, None)?;
        let now = self.now_unix()?;
        if self.is_dpop_jti_active(&request.dpop.jti, now)? {
            return Err(OAuthError::Dpop(DpopVerificationError::ReplayedJti));
        }
        let issuer = self.signer.issuer().to_owned();
        self.consume_challenge_inner(&request.challenge_nonce, &issuer, now)?;
        self.record_dpop_jti(&request.dpop.jti, now)?;

        self.signer.mint_dpop_token(&AccessTokenMintRequest {
            subject: &request.root_aid,
            key_state_said: &request.key_state_said,
            audience: self.signer.issuer(),
            client_id: &request.client_id,
            dpop_jkt: &request.dpop.jkt,
            delegated_actor: Some(&request.delegate_aid),
            now_unix: now,
        })
    }
}
