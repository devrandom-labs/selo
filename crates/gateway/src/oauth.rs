//! OAuth 2.1, mandatory RFC 7636 PKCE (`S256` only), RFC 9449 `DPoP` (`cnf.jkt`),
//! RFC 8693 delegated Token Exchange, `OpenID4VP` 1.0, and `EdDSA` JWT / JWKS primitives.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, SignatureCode, VerKeyCode};
use cesr::crypto::{digest, verify as verify_cesr_signature};
use selo_core::{ControllerAid, DeviceNodeAid, EventSaid, Signer, SoftwareKeyPair};
use selo_verify::{VerificationPolicy, Verifier};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// RFC 8693 OAuth 2.0 Token Exchange grant type URI.
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// Default maximum ephemeral authorization codes retained in [`OAuthLedgerActor`].
const DEFAULT_MAX_AUTH_CODES: usize = 4_096;

/// Default maximum `DPoP` `jti` entries retained for replay protection.
const DEFAULT_MAX_DPOP_JTIS: usize = 8_192;

/// Default maximum `OpenID4VP` challenge nonces retained.
const DEFAULT_MAX_VP_NONCES: usize = 4_096;

/// Default lifetime of an authorization code (`60s`).
const DEFAULT_AUTH_CODE_TTL_SECS: u64 = 60;

/// Default lifetime of an issued access token (`300s`).
const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 300;

/// Allowed clock skew on `DPoP` `iat` timestamps (`60s`).
const DPOP_MAX_SKEW_SECS: u64 = 60;

/// OAuth 2.1 / PKCE / `DPoP` / Token Exchange / `OpenID4VP` failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OAuthError {
    /// RFC 7636 PKCE `code_challenge` is missing or malformed.
    #[error("mandatory PKCE S256 code_challenge is missing or malformed")]
    MissingOrInvalidPkceChallenge,
    /// RFC 7636 `code_challenge_method` is not `S256` (`plain` is forbidden).
    #[error("unsupported PKCE code_challenge_method `{method}`; only S256 is accepted")]
    UnsupportedCodeChallengeMethod {
        /// Unsupported method supplied by the caller.
        method: String,
    },
    /// RFC 7636 `code_verifier` failed charset/length bounds or `S256` hash match.
    #[error("PKCE S256 code_verifier did not match the bound challenge")]
    InvalidPkceVerifier,
    /// Authorization code is unknown, already redeemed, or expired.
    #[error("authorization code is unknown, already consumed, or expired")]
    InvalidAuthorizationCode,
    /// Client ID or redirect URI did not match the issued authorization code.
    #[error("client_id or redirect_uri mismatch for authorization code")]
    AuthorizationBindingMismatch,
    /// RFC 9449 `DPoP` proof verification or replay check failed.
    #[error("DPoP proof rejected: {0}")]
    Dpop(#[from] DpopVerificationError),
    /// RFC 8693 delegated token exchange proof failed KERI delegation chain verification.
    #[error("delegated token exchange failed KERI delegation verification: {reason}")]
    InvalidDelegationProof {
        /// Diagnostic description from `selo-verify`.
        reason: String,
    },
    /// `OpenID4VP` challenge nonce is unknown, replayed, or expired, or audience mismatched.
    #[error("OpenID4VP presentation challenge is invalid, expired, or replayed")]
    InvalidVpChallenge,
    /// `OpenID4VP` presentation signature did not verify against the presenter's KEL.
    #[error("OpenID4VP presentation signature verification failed: {reason}")]
    InvalidVpSignature {
        /// Diagnostic description.
        reason: String,
    },
    /// Token signing or encoding failed.
    #[error("gateway JWT signing failed: {reason}")]
    SigningFailed {
        /// Diagnostic description.
        reason: String,
    },
    /// System clock could not be read.
    #[error("system clock unavailable")]
    ClockUnavailable,
}

/// Failure verifying an RFC 9449 `DPoP` (`dpop+jwt`) proof header.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DpopVerificationError {
    /// Compact JWS format did not have 3 dot-separated segments.
    #[error("DPoP proof is not a compact 3-segment JWS")]
    MalformedJws,
    /// Header `typ` was not `dpop+jwt` or `alg` was not `EdDSA`.
    #[error("DPoP header requires typ=dpop+jwt and alg=EdDSA")]
    InvalidHeader,
    /// Embedded `jwk` was missing or not a valid OKP Ed25519 public key.
    #[error("DPoP header requires an OKP Ed25519 public jwk")]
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
    /// `jti` was empty or already observed (replay rejected).
    #[error("DPoP jti missing or replayed")]
    ReplayedJti,
}

/// Closed PKCE challenge method set (OAuth 2.1 strictly permits `S256` only; `plain` forbidden).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PkceChallengeMethod {
    /// RFC 7636 SHA-256 base64url-nopad challenge (`S256`).
    S256,
}

impl PkceChallengeMethod {
    /// Parse `raw`, rejecting `plain` and any method other than `S256`.
    ///
    /// # Errors
    /// Returns [`OAuthError::UnsupportedCodeChallengeMethod`] for any value other than `"S256"`.
    pub fn parse(raw: &str) -> Result<Self, OAuthError> {
        if raw == "S256" {
            Ok(Self::S256)
        } else {
            Err(OAuthError::UnsupportedCodeChallengeMethod {
                method: raw.to_owned(),
            })
        }
    }
}

/// Validated RFC 7636 `S256` PKCE challenge (43-character base64url-nopad SHA-256 digest).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PkceS256Challenge(String);

impl PkceS256Challenge {
    /// Validate a 43-character base64url-encoded 32-byte SHA-256 PKCE challenge.
    ///
    /// # Errors
    /// Returns [`OAuthError::MissingOrInvalidPkceChallenge`] if decoding does not yield 32 bytes.
    pub fn parse(raw: impl Into<String>) -> Result<Self, OAuthError> {
        let value = raw.into();
        let decoded = URL_SAFE_NO_PAD
            .decode(value.as_bytes())
            .map_err(|_err| OAuthError::MissingOrInvalidPkceChallenge)?;
        if decoded.len() != 32 {
            return Err(OAuthError::MissingOrInvalidPkceChallenge);
        }
        Ok(Self(value))
    }

    /// Borrow the base64url-encoded challenge string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated RFC 7636 PKCE `code_verifier` (`43..=128` unreserved URI characters).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PkceVerifier(String);

impl PkceVerifier {
    /// Parse and validate `code_verifier` bounds per RFC 7636 §4.1.
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidPkceVerifier`] on invalid length or disallowed characters.
    pub fn parse(raw: impl Into<String>) -> Result<Self, OAuthError> {
        let value = raw.into();
        let valid_len = (43..=128).contains(&value.len());
        let valid_chars = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'));
        if !valid_len || !valid_chars {
            return Err(OAuthError::InvalidPkceVerifier);
        }
        Ok(Self(value))
    }

    /// Derive the corresponding [`PkceS256Challenge`] (`BASE64URL_NO_PAD(SHA256(verifier))`).
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidPkceVerifier`] if SHA-256 hashing fails.
    pub fn derive_s256_challenge(&self) -> Result<PkceS256Challenge, OAuthError> {
        let hash = digest(DigestCode::SHA2_256, self.0.as_bytes())
            .map_err(|_err| OAuthError::InvalidPkceVerifier)?;
        Ok(PkceS256Challenge(URL_SAFE_NO_PAD.encode(hash.raw())))
    }

    /// Verify in constant time that `BASE64URL_NO_PAD(SHA256(self)) == challenge`.
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidPkceVerifier`] on digest mismatch.
    pub fn verify_against(&self, challenge: &PkceS256Challenge) -> Result<(), OAuthError> {
        let computed = self.derive_s256_challenge()?;
        if bool::from(computed.0.as_bytes().ct_eq(challenge.0.as_bytes())) {
            Ok(())
        } else {
            Err(OAuthError::InvalidPkceVerifier)
        }
    }
}

/// Verified RFC 9449 `DPoP` proof claims bound to a sender's JWK thumbprint (`cnf.jkt`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DpopProofClaims {
    /// Unique proof identifier for single-use replay prevention.
    pub jti: String,
    /// Canonical RFC 7638 SHA-256 JWK thumbprint (`cnf.jkt`).
    pub jkt: String,
    /// HTTP method claim (`htm`).
    pub htm: String,
    /// HTTP target URI claim (`htu`).
    pub htu: String,
    /// Issued-at Unix seconds (`iat`).
    pub iat: u64,
}

#[derive(Deserialize)]
struct DpopHeader {
    typ: String,
    alg: String,
    jwk: DpopOkpJwk,
}

#[derive(Deserialize)]
struct DpopOkpJwk {
    kty: String,
    crv: String,
    x: String,
}

#[derive(Deserialize)]
struct DpopPayload {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
}

/// Cryptographically verify an RFC 9449 `DPoP` compact JWS proof (`EdDSA` + OKP `Ed25519`)
/// against `expected_method`, `expected_uri`, and current Unix time `now_unix`.
///
/// # Errors
/// Returns [`DpopVerificationError`] on malformed JWS, wrong header/key, bad signature,
/// `htm`/`htu` mismatch, or stale `iat`.
pub fn verify_dpop_proof(
    proof_jwt: &str,
    expected_method: &str,
    expected_uri: &str,
    now_unix: u64,
) -> Result<DpopProofClaims, DpopVerificationError> {
    let mut parts = proof_jwt.split('.');
    let (Some(head_b64), Some(body_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DpopVerificationError::MalformedJws);
    };

    let head_bytes = URL_SAFE_NO_PAD
        .decode(head_b64.as_bytes())
        .map_err(|_err| DpopVerificationError::MalformedJws)?;
    let body_bytes = URL_SAFE_NO_PAD
        .decode(body_b64.as_bytes())
        .map_err(|_err| DpopVerificationError::MalformedJws)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_err| DpopVerificationError::MalformedJws)?;

    let header: DpopHeader =
        serde_json::from_slice(&head_bytes).map_err(|_err| DpopVerificationError::InvalidHeader)?;
    if header.typ != "dpop+jwt" || header.alg != "EdDSA" {
        return Err(DpopVerificationError::InvalidHeader);
    }
    if header.jwk.kty != "OKP" || header.jwk.crv != "Ed25519" {
        return Err(DpopVerificationError::InvalidJwk);
    }
    let pk_bytes = URL_SAFE_NO_PAD
        .decode(header.jwk.x.as_bytes())
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    if pk_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err(DpopVerificationError::InvalidJwk);
    }

    let verfer = MatterBuilder::new()
        .with_code(VerKeyCode::Ed25519)
        .with_raw(pk_bytes)
        .map_err(|_err| DpopVerificationError::InvalidJwk)?
        .build()
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    let sig_matter = MatterBuilder::new()
        .with_code(SignatureCode::Ed25519Sig)
        .with_raw(sig_bytes)
        .map_err(|_err| DpopVerificationError::InvalidSignature)?
        .build()
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;

    let signing_input = format!("{head_b64}.{body_b64}");
    verify_cesr_signature(&verfer, signing_input.as_bytes(), &sig_matter)
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;

    let payload: DpopPayload =
        serde_json::from_slice(&body_bytes).map_err(|_err| DpopVerificationError::MalformedJws)?;
    if payload.jti.is_empty() {
        return Err(DpopVerificationError::ReplayedJti);
    }
    if !payload.htm.eq_ignore_ascii_case(expected_method) || payload.htu != expected_uri {
        return Err(DpopVerificationError::RequestMismatch);
    }
    if now_unix.abs_diff(payload.iat) > DPOP_MAX_SKEW_SECS {
        return Err(DpopVerificationError::StaleTimestamp);
    }

    // RFC 7638 canonical JSON JWK thumbprint for OKP Ed25519 (keys sorted lexicographically).
    let canonical_jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, header.jwk.x);
    let thumbprint = digest(DigestCode::SHA2_256, canonical_jwk.as_bytes())
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    let jkt = URL_SAFE_NO_PAD.encode(thumbprint.raw());

    Ok(DpopProofClaims {
        jti: payload.jti,
        jkt,
        htm: payload.htm,
        htu: payload.htu,
        iat: payload.iat,
    })
}

/// `OpenID` Connect discovery metadata document (`/.well-known/openid-configuration`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenIdConfiguration {
    /// Issuer URL.
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// JWKS endpoint URL.
    pub jwks_uri: String,
    /// Supported PKCE challenge methods (`["S256"]` only).
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported `DPoP` signing algorithms (`["EdDSA"]`).
    pub dpop_signing_alg_values_supported: Vec<String>,
    /// Supported OAuth 2.1 grant types.
    pub grant_types_supported: Vec<String>,
}

/// One public OKP `Ed25519` JSON Web Key entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JwkEntry {
    /// Key type (`"OKP"`).
    pub kty: String,
    /// Curve (`"Ed25519"`).
    pub crv: String,
    /// Signature algorithm (`"EdDSA"`).
    pub alg: String,
    /// Key use (`"sig"`).
    #[serde(rename = "use")]
    pub key_use: String,
    /// Key identifier (RFC 7638 JWK thumbprint).
    pub kid: String,
    /// Base64url-nopad 32-byte Ed25519 public key.
    pub x: String,
}

/// Public JWKS document (`/.well-known/jwks.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JwkDocument {
    /// Active gateway signing keys.
    pub keys: Vec<JwkEntry>,
}

/// Issued OAuth 2.1 / `DPoP` access token response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// Signed compact `EdDSA` JWT access token.
    pub access_token: String,
    /// Token type (`"DPoP"` when sender-constrained via `cnf.jkt`).
    pub token_type: String,
    /// Lifetime in seconds.
    pub expires_in: u64,
    /// Bound `ControllerAid` subject (`sub`).
    pub subject: String,
    /// Bound `cnf.jkt` `DPoP` JWK thumbprint.
    pub dpop_jkt: String,
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct AccessTokenClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    key_state_said: &'a str,
    cnf: CnfClaim<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<ActorClaim<'a>>,
    iat: u64,
    exp: u64,
}

#[derive(Serialize)]
struct CnfClaim<'a> {
    jkt: &'a str,
}

#[derive(Serialize)]
struct ActorClaim<'a> {
    sub: &'a str,
}

/// Gateway `EdDSA` token issuer backed by a non-transferable [`SoftwareKeyPair`].
#[derive(Clone)]
pub struct GatewayTokenSigner {
    issuer: String,
    key: Arc<SoftwareKeyPair>,
    jwk: JwkEntry,
}

impl GatewayTokenSigner {
    /// Construct a gateway token signer for `issuer` using `key`.
    ///
    /// # Errors
    /// Returns [`OAuthError::SigningFailed`] if the key does not expose an Ed25519 verifying key.
    pub fn new(issuer: impl Into<String>, key: SoftwareKeyPair) -> Result<Self, OAuthError> {
        let vk = key
            .current_verifying_key()
            .map_err(|err| OAuthError::SigningFailed {
                reason: err.to_string(),
            })?;
        let raw = vk.as_matter().raw();
        if raw.len() != 32 {
            return Err(OAuthError::SigningFailed {
                reason: String::from("gateway token signer requires a 32-byte Ed25519 key"),
            });
        }
        let x = URL_SAFE_NO_PAD.encode(raw);
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let kid_digest = digest(DigestCode::SHA2_256, canonical.as_bytes()).map_err(|err| {
            OAuthError::SigningFailed {
                reason: err.to_string(),
            }
        })?;
        let kid = URL_SAFE_NO_PAD.encode(kid_digest.raw());
        let jwk = JwkEntry {
            kty: String::from("OKP"),
            crv: String::from("Ed25519"),
            alg: String::from("EdDSA"),
            key_use: String::from("sig"),
            kid,
            x,
        };
        Ok(Self {
            issuer: issuer.into(),
            key: Arc::new(key),
            jwk,
        })
    }

    /// Gateway issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Discovery document for `/.well-known/openid-configuration`.
    #[must_use]
    pub fn openid_configuration(&self) -> OpenIdConfiguration {
        let base = self.issuer.trim_end_matches('/');
        OpenIdConfiguration {
            issuer: base.to_owned(),
            authorization_endpoint: format!("{base}/oauth/authorize"),
            token_endpoint: format!("{base}/oauth/token"),
            jwks_uri: format!("{base}/.well-known/jwks.json"),
            code_challenge_methods_supported: vec![String::from("S256")],
            dpop_signing_alg_values_supported: vec![String::from("EdDSA")],
            grant_types_supported: vec![
                String::from("authorization_code"),
                String::from(TOKEN_EXCHANGE_GRANT_TYPE),
            ],
        }
    }

    /// Public JWKS document for `/.well-known/jwks.json`.
    #[must_use]
    pub fn jwks_document(&self) -> JwkDocument {
        JwkDocument {
            keys: vec![self.jwk.clone()],
        }
    }

    /// Mint a `DPoP`-bound (`cnf.jkt`) `EdDSA` JWT carrying `sub`, `key_state_said`, and
    /// optional delegated `act.sub`.
    ///
    /// # Errors
    /// Returns [`OAuthError::SigningFailed`] if serialization or signing fails.
    pub fn mint_dpop_token(
        &self,
        subject: &ControllerAid,
        key_state_said: &EventSaid,
        dpop_jkt: &str,
        delegated_actor: Option<&DeviceNodeAid>,
        now_unix: u64,
    ) -> Result<TokenResponse, OAuthError> {
        let header = JwtHeader {
            alg: "EdDSA",
            typ: "at+jwt",
            kid: &self.jwk.kid,
        };
        let sub_str = subject.to_qb64();
        let ks_str = key_state_said.to_qb64();
        let actor_str = delegated_actor.map(DeviceNodeAid::to_qb64);
        let exp = now_unix.saturating_add(DEFAULT_ACCESS_TOKEN_TTL_SECS);
        let claims = AccessTokenClaims {
            iss: &self.issuer,
            sub: &sub_str,
            key_state_said: &ks_str,
            cnf: CnfClaim { jkt: dpop_jkt },
            act: actor_str.as_deref().map(|sub| ActorClaim { sub }),
            iat: now_unix,
            exp,
        };
        let head_json = serde_json::to_vec(&header).map_err(|err| OAuthError::SigningFailed {
            reason: err.to_string(),
        })?;
        let body_json = serde_json::to_vec(&claims).map_err(|err| OAuthError::SigningFailed {
            reason: err.to_string(),
        })?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(head_json),
            URL_SAFE_NO_PAD.encode(body_json)
        );
        let sig = self
            .key
            .sign_unindexed(signing_input.as_bytes())
            .map_err(|err| OAuthError::SigningFailed {
                reason: err.to_string(),
            })?;
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.raw()));
        Ok(TokenResponse {
            access_token: jwt,
            token_type: String::from("DPoP"),
            expires_in: DEFAULT_ACCESS_TOKEN_TTL_SECS,
            subject: sub_str,
            dpop_jkt: dpop_jkt.to_owned(),
        })
    }
}

/// Request to register one OAuth 2.1 authorization code bound to a PKCE `S256` challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationCodeSpec {
    /// OAuth client identifier.
    pub client_id: String,
    /// Exact redirect URI bound to the code.
    pub redirect_uri: String,
    /// Authenticated KERI controller AID.
    pub subject: ControllerAid,
    /// Verified `key_state_said` at authorization time.
    pub key_state_said: EventSaid,
    /// Mandatory RFC 7636 `S256` PKCE challenge.
    pub pkce_challenge: PkceS256Challenge,
}

/// Issued single-use OAuth 2.1 authorization code.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationCodeIssue {
    /// Opaque single-use authorization code.
    pub code: String,
    /// Lifetime in seconds.
    pub expires_in: u64,
}

/// Request to redeem an authorization code with PKCE `code_verifier` and `DPoP` proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedeemAuthorizationCode {
    /// Authorization code issued by `/oauth/authorize`.
    pub code: String,
    /// Client ID that must match the issued code.
    pub client_id: String,
    /// Redirect URI that must match the issued code.
    pub redirect_uri: String,
    /// RFC 7636 PKCE `code_verifier`.
    pub code_verifier: String,
    /// Verified `DPoP` proof claims for this `/oauth/token` call.
    pub dpop: DpopProofClaims,
}

/// Request for RFC 8693 Token Exchange mapping onto a KERI delegated sub-AID chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenExchangeSpec {
    /// Raw verified root controller KEL stream bytes.
    pub root_kel_cesr: Vec<u8>,
    /// Raw delegated agent/device KEL stream bytes (`dip`/`drt`).
    pub delegate_kel_cesr: Vec<u8>,
    /// Verified `DPoP` proof claims for this `/oauth/token` call.
    pub dpop: DpopProofClaims,
}

/// Issued `OpenID4VP` 1.0 presentation challenge nonce.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpChallenge {
    /// Single-use cryptographic challenge nonce.
    pub nonce: String,
    /// Expected verifier audience.
    pub audience: String,
    /// Expiration Unix seconds.
    pub expires_at: u64,
}

/// Submitted `OpenID4VP` 1.0 presentation bound to a gateway challenge nonce.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpSubmission {
    /// Challenge nonce previously issued by `/vp/challenge`.
    pub nonce: String,
    /// Verifier audience matching the challenge.
    pub audience: String,
    /// Presenter's `ControllerAid`.
    pub presenter_aid: String,
    /// Base64url-nopad CESR stream of the presenter's KEL.
    pub presenter_kel_b64: String,
    /// Base64url-nopad raw Ed25519 signature over `"{nonce}:{audience}:{presenter_aid}"`.
    pub signature_b64: String,
}

/// Verified `OpenID4VP` 1.0 presentation receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpVerificationReceipt {
    /// Verified presenter `ControllerAid`.
    pub presenter_aid: String,
    /// Verified latest event SAID of the presenter's KEL.
    pub key_state_said: String,
    /// Consumed nonce.
    pub nonce: String,
}

#[derive(Clone)]
struct PendingAuthCode {
    spec: AuthorizationCodeSpec,
    expires_at: u64,
}

#[derive(Clone)]
struct PendingVpChallenge {
    audience: String,
    expires_at: u64,
}

fn current_unix_secs() -> Result<u64, OAuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_err| OAuthError::ClockUnavailable)
}

/// Pure Bombay actor holding bounded ephemeral OAuth 2.1 authorization codes, `DPoP` `jti`
/// replay windows, and `OpenID4VP` presentation nonces (zero locks, zero local DB).
pub struct OAuthLedgerActor {
    signer: GatewayTokenSigner,
    next_seq: u64,
    codes: BTreeMap<String, PendingAuthCode>,
    code_order: VecDeque<String>,
    seen_jtis: BTreeMap<String, u64>,
    jti_order: VecDeque<String>,
    vp_nonces: BTreeMap<String, PendingVpChallenge>,
    vp_order: VecDeque<String>,
    max_codes: NonZeroUsize,
    max_jtis: NonZeroUsize,
    max_vp_nonces: NonZeroUsize,
}

impl OAuthLedgerActor {
    /// Construct an ephemeral OAuth ledger actor backed by `signer`.
    #[must_use]
    pub fn new(signer: GatewayTokenSigner) -> Self {
        Self {
            signer,
            next_seq: 1,
            codes: BTreeMap::new(),
            code_order: VecDeque::new(),
            seen_jtis: BTreeMap::new(),
            jti_order: VecDeque::new(),
            vp_nonces: BTreeMap::new(),
            vp_order: VecDeque::new(),
            max_codes: NonZeroUsize::new(DEFAULT_MAX_AUTH_CODES).unwrap_or(NonZeroUsize::MIN),
            max_jtis: NonZeroUsize::new(DEFAULT_MAX_DPOP_JTIS).unwrap_or(NonZeroUsize::MIN),
            max_vp_nonces: NonZeroUsize::new(DEFAULT_MAX_VP_NONCES).unwrap_or(NonZeroUsize::MIN),
        }
    }

    fn derive_opaque_token(&mut self, domain: &str, salt: &str) -> Result<String, OAuthError> {
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(OAuthError::SigningFailed {
                reason: String::from("opaque code sequence exhausted"),
            })?;
        let material = format!("{domain}:{seq}:{salt}:{}", self.signer.issuer());
        let hash = digest(DigestCode::Blake3_256, material.as_bytes()).map_err(|err| {
            OAuthError::SigningFailed {
                reason: err.to_string(),
            }
        })?;
        Ok(URL_SAFE_NO_PAD.encode(hash.raw()))
    }

    fn record_dpop_jti(&mut self, jti: &str, now: u64) -> Result<(), OAuthError> {
        if let Some(&seen_at) = self.seen_jtis.get(jti)
            && now.saturating_sub(seen_at) <= DPOP_MAX_SKEW_SECS.saturating_mul(2)
        {
            return Err(OAuthError::Dpop(DpopVerificationError::ReplayedJti));
        }
        let key = jti.to_owned();
        if self.seen_jtis.insert(key.clone(), now).is_none() {
            self.jti_order.push_back(key);
            while self.jti_order.len() > self.max_jtis.get() {
                if let Some(oldest) = self.jti_order.pop_front() {
                    let _ = self.seen_jtis.remove(&oldest);
                }
            }
        }
        Ok(())
    }
}

#[bombay::actor]
impl OAuthLedgerActor {
    /// Issue a single-use authorization code bound to `spec`'s PKCE `S256` challenge.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if the system clock or code derivation fails.
    pub fn issue_authorization_code(
        &mut self,
        spec: AuthorizationCodeSpec,
    ) -> Result<AuthorizationCodeIssue, OAuthError> {
        let now = current_unix_secs()?;
        let code = self.derive_opaque_token("selo.oauth.code.v1", spec.pkce_challenge.as_str())?;
        let expires_at = now.saturating_add(DEFAULT_AUTH_CODE_TTL_SECS);
        let _ = self
            .codes
            .insert(code.clone(), PendingAuthCode { spec, expires_at });
        self.code_order.push_back(code.clone());
        while self.code_order.len() > self.max_codes.get() {
            if let Some(oldest) = self.code_order.pop_front() {
                let _ = self.codes.remove(&oldest);
            }
        }
        Ok(AuthorizationCodeIssue {
            code,
            expires_in: DEFAULT_AUTH_CODE_TTL_SECS,
        })
    }

    /// Consume an authorization code after verifying PKCE `S256` and single-use `DPoP` `jti`,
    /// minting a `DPoP`-bound `EdDSA` JWT.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if `DPoP` replay, code lookup, PKCE `S256`, or signing fails.
    pub fn redeem_authorization_code(
        &mut self,
        request: RedeemAuthorizationCode,
    ) -> Result<TokenResponse, OAuthError> {
        let now = current_unix_secs()?;
        self.record_dpop_jti(&request.dpop.jti, now)?;

        let pending = self
            .codes
            .remove(&request.code)
            .ok_or(OAuthError::InvalidAuthorizationCode)?;
        if now > pending.expires_at {
            return Err(OAuthError::InvalidAuthorizationCode);
        }
        if pending.spec.client_id != request.client_id
            || pending.spec.redirect_uri != request.redirect_uri
        {
            return Err(OAuthError::AuthorizationBindingMismatch);
        }
        let verifier = PkceVerifier::parse(request.code_verifier)?;
        verifier.verify_against(&pending.spec.pkce_challenge)?;

        self.signer.mint_dpop_token(
            &pending.spec.subject,
            &pending.spec.key_state_said,
            &request.dpop.jkt,
            None,
            now,
        )
    }

    /// Verify a KERI delegation chain (`root_kel` -> `delegate_kel`) and mint an RFC 8693
    /// `DPoP`-bound delegated access token (`sub = root`, `act.sub = delegate`).
    ///
    /// # Errors
    /// Returns [`OAuthError`] if `DPoP` replay, delegation verification, or signing fails.
    pub fn exchange_delegated_token(
        &mut self,
        request: TokenExchangeSpec,
    ) -> Result<TokenResponse, OAuthError> {
        let now = current_unix_secs()?;
        self.record_dpop_jti(&request.dpop.jti, now)?;

        let verifier = Verifier::new(VerificationPolicy::standard());
        let root_kel = verifier
            .verify_kel_stream(&request.root_kel_cesr)
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;
        let delegate_kel = verifier
            .verify_delegated_kel_stream(&request.delegate_kel_cesr, &root_kel)
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;
        let _chain = verifier
            .verify_delegation_chain(&delegate_kel, &[&root_kel])
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;

        let root_aid = ControllerAid::new(root_kel.state().prefix().clone().into_static())
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;
        let delegate_aid = DeviceNodeAid::new(delegate_kel.state().prefix().clone().into_static())
            .map_err(|err| OAuthError::InvalidDelegationProof {
                reason: err.to_string(),
            })?;
        let latest =
            root_kel
                .events()
                .last()
                .ok_or_else(|| OAuthError::InvalidDelegationProof {
                    reason: String::from("root KEL contains no committed events"),
                })?;
        let key_state_said = EventSaid::new(latest.coordinate().said().clone());

        self.signer.mint_dpop_token(
            &root_aid,
            &key_state_said,
            &request.dpop.jkt,
            Some(&delegate_aid),
            now,
        )
    }

    /// Issue a fresh single-use `OpenID4VP` 1.0 challenge nonce bound to `audience`.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if the system clock or nonce derivation fails.
    pub fn issue_vp_challenge(&mut self, audience: String) -> Result<VpChallenge, OAuthError> {
        let now = current_unix_secs()?;
        let nonce = self.derive_opaque_token("selo.oid4vp.nonce.v1", &audience)?;
        let expires_at = now.saturating_add(Duration::from_secs(120).as_secs());
        let _ = self.vp_nonces.insert(
            nonce.clone(),
            PendingVpChallenge {
                audience: audience.clone(),
                expires_at,
            },
        );
        self.vp_order.push_back(nonce.clone());
        while self.vp_order.len() > self.max_vp_nonces.get() {
            if let Some(oldest) = self.vp_order.pop_front() {
                let _ = self.vp_nonces.remove(&oldest);
            }
        }
        Ok(VpChallenge {
            nonce,
            audience,
            expires_at,
        })
    }

    /// Verify and consume an `OpenID4VP` 1.0 presentation against the presenter's KERI KEL.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if the challenge is invalid/replayed or signature fails.
    pub fn verify_vp_submission(
        &mut self,
        submission: VpSubmission,
    ) -> Result<VpVerificationReceipt, OAuthError> {
        let now = current_unix_secs()?;
        let pending = self
            .vp_nonces
            .remove(&submission.nonce)
            .ok_or(OAuthError::InvalidVpChallenge)?;
        if now > pending.expires_at || pending.audience != submission.audience {
            return Err(OAuthError::InvalidVpChallenge);
        }

        let kel_bytes = URL_SAFE_NO_PAD
            .decode(submission.presenter_kel_b64.as_bytes())
            .map_err(|_err| OAuthError::InvalidVpSignature {
                reason: String::from("presenter_kel_b64 is not valid base64url"),
            })?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(submission.signature_b64.as_bytes())
            .map_err(|_err| OAuthError::InvalidVpSignature {
                reason: String::from("signature_b64 is not valid base64url"),
            })?;

        let verified_kel = Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(&kel_bytes)
            .map_err(|err| OAuthError::InvalidVpSignature {
                reason: err.to_string(),
            })?;
        let actual_aid = ControllerAid::new(verified_kel.state().prefix().clone().into_static())
            .map_err(|err| OAuthError::InvalidVpSignature {
                reason: err.to_string(),
            })?
            .to_qb64();
        if actual_aid != submission.presenter_aid {
            return Err(OAuthError::InvalidVpSignature {
                reason: String::from("presenter_aid does not match verified KEL prefix"),
            });
        }
        let key =
            verified_kel
                .state()
                .keys()
                .first()
                .ok_or_else(|| OAuthError::InvalidVpSignature {
                    reason: String::from("presenter KEL has no active signing key"),
                })?;
        let sig_matter = MatterBuilder::new()
            .with_code(SignatureCode::Ed25519Sig)
            .with_raw(sig_bytes)
            .map_err(|err| OAuthError::InvalidVpSignature {
                reason: err.to_string(),
            })?
            .build()
            .map_err(|err| OAuthError::InvalidVpSignature {
                reason: err.to_string(),
            })?;

        let transcript = format!(
            "{}:{}:{}",
            submission.nonce, submission.audience, submission.presenter_aid
        );
        verify_cesr_signature(key.as_matter(), transcript.as_bytes(), &sig_matter).map_err(
            |err| OAuthError::InvalidVpSignature {
                reason: err.to_string(),
            },
        )?;
        let latest =
            verified_kel
                .events()
                .last()
                .ok_or_else(|| OAuthError::InvalidVpSignature {
                    reason: String::from("presenter KEL has no committed events"),
                })?;

        Ok(VpVerificationReceipt {
            presenter_aid: actual_aid,
            key_state_said: latest.coordinate().said().to_qb64(),
            nonce: submission.nonce,
        })
    }
}
