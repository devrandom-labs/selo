//! Cryptographic verification and token-signing primitives for `selo-gateway`:
//! - OS CSPRNG opaque token generation (`getrandom`);
//! - Mandatory RFC 7636 `S256`-only `PKCE`;
//! - RFC 9449 `DPoP` supporting both `EdDSA` (`OKP`/`Ed25519`) and hardware-backed
//!   `ES256` (`EC`/`P-256`) with canonical RFC 7638 `cnf.jkt` thumbprints;
//! - Multi-algorithm, threshold-aware KERI signature verification via `keri::Authority`;
//! - `EdDSA` `at+jwt` minting (`iss`, `sub`, `aud`, `client_id`, `jti`, `cnf.jkt`, `act.sub`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, SignatureCode, VerKeyCode};
use cesr::core::primitives::Siger;
use cesr::crypto::{digest, verify as verify_cesr_signature};
use keri::Authority;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use selo_core::{ControllerAid, DeviceNodeAid, EventSaid, Signer, SoftwareKeyPair};
use selo_verify::VerifiedKel;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DPOP_MAX_SKEW_SECS, DpopVerificationError, MAX_DPOP_JTI_LEN,
    OAuthError, TOKEN_EXCHANGE_GRANT_TYPE,
};

/// Generate 32 bytes of OS CSPRNG entropy encoded as 43-char base64url-nopad.
///
/// # Errors
/// Returns [`OAuthError::EntropyUnavailable`] if the operating system CSPRNG fails.
pub fn generate_random_token() -> Result<String, OAuthError> {
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw).map_err(|err| OAuthError::EntropyUnavailable {
        reason: err.to_string(),
    })?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

/// Closed `PKCE` challenge method set (OAuth 2.1 strictly permits `S256` only; `plain` forbidden).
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

/// Validated RFC 7636 `S256` `PKCE` challenge (43-character base64url-nopad SHA-256 digest).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PkceS256Challenge(String);

impl PkceS256Challenge {
    /// Validate a 43-character base64url-encoded 32-byte SHA-256 `PKCE` challenge.
    ///
    /// # Errors
    /// Returns [`OAuthError::MissingOrInvalidPkceChallenge`] if decoding does not yield 32 bytes.
    pub fn parse(raw: impl Into<String>) -> Result<Self, OAuthError> {
        let value = raw.into();
        let decoded = URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|err| {
            OAuthError::MissingOrInvalidPkceChallenge {
                reason: err.to_string(),
            }
        })?;
        if decoded.len() != 32 {
            return Err(OAuthError::MissingOrInvalidPkceChallenge {
                reason: String::from("S256 challenge must decode to 32 bytes"),
            });
        }
        Ok(Self(value))
    }

    /// Borrow the base64url-encoded challenge string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated RFC 7636 `PKCE` `code_verifier` (`43..=128` unreserved URI characters).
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
        let hash = digest(DigestCode::SHA2_256, self.0.as_bytes()).map_err(|err| {
            OAuthError::SigningFailed {
                reason: format!("PKCE SHA-256 digest failed: {err}"),
            }
        })?;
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
#[serde(deny_unknown_fields)]
struct DpopHeader {
    typ: String,
    alg: String,
    jwk: DpopJwk,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DpopJwk {
    kty: String,
    crv: String,
    x: String,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct DpopPayload {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
}

fn verify_dpop_eddsa(
    jwk: &DpopJwk,
    signing_input: &str,
    sig_bytes: Vec<u8>,
) -> Result<String, DpopVerificationError> {
    if jwk.kty != "OKP" || jwk.crv != "Ed25519" || jwk.y.is_some() {
        return Err(DpopVerificationError::InvalidJwk);
    }
    let pk_bytes = URL_SAFE_NO_PAD.decode(jwk.x.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;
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
    verify_cesr_signature(&verfer, signing_input.as_bytes(), &sig_matter)
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;

    // RFC 7638 canonical JSON JWK thumbprint for OKP Ed25519.
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, jwk.x);
    let thumbprint = digest(DigestCode::SHA2_256, canonical.as_bytes())
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    Ok(URL_SAFE_NO_PAD.encode(thumbprint.raw()))
}

fn verify_dpop_es256(
    jwk: &DpopJwk,
    signing_input: &str,
    sig_bytes: &[u8],
) -> Result<String, DpopVerificationError> {
    let Some(y_b64) = jwk.y.as_deref() else {
        return Err(DpopVerificationError::InvalidJwk);
    };
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return Err(DpopVerificationError::InvalidJwk);
    }
    let x_bytes = URL_SAFE_NO_PAD.decode(jwk.x.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;
    let y_bytes = URL_SAFE_NO_PAD.decode(y_b64.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;
    if x_bytes.len() != 32 || y_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err(DpopVerificationError::InvalidJwk);
    }
    // Validate the FULL uncompressed SEC1 point (0x04 || x || y) lies on P-256 so an
    // attacker cannot pair a fake `y` with the same parity to mint distinct `cnf.jkt` values.
    let mut uncompressed = [0_u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&x_bytes);
    uncompressed[33..65].copy_from_slice(&y_bytes);
    let verifying_key = P256VerifyingKey::from_sec1_bytes(&uncompressed)
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    let compressed = verifying_key.to_encoded_point(true).as_bytes().to_vec();

    // RFC 7515 ES256 hardware enclaves (Secure Enclave / StrongBox) emit standard IEEE P1363
    // (r || s) signatures that may be high-S; normalize to low-S before CESR verification.
    let parsed_sig = P256Signature::from_slice(sig_bytes)
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;
    let normalized_sig = parsed_sig.normalize_s().unwrap_or(parsed_sig);

    let verfer = MatterBuilder::new()
        .with_code(VerKeyCode::ECDSA256r1)
        .with_raw(compressed)
        .map_err(|_err| DpopVerificationError::InvalidJwk)?
        .build()
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    let sig_matter = MatterBuilder::new()
        .with_code(SignatureCode::ECDSA256r1Sig)
        .with_raw(normalized_sig.to_bytes().to_vec())
        .map_err(|_err| DpopVerificationError::InvalidSignature)?
        .build()
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;
    verify_cesr_signature(&verfer, signing_input.as_bytes(), &sig_matter)
        .map_err(|_err| DpopVerificationError::InvalidSignature)?;

    // RFC 7638 canonical JSON JWK thumbprint for EC P-256 (keys sorted: crv, kty, x, y).
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{y_b64}"}}"#,
        jwk.x
    );
    let thumbprint = digest(DigestCode::SHA2_256, canonical.as_bytes())
        .map_err(|_err| DpopVerificationError::InvalidJwk)?;
    Ok(URL_SAFE_NO_PAD.encode(thumbprint.raw()))
}

/// Cryptographically verify an RFC 9449 `DPoP` compact JWS proof (`EdDSA` OKP `Ed25519` or
/// hardware-backed `ES256` EC `P-256`) against `expected_method`, `expected_uri`, and
/// `now_unix`.
///
/// # Errors
/// Returns [`DpopVerificationError`] on malformed JWS, unsupported algorithm, invalid JWK,
/// invalid signature, `htm`/`htu` mismatch, overlong/empty `jti`, or stale `iat`.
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
        return Err(DpopVerificationError::MalformedJws {
            detail: String::from("expected 3 dot-separated JWS segments"),
        });
    };

    let head_bytes = URL_SAFE_NO_PAD.decode(head_b64.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;
    let body_bytes = URL_SAFE_NO_PAD.decode(body_b64.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).map_err(|err| {
        DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        }
    })?;

    let header: DpopHeader =
        serde_json::from_slice(&head_bytes).map_err(|_err| DpopVerificationError::InvalidHeader)?;
    if header.typ != "dpop+jwt" {
        return Err(DpopVerificationError::InvalidHeader);
    }

    let signing_input = format!("{head_b64}.{body_b64}");
    let jkt = match header.alg.as_str() {
        "EdDSA" => verify_dpop_eddsa(&header.jwk, &signing_input, sig_bytes)?,
        "ES256" => verify_dpop_es256(&header.jwk, &signing_input, &sig_bytes)?,
        _ => return Err(DpopVerificationError::InvalidHeader),
    };

    let payload: DpopPayload =
        serde_json::from_slice(&body_bytes).map_err(|err| DpopVerificationError::MalformedJws {
            detail: err.to_string(),
        })?;
    let valid_jti = !payload.jti.is_empty()
        && payload.jti.len() <= MAX_DPOP_JTI_LEN
        && payload.jti.bytes().all(|b| b.is_ascii_graphic());
    if !valid_jti {
        return Err(DpopVerificationError::ReplayedJti);
    }
    if !payload.htm.eq_ignore_ascii_case(expected_method) || payload.htu != expected_uri {
        return Err(DpopVerificationError::RequestMismatch);
    }
    if now_unix.abs_diff(payload.iat) > DPOP_MAX_SKEW_SECS {
        return Err(DpopVerificationError::StaleTimestamp);
    }

    Ok(DpopProofClaims {
        jti: payload.jti,
        jkt,
        htm: payload.htm,
        htu: payload.htu,
        iat: payload.iat,
    })
}

/// Verify indexed CESR `qb64` signatures (`Siger`s) over `transcript` against `verified_kel`'s
/// current authoritative keys and signing threshold (supporting Ed25519, hardware P-256
/// `ECDSA256r1`, secp256k1, Ed448, ML-DSA, and SLH-DSA, plus multi-sig thresholds).
///
/// # Errors
/// Returns [`OAuthError::InvalidProofSignature`] if the signature list is empty, malformed,
/// or does not satisfy the key state's current signing threshold.
pub fn verify_keri_threshold_signatures(
    verified_kel: &VerifiedKel,
    transcript: &[u8],
    signatures_qb64: &[String],
) -> Result<(), OAuthError> {
    if signatures_qb64.is_empty() || signatures_qb64.len() > 64 {
        return Err(OAuthError::InvalidProofSignature {
            reason: String::from("proof requires between 1 and 64 indexed CESR signatures"),
        });
    }
    let mut sigers = Vec::with_capacity(signatures_qb64.len());
    for raw in signatures_qb64 {
        let (indexer, consumed) =
            IndexerBuilder::new()
                .from_qb64(raw.as_bytes())
                .map_err(|err| OAuthError::InvalidProofSignature {
                    reason: format!("invalid indexed CESR signature: {err}"),
                })?;
        if consumed != raw.len() {
            return Err(OAuthError::InvalidProofSignature {
                reason: String::from("trailing bytes in indexed CESR signature"),
            });
        }
        sigers.push(Siger::new(indexer));
    }
    let authority = Authority::new(
        verified_kel.state().keys(),
        verified_kel.state().threshold(),
    );
    authority
        .verify(transcript, &sigers)
        .map_err(|err| OAuthError::InvalidProofSignature {
            reason: format!("KERI signing threshold not satisfied: {err}"),
        })?;
    Ok(())
}

/// Encode a domain-separated, length-prefixed canonical transcript so fields containing
/// colons, slashes, or pipes can NEVER collide across flows or boundaries (`M-A`).
fn encode_transcript(domain: &str, fields: &[&str]) -> String {
    let mut out = String::from(domain);
    for field in fields {
        out.push('|');
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
    }
    out
}

/// Canonical domain-separated transcript signed by a controller to authorize an OAuth 2.1
/// code request.
#[must_use]
pub fn authorize_challenge_transcript(
    nonce: &str,
    issuer: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    subject_aid: &str,
) -> String {
    encode_transcript(
        "selo-oauth-authorize-v1",
        &[
            nonce,
            issuer,
            client_id,
            redirect_uri,
            code_challenge,
            subject_aid,
        ],
    )
}

/// Canonical domain-separated transcript signed by a delegate's keys to bind an RFC 8693
/// token exchange to the request's `DPoP` key thumbprint (`cnf.jkt`).
#[must_use]
pub fn token_exchange_transcript(
    nonce: &str,
    issuer: &str,
    client_id: &str,
    dpop_jkt: &str,
    root_aid: &str,
    delegate_aid: &str,
) -> String {
    encode_transcript(
        "selo-token-exchange-v1",
        &[nonce, issuer, client_id, dpop_jkt, root_aid, delegate_aid],
    )
}

/// Canonical domain-separated transcript signed by a presenter for `OpenID4VP` 1.0
/// verification.
#[must_use]
pub fn vp_challenge_transcript(nonce: &str, audience: &str, presenter_aid: &str) -> String {
    encode_transcript("selo-oid4vp-v1", &[nonce, audience, presenter_aid])
}

/// `OpenID` Connect discovery metadata document (`/.well-known/openid-configuration`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenIdConfiguration {
    /// Issuer URL (normalized without trailing slash).
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// JWKS endpoint URL.
    pub jwks_uri: String,
    /// Supported `PKCE` challenge methods (`["S256"]` only).
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported `DPoP` signing algorithms (`["EdDSA", "ES256"]`).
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

/// Parameters for minting a `DPoP`-bound `at+jwt` access token.
pub struct AccessTokenMintRequest<'a> {
    /// Authenticated controller AID (`sub`).
    pub subject: &'a ControllerAid,
    /// Verified tip event SAID (`key_state_said`).
    pub key_state_said: &'a EventSaid,
    /// Target resource audience (`aud`).
    pub audience: &'a str,
    /// Registered OAuth client identifier (`client_id`).
    pub client_id: &'a str,
    /// Bound `DPoP` JWK thumbprint (`cnf.jkt`).
    pub dpop_jkt: &'a str,
    /// Optional delegated device/agent AID (`act.sub`).
    pub delegated_actor: Option<&'a DeviceNodeAid>,
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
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
    aud: &'a str,
    client_id: &'a str,
    jti: &'a str,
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

/// Standard RFC 2104 HMAC-SHA256 over `DigestCode::SHA2_256` with a 32-byte key.
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> Result<[u8; 32], OAuthError> {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5C_u8; 64];
    for (idx, &k) in key.iter().enumerate() {
        ipad[idx] ^= k;
        opad[idx] ^= k;
    }
    let mut inner_input = Vec::with_capacity(64 + message.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(message);
    let inner_hash =
        digest(DigestCode::SHA2_256, &inner_input).map_err(|err| OAuthError::SigningFailed {
            reason: err.to_string(),
        })?;
    let mut outer_input = [0_u8; 96];
    outer_input[..64].copy_from_slice(&opad);
    outer_input[64..].copy_from_slice(inner_hash.raw());
    let outer_hash =
        digest(DigestCode::SHA2_256, &outer_input).map_err(|err| OAuthError::SigningFailed {
            reason: err.to_string(),
        })?;
    let mut mac = [0_u8; 32];
    mac.copy_from_slice(outer_hash.raw());
    Ok(mac)
}

const CHALLENGE_MAC_DOMAIN: &[u8] = b"selo-gw-challenge-v1|";

fn challenge_mac_payload(
    nonce_raw: &[u8; 24],
    expires_at: u64,
    audience: &str,
) -> Result<Vec<u8>, OAuthError> {
    let aud_len =
        u64::try_from(audience.len()).map_err(|_overflow| OAuthError::InvalidChallenge)?;
    let mut buf = Vec::with_capacity(CHALLENGE_MAC_DOMAIN.len() + 24 + 8 + 8 + audience.len());
    buf.extend_from_slice(CHALLENGE_MAC_DOMAIN);
    buf.extend_from_slice(nonce_raw);
    buf.extend_from_slice(&expires_at.to_be_bytes());
    buf.extend_from_slice(&aud_len.to_be_bytes());
    buf.extend_from_slice(audience.as_bytes());
    Ok(buf)
}

/// Gateway `EdDSA` token issuer and stateless challenge MAC authenticator backed by a
/// non-transferable [`SoftwareKeyPair`] and an OS-CSPRNG per-instance challenge MAC key.
#[derive(Clone)]
pub struct GatewayTokenSigner {
    issuer: String,
    key: Arc<SoftwareKeyPair>,
    challenge_mac_key: Arc<[u8; 32]>,
    jwk: JwkEntry,
}

impl GatewayTokenSigner {
    /// Construct a gateway token signer for `issuer` (normalized without trailing slash).
    ///
    /// # Errors
    /// Returns [`OAuthError::SigningFailed`] or [`OAuthError::EntropyUnavailable`] if the
    /// key does not expose a 32-byte Ed25519 key or OS entropy fails.
    pub fn new(issuer: impl Into<String>, key: SoftwareKeyPair) -> Result<Self, OAuthError> {
        let normalized_issuer = issuer.into().trim_end_matches('/').to_owned();
        if normalized_issuer.is_empty() {
            return Err(OAuthError::SigningFailed {
                reason: String::from("gateway issuer URL must not be empty"),
            });
        }
        let mut mac_key = [0_u8; 32];
        getrandom::fill(&mut mac_key).map_err(|err| OAuthError::EntropyUnavailable {
            reason: err.to_string(),
        })?;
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
            issuer: normalized_issuer,
            key: Arc::new(key),
            challenge_mac_key: Arc::new(mac_key),
            jwk,
        })
    }

    /// Mint a stateless HMAC-SHA256-authenticated challenge token bound to `audience` and
    /// `expires_at` (`M-C`: allocates zero actor memory on challenge issuance).
    ///
    /// # Errors
    /// Returns [`OAuthError`] if OS entropy, clock arithmetic, or MAC computation fails.
    pub fn mint_stateless_challenge(
        &self,
        audience: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<super::VpChallenge, OAuthError> {
        let mut nonce_raw = [0_u8; 24];
        getrandom::fill(&mut nonce_raw).map_err(|err| OAuthError::EntropyUnavailable {
            reason: err.to_string(),
        })?;
        let expires_at = now_unix
            .checked_add(ttl_secs)
            .ok_or(OAuthError::ClockUnavailable)?;
        let payload = challenge_mac_payload(&nonce_raw, expires_at, audience)?;
        let mac = hmac_sha256(&self.challenge_mac_key, &payload)?;
        let mut token_bytes = [0_u8; 64];
        token_bytes[..24].copy_from_slice(&nonce_raw);
        token_bytes[24..32].copy_from_slice(&expires_at.to_be_bytes());
        token_bytes[32..64].copy_from_slice(&mac);
        Ok(super::VpChallenge {
            nonce: URL_SAFE_NO_PAD.encode(token_bytes),
            audience: audience.to_owned(),
            expires_at,
        })
    }

    /// Verify a stateless challenge token's HMAC-SHA256 tag, audience binding, and expiry
    /// in constant time, returning its `expires_at` Unix timestamp (`M-C`).
    ///
    /// # Errors
    /// Returns [`OAuthError::InvalidChallenge`] if malformed, expired, wrong audience, or
    /// MAC verification fails.
    pub fn verify_stateless_challenge(
        &self,
        token: &str,
        expected_audience: &str,
        now_unix: u64,
    ) -> Result<u64, OAuthError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(token.as_bytes())
            .map_err(|_err| OAuthError::InvalidChallenge)?;
        if decoded.len() != 64 {
            return Err(OAuthError::InvalidChallenge);
        }
        let mut nonce_raw = [0_u8; 24];
        nonce_raw.copy_from_slice(&decoded[..24]);
        let mut exp_bytes = [0_u8; 8];
        exp_bytes.copy_from_slice(&decoded[24..32]);
        let expires_at = u64::from_be_bytes(exp_bytes);
        if now_unix > expires_at {
            return Err(OAuthError::InvalidChallenge);
        }
        let payload = challenge_mac_payload(&nonce_raw, expires_at, expected_audience)?;
        let expected_mac = hmac_sha256(&self.challenge_mac_key, &payload)?;
        if !bool::from(decoded[32..64].ct_eq(&expected_mac)) {
            return Err(OAuthError::InvalidChallenge);
        }
        Ok(expires_at)
    }

    /// Normalized gateway issuer URL (guaranteed free of trailing slashes).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Discovery document for `/.well-known/openid-configuration`.
    #[must_use]
    pub fn openid_configuration(&self) -> OpenIdConfiguration {
        let base = &self.issuer;
        OpenIdConfiguration {
            issuer: base.clone(),
            authorization_endpoint: format!("{base}/oauth/authorize"),
            token_endpoint: format!("{base}/oauth/token"),
            jwks_uri: format!("{base}/.well-known/jwks.json"),
            code_challenge_methods_supported: vec![String::from("S256")],
            dpop_signing_alg_values_supported: vec![String::from("EdDSA"), String::from("ES256")],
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

    /// Mint a `DPoP`-bound (`cnf.jkt`) `EdDSA` `at+jwt` carrying `iss`, `sub`, `aud`,
    /// `client_id`, CSPRNG `jti`, `key_state_said`, and optional delegated `act.sub`.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if OS entropy, timestamp arithmetic, serialization, or signing fails.
    pub fn mint_dpop_token(
        &self,
        request: &AccessTokenMintRequest<'_>,
    ) -> Result<TokenResponse, OAuthError> {
        let exp = request
            .now_unix
            .checked_add(DEFAULT_ACCESS_TOKEN_TTL_SECS)
            .ok_or(OAuthError::ClockUnavailable)?;
        let token_jti = generate_random_token()?;
        let header = JwtHeader {
            alg: "EdDSA",
            typ: "at+jwt",
            kid: &self.jwk.kid,
        };
        let sub_str = request.subject.to_qb64();
        let ks_str = request.key_state_said.to_qb64();
        let actor_str = request.delegated_actor.map(DeviceNodeAid::to_qb64);
        let claims = AccessTokenClaims {
            iss: &self.issuer,
            sub: &sub_str,
            aud: request.audience,
            client_id: request.client_id,
            jti: &token_jti,
            key_state_said: &ks_str,
            cnf: CnfClaim {
                jkt: request.dpop_jkt,
            },
            act: actor_str.as_deref().map(|sub| ActorClaim { sub }),
            iat: request.now_unix,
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
            dpop_jkt: request.dpop_jkt.to_owned(),
        })
    }
}
