//! Typed call, reply, and refusal contracts of the short-lived authorization grant protocol.
//!
//! A gateway holds no grant state, so several gateways share one hub that does. Requests carry
//! how long a grant lives, never what time it is: the hub's clock alone decides expiry, and a
//! gateway with a wrong clock can neither extend a grant nor revive one.

use std::fmt;

use selo_core::{CommandSaid, ControllerAid, DeviceNodeAid, EventSaid};
use serde::{Deserialize, Serialize};

/// A pushed authorization request (RFC 9126) the hub holds until it is consumed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredParRequest {
    /// Reference the client presents at the authorization endpoint.
    pub request_uri: String,
    /// Client that pushed the request.
    pub client_id: String,
    /// Where the authorization response is sent.
    pub redirect_uri: String,
    /// PKCE `S256` challenge (RFC 7636).
    pub pkce_s256_challenge: String,
    /// Requested scope.
    pub scope: Option<String>,
    /// Opaque client value echoed in the authorization response.
    pub state: Option<String>,
    /// Rich authorization details (RFC 9396), as received.
    pub rar_authorization_details_json: Option<String>,
    /// Thumbprint of the `DPoP` key the grant is bound to (RFC 9449).
    pub dpop_jkt: Option<String>,
    /// When the request expires, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
}

/// Hold a pushed authorization request for `ttl_secs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageParRpcRequest {
    /// Reference the client will present at the authorization endpoint.
    pub request_uri: String,
    /// Client that pushed the request.
    pub client_id: String,
    /// Where the authorization response is sent.
    pub redirect_uri: String,
    /// PKCE `S256` challenge (RFC 7636).
    pub pkce_s256_challenge: String,
    /// Requested scope.
    pub scope: Option<String>,
    /// Opaque client value echoed in the authorization response.
    pub state: Option<String>,
    /// Rich authorization details (RFC 9396), as received.
    pub rar_authorization_details_json: Option<String>,
    /// Thumbprint of the `DPoP` key the grant is bound to (RFC 9449).
    pub dpop_jkt: Option<String>,
    /// How long the hub holds the request.
    pub ttl_secs: u32,
}

/// Take a pushed authorization request, once.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumeParRpcRequest {
    /// Reference the client presented.
    pub request_uri: String,
    /// Client that presented it.
    pub client_id: String,
}

/// An authorization code grant the hub holds until it is redeemed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredAuthCodeGrant {
    /// Digest of the code; the hub never sees the code itself.
    pub code_hash_b64: String,
    /// Client the code was issued to.
    pub client_id: String,
    /// Redirect URI the code was issued for.
    pub redirect_uri: String,
    /// Controller that authorized the grant.
    pub subject: ControllerAid,
    /// Establishment event whose keys the controller authorized under.
    pub key_state_said: EventSaid,
    /// Device acting for the controller, when one does.
    pub delegated_actor: Option<DeviceNodeAid>,
    /// PKCE `S256` challenge the redemption must open.
    pub pkce_s256_challenge: String,
    /// Caveat the granted authority is narrowed by.
    pub rar_caveat_json: Option<String>,
    /// Credentials the granted authority rests on.
    pub authority_chain_saids: Vec<EventSaid>,
    /// Thumbprint of the `DPoP` key the grant is bound to.
    pub dpop_jkt: Option<String>,
    /// When the grant expires, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
}

/// Hold an authorization code grant for `ttl_secs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueAuthCodeRpcRequest {
    /// Digest of the code; the hub never sees the code itself.
    pub code_hash_b64: String,
    /// Client the code is issued to.
    pub client_id: String,
    /// Redirect URI the code is issued for.
    pub redirect_uri: String,
    /// Controller that authorized the grant.
    pub subject: ControllerAid,
    /// Establishment event whose keys the controller authorized under.
    pub key_state_said: EventSaid,
    /// Device acting for the controller, when one does.
    pub delegated_actor: Option<DeviceNodeAid>,
    /// PKCE `S256` challenge the redemption must open.
    pub pkce_s256_challenge: String,
    /// Caveat the granted authority is narrowed by.
    pub rar_caveat_json: Option<String>,
    /// Credentials the granted authority rests on.
    pub authority_chain_saids: Vec<EventSaid>,
    /// Thumbprint of the `DPoP` key the grant is bound to.
    pub dpop_jkt: Option<String>,
    /// How long the hub holds the grant.
    pub ttl_secs: u32,
}

/// Redeem an authorization code, once.
///
/// Repeating a redemption under the same `redemption_id` returns the same grant, so a gateway
/// whose answer was lost can ask again.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemAuthCodeRpcRequest {
    /// Names this redemption across retries.
    pub redemption_id: CommandSaid,
    /// Digest of the presented code.
    pub code_hash_b64: String,
    /// Client that presented it.
    pub client_id: String,
    /// Redirect URI the client repeated.
    pub redirect_uri: String,
    /// PKCE verifier the client presented.
    pub pkce_code_verifier: String,
}

impl fmt::Debug for RedeemAuthCodeRpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemAuthCodeRpcRequest")
            .field("redemption_id", &self.redemption_id)
            .field("code_hash_b64", &self.code_hash_b64)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("pkce_code_verifier", &"[REDACTED]")
            .finish()
    }
}

/// Mark an authentication challenge used, once.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurnChallengeRpcRequest {
    /// Digest of the challenge.
    pub challenge_hash_b64: String,
    /// How long the hub remembers that it was used.
    pub ttl_secs: u32,
}

/// Mark a `DPoP` proof identifier used, once per proof key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurnDpopJtiRpcRequest {
    /// Thumbprint of the key that signed the proof.
    pub jkt: String,
    /// The proof's identifier, unique under `jkt` only.
    pub jti: String,
    /// How long the hub remembers that it was used.
    pub ttl_secs: u32,
}

/// Where a device authorization (RFC 8628) stands.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DeviceFlowStanding {
    /// The end user has not answered.
    Pending {
        /// When the device last polled, in seconds since the Unix epoch.
        last_polled_at_unix_s: Option<u64>,
    },
    /// The end user approved.
    Approved {
        /// Controller that approved.
        subject: ControllerAid,
        /// Establishment event whose keys the controller approved under.
        key_state_said: EventSaid,
        /// Caveat the granted authority is narrowed by.
        rar_caveat_json: Option<String>,
        /// Credentials the granted authority rests on.
        authority_chain_saids: Vec<EventSaid>,
    },
    /// The end user refused.
    Denied,
}

/// A device authorization (RFC 8628) the hub holds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDeviceFlowState {
    /// Digest of the device code; the hub never sees the code itself.
    pub device_code_hash_b64: String,
    /// Code the end user types.
    pub user_code: String,
    /// Client the device runs.
    pub client_id: String,
    /// Requested scope.
    pub scope: Option<String>,
    /// Shortest time the device may leave between polls.
    pub poll_interval_secs: u32,
    /// Where the authorization stands.
    pub standing: DeviceFlowStanding,
    /// When the authorization expires, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
}

/// Hold a device authorization for `ttl_secs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageDeviceFlowRpcRequest {
    /// Digest of the device code; the hub never sees the code itself.
    pub device_code_hash_b64: String,
    /// Code the end user types.
    pub user_code: String,
    /// Client the device runs.
    pub client_id: String,
    /// Requested scope.
    pub scope: Option<String>,
    /// Shortest time the device may leave between polls.
    pub poll_interval_secs: u32,
    /// How long the hub holds the authorization.
    pub ttl_secs: u32,
}

/// Record that the end user approved a device authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveDeviceFlowRpcRequest {
    /// Code the end user typed.
    pub user_code: String,
    /// Controller that approved.
    pub subject: ControllerAid,
    /// Establishment event whose keys the controller approved under.
    pub key_state_said: EventSaid,
    /// Caveat the granted authority is narrowed by.
    pub rar_caveat_json: Option<String>,
    /// Credentials the granted authority rests on.
    pub authority_chain_saids: Vec<EventSaid>,
}

/// Ask for the outcome of a device authorization, taking it once it is approved.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollDeviceFlowRpcRequest {
    /// Names this redemption across retries.
    pub redemption_id: CommandSaid,
    /// Digest of the device code.
    pub device_code_hash_b64: String,
    /// Client the device runs.
    pub client_id: String,
}

/// A verified vLEI presentation the hub remembers until it expires.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredVleiPresentation {
    /// SAID of the presentation.
    pub presentation_said: EventSaid,
    /// Controller that presented the credential.
    pub holder_aid: ControllerAid,
    /// Credential presented.
    pub credential_said: EventSaid,
    /// Schema the credential conforms to.
    pub schema_said: EventSaid,
    /// When the presentation was verified, in seconds since the Unix epoch.
    pub verified_at_unix_s: u64,
    /// When the presentation expires, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
}

/// Remember a verified vLEI presentation for `ttl_secs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutVleiPresentationRpcRequest {
    /// SAID of the presentation.
    pub presentation_said: EventSaid,
    /// Controller that presented the credential.
    pub holder_aid: ControllerAid,
    /// Credential presented.
    pub credential_said: EventSaid,
    /// Schema the credential conforms to.
    pub schema_said: EventSaid,
    /// How long the hub remembers it.
    pub ttl_secs: u32,
}

/// Why the hub refused a grant call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum OAuthGrantRpcRefusal {
    /// Another redemption already took the grant.
    #[error("grant or authorization code was already redeemed")]
    AlreadyRedeemed,
    /// The single-use value was already used.
    #[error("nonce, PAR URI, or DPoP jti was already consumed or replayed")]
    AlreadyConsumedOrReplayed,
    /// The hub holds no such live record.
    #[error("requested grant or record was not found or expired")]
    NotFoundOrExpired,
    /// The client or redirect URI is not the one the grant was issued to.
    #[error("client_id or redirect_uri did not match the issued grant")]
    BindingMismatch,
    /// The PKCE verifier does not open the grant's challenge.
    #[error("PKCE S256 code_verifier failed constant-time verification")]
    PkceVerificationFailed,
    /// The end user has not answered the device authorization.
    #[error("RFC 8628 device flow authorization is still pending")]
    AuthorizationPending,
    /// The device polled sooner than its interval allows.
    #[error("RFC 8628 device flow polling exceeded allowed interval")]
    SlowDown,
    /// The end user refused the device authorization.
    #[error("RFC 8628 device flow request was denied by the end user")]
    AccessDenied,
    /// The table, or the client's share of it, is full.
    #[error("global or per-client grant table capacity exceeded")]
    QuotaExceeded,
    /// Only a gateway the hub pinned may call.
    #[error("caller is not an authorized gateway node")]
    UnauthorizedCaller,
    /// The commit outcome is unknown; repeating the call under the same identifier is safe.
    #[error("commit outcome is uncertain; retrying with the same redemption_id is safe")]
    CommitUncertain,
    /// The hub cannot serve the call right now.
    #[error("OAuth grant service is unavailable")]
    Unavailable,
}
