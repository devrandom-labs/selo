//! The short-lived authorization records a hub holds for its gateways.
//!
//! Every record is single-use or expires, and a store never reads a clock: each operation
//! says when it is evaluated, so the same operations give the same store on every backend. A
//! record is live while `expires_at_unix_s > evaluated_at_unix_s`.

mod in_memory;

use std::fmt;
use std::num::NonZeroU32;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::{
    StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest, StoredVleiPresentation,
};
use selo_core::{CommandSaid, ControllerAid, EventSaid};

pub use self::in_memory::{
    InMemoryOAuthGrantStore, InMemoryOAuthGrantTable, OAuthGrantTableAsk, OAuthGrantTableCall,
};
use crate::store_fault::StoreFault;

/// How many live records a hub holds, in each table and for one client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OAuthGrantLimits {
    /// Most pushed authorization requests.
    pub max_par_requests: NonZeroU32,
    /// Most authorization codes.
    pub max_auth_codes: NonZeroU32,
    /// Most used challenges remembered.
    pub max_consumed_challenges: NonZeroU32,
    /// Most used `DPoP` proof identifiers remembered.
    pub max_dpop_jtis: NonZeroU32,
    /// Most device authorizations.
    pub max_device_flows: NonZeroU32,
    /// Most vLEI presentations.
    pub max_vlei_presentations: NonZeroU32,
    /// Most live records one client holds, so that no client fills a table for the others.
    pub max_active_per_client: NonZeroU32,
}

/// Why a grant operation was not applied. The store is unchanged.
#[derive(Debug, thiserror::Error)]
pub enum OAuthGrantStoreRefusal {
    /// The backend failed before applying anything.
    #[error("the grant store failed before applying the operation")]
    Unavailable(#[from] StoreFault),
    /// Another redemption already took the grant.
    #[error("the grant was already redeemed")]
    AlreadyRedeemed,
    /// The single-use value was already used.
    #[error("the single-use value was already used")]
    AlreadyConsumedOrReplayed,
    /// No live record is held under the identifier.
    #[error("no live record is held under the identifier")]
    NotFoundOrExpired,
    /// The client or redirect URI is not the one the record was made for.
    #[error("the client or redirect URI is not the record's")]
    BindingMismatch,
    /// The PKCE verifier does not open the grant's challenge.
    #[error("the PKCE verifier does not open the grant's challenge")]
    PkceVerificationFailed,
    /// The end user has not answered the device authorization.
    #[error("the device authorization is still pending")]
    AuthorizationPending,
    /// The device polled sooner than its interval allows.
    #[error("the device polled sooner than its interval allows")]
    SlowDown,
    /// The end user refused the device authorization.
    #[error("the end user refused the device authorization")]
    AccessDenied,
    /// The table, or the client's share of the store, is full.
    #[error("the table or the client's share of it is full")]
    QuotaExceeded,
}

/// Hold a pushed authorization request under a `request_uri` never held before.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageParOnce {
    /// The request to hold.
    pub entry: StoredParRequest,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Take a pushed authorization request. A client it was not made for does not use it up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumeParOnce {
    /// Reference the request is held under.
    pub request_uri: String,
    /// Client presenting the reference.
    pub client_id: String,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Hold an authorization code grant under a code digest never held before.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueAuthCodeOnce {
    /// The grant to hold.
    pub grant: StoredAuthCodeGrant,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Redeem an authorization code.
///
/// The bindings and the PKCE verifier are checked before the code is used up. A used code is
/// remembered with its `redemption_id` until it expires: the same redemption is answered
/// with the same grant again, and any other is refused.
#[derive(Clone, Eq, PartialEq)]
pub struct RedeemAuthCodeOnce {
    /// Names this redemption across retries.
    pub redemption_id: CommandSaid,
    /// Digest of the presented code.
    pub code_hash_b64: String,
    /// Client presenting the code.
    pub client_id: String,
    /// Redirect URI the client repeated.
    pub redirect_uri: String,
    /// PKCE verifier the client presented.
    pub pkce_code_verifier: String,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

impl fmt::Debug for RedeemAuthCodeOnce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemAuthCodeOnce")
            .field("redemption_id", &self.redemption_id)
            .field("code_hash_b64", &self.code_hash_b64)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("pkce_code_verifier", &"[REDACTED]")
            .field("evaluated_at_unix_s", &self.evaluated_at_unix_s)
            .finish()
    }
}

/// Mark an authentication challenge used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BurnChallengeOnce {
    /// Digest of the challenge.
    pub challenge_hash_b64: String,
    /// When the use may be forgotten, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Mark a `DPoP` proof identifier used under the key that signed the proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BurnDpopJtiOnce {
    /// Thumbprint of the key that signed the proof.
    pub jkt: String,
    /// The proof's identifier, unique under `jkt` only.
    pub jti: String,
    /// When the use may be forgotten, in seconds since the Unix epoch.
    pub expires_at_unix_s: u64,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Hold a device authorization, findable by its device code digest and by its user code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageDeviceFlow {
    /// The authorization to hold.
    pub flow: StoredDeviceFlowState,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Record that the end user approved a device authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproveDeviceFlow {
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
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Record that the end user refused a device authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DenyDeviceFlow {
    /// Code the end user typed.
    pub user_code: String,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Ask for the outcome of a device authorization, taking it once it is approved.
///
/// An approved authorization is taken by one `redemption_id`, which may ask again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PollDeviceFlow {
    /// Names this redemption across retries.
    pub redemption_id: CommandSaid,
    /// Digest of the device code.
    pub device_code_hash_b64: String,
    /// Client the device runs.
    pub client_id: String,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Remember a verified vLEI presentation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PutVleiPresentation {
    /// The presentation to remember.
    pub presentation: StoredVleiPresentation,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Read one live vLEI presentation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadVleiPresentationBySaid {
    /// SAID of the presentation.
    pub presentation_said: EventSaid,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Read every live vLEI presentation of one holder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListActiveVleiPresentations {
    /// Controller that presented them.
    pub holder_aid: ControllerAid,
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

/// Delete every expired record of every table, answering how many.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictExpiredOAuthGrants {
    /// When the operation is evaluated, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

macro_rules! grant_operations {
    ($($operation:ty => $accepted:ty),+ $(,)?) => {$(
        impl OwnedItem for $operation {
            type Accepted = $accepted;
            type Rejection = OAuthGrantStoreRefusal;
            type Prerequisite = Never;
        }
    )+};
}

grant_operations! {
    StageParOnce => (),
    ConsumeParOnce => StoredParRequest,
    IssueAuthCodeOnce => (),
    RedeemAuthCodeOnce => StoredAuthCodeGrant,
    BurnChallengeOnce => (),
    BurnDpopJtiOnce => (),
    StageDeviceFlow => (),
    ApproveDeviceFlow => (),
    DenyDeviceFlow => (),
    PollDeviceFlow => StoredDeviceFlowState,
    PutVleiPresentation => (),
    ReadVleiPresentationBySaid => Option<StoredVleiPresentation>,
    ListActiveVleiPresentations => Vec<StoredVleiPresentation>,
    EvictExpiredOAuthGrants => u64,
}

/// A backend of a hub's short-lived authorization records.
///
/// A completed operation is durable. A rejected one changed nothing. An uncertain one may
/// have taken effect.
pub trait OAuthGrantStore:
    Service<StageParOnce, StoreFault>
    + Service<ConsumeParOnce, StoreFault>
    + Service<IssueAuthCodeOnce, StoreFault>
    + Service<RedeemAuthCodeOnce, StoreFault>
    + Service<BurnChallengeOnce, StoreFault>
    + Service<BurnDpopJtiOnce, StoreFault>
    + Service<StageDeviceFlow, StoreFault>
    + Service<ApproveDeviceFlow, StoreFault>
    + Service<DenyDeviceFlow, StoreFault>
    + Service<PollDeviceFlow, StoreFault>
    + Service<PutVleiPresentation, StoreFault>
    + Service<ReadVleiPresentationBySaid, StoreFault>
    + Service<ListActiveVleiPresentations, StoreFault>
    + Service<EvictExpiredOAuthGrants, StoreFault>
{
}

impl<Backend> OAuthGrantStore for Backend where
    Backend: Service<StageParOnce, StoreFault>
        + Service<ConsumeParOnce, StoreFault>
        + Service<IssueAuthCodeOnce, StoreFault>
        + Service<RedeemAuthCodeOnce, StoreFault>
        + Service<BurnChallengeOnce, StoreFault>
        + Service<BurnDpopJtiOnce, StoreFault>
        + Service<StageDeviceFlow, StoreFault>
        + Service<ApproveDeviceFlow, StoreFault>
        + Service<DenyDeviceFlow, StoreFault>
        + Service<PollDeviceFlow, StoreFault>
        + Service<PutVleiPresentation, StoreFault>
        + Service<ReadVleiPresentationBySaid, StoreFault>
        + Service<ListActiveVleiPresentations, StoreFault>
        + Service<EvictExpiredOAuthGrants, StoreFault>
{
}
