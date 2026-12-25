//! The laws of an OAuth and enterprise ephemeral grant store: single-use PAR URIs, PKCE-bound
//! single-winner authorization codes with idempotent retry tombstones, per-key `DPoP` replay
//! tracking, per-client and global table quota enforcement, RFC 8628 device authorization
//! polling, vLEI presentation lookups, and wall-clock-free expiry eviction.
//!
//! Every law runs on a store built with [`oauth_law_limits`].
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

mod device_and_vlei;
mod eviction_and_caps;
mod nonces_and_quotas;
mod par_and_codes;

use std::fmt::Debug;
use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::actors::external::Service;
use bombay::behavior::OwnedItem;
use selo_actors::{
    IssueAuthCodeOnce, OAuthGrantLimits, OAuthGrantStore, OAuthGrantStoreRefusal, PollDeviceFlow,
    RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce, StoreFault,
};
use selo_bombay::{
    DeviceFlowStanding, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};
use selo_core::CommandSaid;
use sha2::{Digest, Sha256};

pub use self::device_and_vlei::{
    device_flow_denial_reports_access_denied,
    device_flow_pending_slow_down_approval_and_single_winner_poll,
    expired_vlei_presentation_is_hidden_before_sweep,
    vlei_presentation_stored_read_by_said_and_listed_by_holder,
};
pub use self::eviction_and_caps::{
    eviction_sweeps_only_expired_records_and_reclaims_client_quota,
    global_table_caps_refuse_overflow_across_all_six_tables,
};
pub use self::nonces_and_quotas::{
    challenge_nonce_burns_once_until_expiry,
    dpop_jti_is_scoped_per_jkt_thumbprint_and_rejects_same_jkt_replay,
    per_client_active_grant_cap_isolates_noisy_client_from_other_clients,
};
pub use self::par_and_codes::{
    auth_code_wrong_pkce_or_binding_refuses_without_burning_code,
    expired_par_is_refused_as_not_found_or_expired,
    issued_auth_code_redeems_with_matching_pkce_s256,
    par_consumption_refuses_mismatched_client_without_burning,
    retrying_winning_redemption_id_returns_same_grant_idempotently,
    sixteen_concurrent_redemptions_yield_one_winner_and_fifteen_already_redeemed,
    staged_par_is_consumed_once_and_refuses_replay,
};
use crate::samples::{controller, device, event_said};
use crate::settlement::{ConformanceError, completed, rejected};

pub(super) const MAX_PAR_REQUESTS: u32 = 8;
pub(super) const MAX_AUTH_CODES: u32 = 8;
pub(super) const MAX_CONSUMED_CHALLENGES: u32 = 8;
pub(super) const MAX_DPOP_JTIS: u32 = 8;
pub(super) const MAX_DEVICE_FLOWS: u32 = 8;
pub(super) const MAX_VLEI_PRESENTATIONS: u32 = 8;
pub(super) const MAX_ACTIVE_PER_CLIENT: u32 = 3;

pub(super) const START: u64 = 1_700_000_000;
pub(super) const ALICE: u8 = 1;
pub(super) const BOB: u8 = 2;
pub(super) const CAROL: u8 = 3;

/// RFC 7636 Appendix B 43-character unreserved `code_verifier`.
pub(super) const VALID_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// Distinct 43-character RFC 7636 unreserved `code_verifier`.
pub(super) const WRONG_VERIFIER_43: &str = "~0123456789abcdefghijklmnopqrstuvwxyz._-ABC";
/// Invalid 42-character verifier (shorter than RFC 7636's 43-character minimum).
pub(super) const SHORT_VERIFIER_42: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX";
/// Invalid 43-character verifier containing `'='` outside RFC 7636 unreserved ASCII.
pub(super) const NON_UNRESERVED_VERIFIER_43: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX=";

const DIGEST_TAIL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const fn nonzero_limit(limit: u32) -> NonZeroU32 {
    NonZeroU32::MIN.saturating_add(limit.saturating_sub(1))
}

/// The limits a grant store must be built with for the laws of this module to hold on it.
#[must_use]
pub const fn oauth_law_limits() -> OAuthGrantLimits {
    OAuthGrantLimits {
        max_par_requests: nonzero_limit(MAX_PAR_REQUESTS),
        max_auth_codes: nonzero_limit(MAX_AUTH_CODES),
        max_consumed_challenges: nonzero_limit(MAX_CONSUMED_CHALLENGES),
        max_dpop_jtis: nonzero_limit(MAX_DPOP_JTIS),
        max_device_flows: nonzero_limit(MAX_DEVICE_FLOWS),
        max_vlei_presentations: nonzero_limit(MAX_VLEI_PRESENTATIONS),
        max_active_per_client: nonzero_limit(MAX_ACTIVE_PER_CLIENT),
    }
}

pub(super) fn command_said(tag: u8) -> Result<CommandSaid, ConformanceError> {
    Ok(CommandSaid::parse(&format!(
        "EF{:02}{DIGEST_TAIL}",
        tag % 100
    ))?)
}

pub(super) fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(super) fn sample_par(
    uri_tag: &str,
    client_id: &str,
    expires_at_unix_s: u64,
) -> StoredParRequest {
    StoredParRequest {
        request_uri: format!("urn:ietf:params:oauth:request_uri:{uri_tag}"),
        client_id: client_id.to_owned(),
        redirect_uri: format!("https://{client_id}.example/callback"),
        pkce_s256_challenge: pkce_s256(VALID_VERIFIER),
        scope: Some("openid vlei".to_owned()),
        state: Some(format!("state-{uri_tag}")),
        rar_authorization_details_json: Some(r#"[{"type":"selo:credential"}]"#.to_owned()),
        dpop_jkt: Some("jkt-alpha".to_owned()),
        expires_at_unix_s,
    }
}

pub(super) fn sample_auth_code(
    code_tag: &str,
    client_id: &str,
    challenge: String,
    expires_at_unix_s: u64,
) -> Result<StoredAuthCodeGrant, ConformanceError> {
    Ok(StoredAuthCodeGrant {
        code_hash_b64: format!("code-hash-{code_tag}"),
        client_id: client_id.to_owned(),
        redirect_uri: format!("https://{client_id}.example/callback"),
        subject: controller(ALICE)?,
        key_state_said: event_said(10)?,
        delegated_actor: Some(device(1)?),
        pkce_s256_challenge: challenge,
        rar_caveat_json: Some(r#"{"action":"sign"}"#.to_owned()),
        authority_chain_saids: vec![event_said(11)?, event_said(12)?],
        dpop_jkt: Some("jkt-alpha".to_owned()),
        expires_at_unix_s,
    })
}

pub(super) fn sample_device_flow(
    tag: &str,
    user_code: &str,
    client_id: &str,
    expires_at_unix_s: u64,
) -> StoredDeviceFlowState {
    StoredDeviceFlowState {
        device_code_hash_b64: format!("device-hash-{tag}"),
        user_code: user_code.to_owned(),
        client_id: client_id.to_owned(),
        scope: Some("openid offline_access".to_owned()),
        poll_interval_secs: 5,
        standing: DeviceFlowStanding::Pending {
            last_polled_at_unix_s: None,
        },
        expires_at_unix_s,
    }
}

pub(super) fn sample_presentation(
    said_tag: u8,
    holder_tag: u8,
    verified_at_unix_s: u64,
    expires_at_unix_s: u64,
) -> Result<StoredVleiPresentation, ConformanceError> {
    Ok(StoredVleiPresentation {
        presentation_said: event_said(said_tag)?,
        holder_aid: controller(holder_tag)?,
        credential_said: event_said(said_tag.saturating_add(10))?,
        schema_said: event_said(said_tag.saturating_add(20))?,
        verified_at_unix_s,
        expires_at_unix_s,
    })
}

pub(super) async fn refuses_grant<Store, Operation>(
    store: &mut Store,
    operation: Operation,
    expected: &OAuthGrantStoreRefusal,
) -> Result<(), ConformanceError>
where
    Store: Service<Operation, StoreFault>,
    Operation: OwnedItem<Rejection = OAuthGrantStoreRefusal> + Clone + Debug + PartialEq,
    <Operation as OwnedItem>::Accepted: Debug,
{
    let refused = rejected(store, operation.clone()).await?;
    if std::mem::discriminant(&refused.reason) != std::mem::discriminant(expected) {
        return Err(ConformanceError::OtherRefusal {
            reason: format!("{:?}", refused.reason),
        });
    }
    assert_eq!(refused.operation, operation);
    Ok(())
}

pub(super) async fn stage_par_at<Store: OAuthGrantStore>(
    store: &mut Store,
    entry: StoredParRequest,
    evaluated_at_unix_s: u64,
) -> Result<(), ConformanceError> {
    completed(
        store,
        StageParOnce {
            entry,
            evaluated_at_unix_s,
        },
    )
    .await
}

pub(super) async fn issue_code_at<Store: OAuthGrantStore>(
    store: &mut Store,
    grant: StoredAuthCodeGrant,
    evaluated_at_unix_s: u64,
) -> Result<(), ConformanceError> {
    completed(
        store,
        IssueAuthCodeOnce {
            grant,
            evaluated_at_unix_s,
        },
    )
    .await
}

pub(super) async fn stage_flow_at<Store: OAuthGrantStore>(
    store: &mut Store,
    flow: StoredDeviceFlowState,
    evaluated_at_unix_s: u64,
) -> Result<(), ConformanceError> {
    completed(
        store,
        StageDeviceFlow {
            flow,
            evaluated_at_unix_s,
        },
    )
    .await
}

pub(super) fn poll_flow_request(
    redemption_tag: u8,
    flow: &StoredDeviceFlowState,
    client_id: &str,
    evaluated_at_unix_s: u64,
) -> Result<PollDeviceFlow, ConformanceError> {
    Ok(PollDeviceFlow {
        redemption_id: command_said(redemption_tag)?,
        device_code_hash_b64: flow.device_code_hash_b64.clone(),
        client_id: client_id.to_owned(),
        evaluated_at_unix_s,
    })
}

pub(super) fn redeem_code_request(
    redemption_tag: u8,
    grant: &StoredAuthCodeGrant,
    verifier: &str,
    evaluated_at_unix_s: u64,
) -> Result<RedeemAuthCodeOnce, ConformanceError> {
    Ok(RedeemAuthCodeOnce {
        redemption_id: command_said(redemption_tag)?,
        code_hash_b64: grant.code_hash_b64.clone(),
        client_id: grant.client_id.clone(),
        redirect_uri: grant.redirect_uri.clone(),
        pkce_code_verifier: verifier.to_owned(),
        evaluated_at_unix_s,
    })
}
