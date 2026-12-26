//! Laws 11–14: RFC 8628 device authorization lifecycle and vLEI presentation storage/expiry.

use selo_actors::{
    ApproveDeviceFlow, DenyDeviceFlow, EvictExpiredOAuthGrants, ListActiveVleiPresentations,
    OAuthGrantStore, OAuthGrantStoreRefusal, PollDeviceFlow, PutVleiPresentation,
    ReadVleiPresentationBySaid, StageDeviceFlow,
};
use selo_bombay::{DeviceFlowStanding, StoredDeviceFlowState, StoredVleiPresentation};

use super::{
    ALICE, BOB, CAROL, START, command_said, poll_flow_request, refuses_grant, sample_device_flow,
    sample_presentation, stage_flow_at,
};
use crate::samples::{controller, event_said};
use crate::settlement::{ConformanceError, completed};

async fn verify_user_code_uniqueness_and_expired_reuse<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let short_flow = sample_device_flow("short-uc-1", "SHARED-UC", "uc-client-1", START + 8);
    stage_flow_at(store, short_flow, START).await?;

    // Live collision on `user_code` under a distinct `device_code_hash_b64` must be refused.
    refuses_grant(
        store,
        StageDeviceFlow {
            flow: sample_device_flow("short-uc-conflict", "SHARED-UC", "uc-client-2", START + 60),
            evaluated_at_unix_s: START + 3,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    // Once expired, reusing `user_code` succeeds BEFORE an explicit eviction sweep runs.
    let reused_before_sweep =
        sample_device_flow("short-uc-2", "SHARED-UC", "uc-client-2", START + 18);
    stage_flow_at(store, reused_before_sweep.clone(), START + 8).await?;

    completed(
        store,
        ApproveDeviceFlow {
            user_code: "SHARED-UC".to_owned(),
            subject: controller(ALICE)?,
            key_state_said: event_said(55)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: START + 9,
        },
    )
    .await?;
    let won = completed(
        store,
        poll_flow_request(56, &reused_before_sweep, "uc-client-2", START + 10)?,
    )
    .await?;
    assert!(matches!(won.standing, DeviceFlowStanding::Approved { .. }));

    // After `reused_before_sweep` expires and `EvictExpiredOAuthGrants` runs, reusing
    // `SHARED-UC` again succeeds and `ApproveDeviceFlow` targets the new flow.
    let evicted = completed(
        store,
        EvictExpiredOAuthGrants {
            evaluated_at_unix_s: START + 18,
        },
    )
    .await?;
    assert!((1..=2).contains(&evicted));

    let reused_after_sweep =
        sample_device_flow("short-uc-3", "SHARED-UC", "uc-client-3", START + 90);
    stage_flow_at(store, reused_after_sweep.clone(), START + 19).await?;
    completed(
        store,
        ApproveDeviceFlow {
            user_code: "SHARED-UC".to_owned(),
            subject: controller(BOB)?,
            key_state_said: event_said(57)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: START + 20,
        },
    )
    .await?;
    let won_after = completed(
        store,
        poll_flow_request(58, &reused_after_sweep, "uc-client-3", START + 21)?,
    )
    .await?;
    assert!(matches!(
        won_after.standing,
        DeviceFlowStanding::Approved { .. }
    ));
    Ok(())
}

async fn verify_pending_poll_interval_boundaries<Store: OAuthGrantStore>(
    store: &mut Store,
    flow: &StoredDeviceFlowState,
) -> Result<(), ConformanceError> {
    refuses_grant(
        store,
        poll_flow_request(40, flow, &flow.client_id, START + 10)?,
        &OAuthGrantStoreRefusal::AuthorizationPending,
    )
    .await?;
    for early_poll in [START + 9, START + 14] {
        refuses_grant(
            store,
            poll_flow_request(41, flow, &flow.client_id, early_poll)?,
            &OAuthGrantStoreRefusal::SlowDown,
        )
        .await?;
    }
    // Exact boundary `10 + 5 == 15` is NOT too soon: returns `AuthorizationPending`, not `SlowDown`.
    refuses_grant(
        store,
        poll_flow_request(41, flow, &flow.client_id, START + 15)?,
        &OAuthGrantStoreRefusal::AuthorizationPending,
    )
    .await
}

async fn verify_stale_user_code_evicted_when_device_code_restaged<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    // Direct re-staging of expired `D1` under a fresh `U3` at `t = 1_020` must evict stale `U1`
    // so `ApproveDeviceFlow(U1)` refuses `NotFoundOrExpired` and never approves `(D1, U3)`.
    stage_flow_at(
        store,
        sample_device_flow("rebind-d1", "REBIND-U1", "rebind-client-1", 1_010),
        1_000,
    )
    .await?;

    stage_flow_at(
        store,
        sample_device_flow("rebind-d1", "REBIND-U3", "rebind-client-1", 1_050),
        1_020,
    )
    .await?;
    stage_flow_at(
        store,
        sample_device_flow("rebind-d2", "REBIND-U2", "rebind-client-2", 1_050),
        1_020,
    )
    .await?;

    refuses_grant(
        store,
        ApproveDeviceFlow {
            user_code: "REBIND-U1".to_owned(),
            subject: controller(ALICE)?,
            key_state_said: event_said(53)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: 1_020,
        },
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await?;
    completed(
        store,
        ApproveDeviceFlow {
            user_code: "REBIND-U3".to_owned(),
            subject: controller(BOB)?,
            key_state_said: event_said(54)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: 1_020,
        },
    )
    .await?;

    // Intermediate eviction by `(D2, U2)` at `1_115` followed by `(D1, U3)` at `1_130`:
    // stale `U1` remains `NotFoundOrExpired` at `1_135` while `U3` approves cleanly.
    stage_flow_at(
        store,
        sample_device_flow("step-d1", "STEP-U1", "step-client-1", 1_110),
        1_100,
    )
    .await?;
    stage_flow_at(
        store,
        sample_device_flow("step-d2", "STEP-U2", "step-client-2", 1_125),
        1_115,
    )
    .await?;
    stage_flow_at(
        store,
        sample_device_flow("step-d1", "STEP-U3", "step-client-1", 1_160),
        1_130,
    )
    .await?;

    refuses_grant(
        store,
        ApproveDeviceFlow {
            user_code: "STEP-U1".to_owned(),
            subject: controller(ALICE)?,
            key_state_said: event_said(59)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: 1_135,
        },
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await?;
    completed(
        store,
        ApproveDeviceFlow {
            user_code: "STEP-U3".to_owned(),
            subject: controller(BOB)?,
            key_state_said: event_said(60)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: 1_135,
        },
    )
    .await?;

    let cleaned = completed(
        store,
        EvictExpiredOAuthGrants {
            evaluated_at_unix_s: 2_000,
        },
    )
    .await?;
    assert!((1..=4).contains(&cleaned));
    Ok(())
}

/// Law 11: RFC 8628 device flow enforces `AuthorizationPending`, exact `SlowDown` interval
/// boundaries (`< poll_interval_secs` vs `== poll_interval_secs`), live `user_code` uniqueness
/// and post-expiry `user_code` reuse, `ApproveDeviceFlow` conflict rejection, single-winner
/// poll consumption, and idempotent retry for the winning `redemption_id`.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the approved device flow state returned to the winner differs from the approval.
pub async fn device_flow_pending_slow_down_approval_and_single_winner_poll<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    verify_stale_user_code_evicted_when_device_code_restaged(store).await?;
    verify_user_code_uniqueness_and_expired_reuse(store).await?;

    let flow = sample_device_flow("flow-1", "ABCD-EFGH", "tv-client", START + 300);
    stage_flow_at(store, flow.clone(), START).await?;
    verify_pending_poll_interval_boundaries(store, &flow).await?;

    let approval = ApproveDeviceFlow {
        user_code: flow.user_code.clone(),
        subject: controller(BOB)?,
        key_state_said: event_said(50)?,
        rar_caveat_json: Some(r#"{"role":"viewer"}"#.to_owned()),
        authority_chain_saids: vec![event_said(51)?],
        evaluated_at_unix_s: START + 26,
    };
    completed(store, approval.clone()).await?;
    completed(store, approval.clone()).await?;

    // Conflicting second answers (`ApproveDeviceFlow` for another subject or `DenyDeviceFlow`) fail.
    refuses_grant(
        store,
        ApproveDeviceFlow {
            subject: controller(ALICE)?,
            evaluated_at_unix_s: START + 27,
            ..approval.clone()
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;
    refuses_grant(
        store,
        DenyDeviceFlow {
            user_code: flow.user_code.clone(),
            evaluated_at_unix_s: START + 27,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    refuses_grant(
        store,
        poll_flow_request(42, &flow, "wrong-tv-client", START + 35)?,
        &OAuthGrantStoreRefusal::BindingMismatch,
    )
    .await?;

    let expected_approved = StoredDeviceFlowState {
        standing: DeviceFlowStanding::Approved {
            subject: approval.subject,
            key_state_said: approval.key_state_said,
            rar_caveat_json: approval.rar_caveat_json,
            authority_chain_saids: approval.authority_chain_saids,
        },
        ..flow.clone()
    };

    let won = completed(
        store,
        poll_flow_request(43, &flow, &flow.client_id, START + 40)?,
    )
    .await?;
    assert_eq!(won, expected_approved);

    let retried = completed(
        store,
        poll_flow_request(43, &flow, &flow.client_id, START + 55)?,
    )
    .await?;
    assert_eq!(retried, expected_approved);

    refuses_grant(
        store,
        poll_flow_request(44, &flow, &flow.client_id, START + 70)?,
        &OAuthGrantStoreRefusal::AlreadyRedeemed,
    )
    .await
}

/// Law 12: Denying an RFC 8628 device authorization causes subsequent device polls to report
/// [`OAuthGrantStoreRefusal::AccessDenied`] and refuses conflicting later approval with
/// [`OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed`].
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn device_flow_denial_reports_access_denied<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    refuses_grant(
        store,
        DenyDeviceFlow {
            user_code: "UNKNOWN-CODE".to_owned(),
            evaluated_at_unix_s: START,
        },
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await?;

    let flow = sample_device_flow("flow-deny", "DENY-USER", "tv-client", START + 300);
    stage_flow_at(store, flow.clone(), START).await?;

    let deny = DenyDeviceFlow {
        user_code: flow.user_code.clone(),
        evaluated_at_unix_s: START + 5,
    };
    completed(store, deny.clone()).await?;
    completed(store, deny).await?;

    refuses_grant(
        store,
        ApproveDeviceFlow {
            user_code: flow.user_code,
            subject: controller(ALICE)?,
            key_state_said: event_said(52)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: START + 6,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    refuses_grant(
        store,
        PollDeviceFlow {
            redemption_id: command_said(50)?,
            device_code_hash_b64: flow.device_code_hash_b64,
            client_id: flow.client_id,
            evaluated_at_unix_s: START + 10,
        },
        &OAuthGrantStoreRefusal::AccessDenied,
    )
    .await
}

async fn verify_expired_presentations_refused_on_put<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    for expired_at in [START, START - 1] {
        refuses_grant(
            store,
            PutVleiPresentation {
                presentation: sample_presentation(29, ALICE, START - 5, expired_at)?,
                evaluated_at_unix_s: START,
            },
            &OAuthGrantStoreRefusal::NotFoundOrExpired,
        )
        .await?;
    }
    Ok(())
}

async fn assert_holder_presentations<Store: OAuthGrantStore>(
    store: &mut Store,
    holder_tag: u8,
    evaluated_at_unix_s: u64,
    expected: &[StoredVleiPresentation],
) -> Result<(), ConformanceError> {
    let listed = completed(
        store,
        ListActiveVleiPresentations {
            holder_aid: controller(holder_tag)?,
            evaluated_at_unix_s,
        },
    )
    .await?;
    assert_eq!(listed.len(), expected.len());
    for item in expected {
        assert!(listed.contains(item));
    }
    Ok(())
}

/// Law 13: Verified vLEI presentations refuse already-expired writes, are stored by
/// `presentation_said`, read back by SAID, and listed exclusively under their `holder_aid`.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if lookups return missing, altered, or cross-holder presentations.
pub async fn vlei_presentation_stored_read_by_said_and_listed_by_holder<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    verify_expired_presentations_refused_on_put(store).await?;

    let alice_first = sample_presentation(30, ALICE, START, START + 300)?;
    let alice_second = sample_presentation(31, ALICE, START + 1, START + 300)?;
    let bob_only = sample_presentation(32, BOB, START + 2, START + 300)?;

    for record in [&alice_first, &alice_second, &bob_only] {
        completed(
            store,
            PutVleiPresentation {
                presentation: record.clone(),
                evaluated_at_unix_s: START + 2,
            },
        )
        .await?;
    }

    let found = completed(
        store,
        ReadVleiPresentationBySaid {
            presentation_said: alice_first.presentation_said.clone(),
            evaluated_at_unix_s: START + 5,
        },
    )
    .await?;
    assert_eq!(found, Some(alice_first.clone()));

    let missing = completed(
        store,
        ReadVleiPresentationBySaid {
            presentation_said: event_said(99)?,
            evaluated_at_unix_s: START + 5,
        },
    )
    .await?;
    assert_eq!(missing, None);

    assert_holder_presentations(store, ALICE, START + 5, &[alice_first, alice_second]).await?;
    assert_holder_presentations(store, BOB, START + 5, &[bob_only]).await?;
    assert_holder_presentations(store, CAROL, START + 5, &[]).await
}

/// Law 14: An expired vLEI presentation is immediately invisible to both
/// [`ReadVleiPresentationBySaid`] and [`ListActiveVleiPresentations`] even before eviction runs.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if an expired presentation is returned or a live presentation is omitted.
pub async fn expired_vlei_presentation_is_hidden_before_sweep<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let short_lived = sample_presentation(40, ALICE, START, START + 30)?;
    let long_lived = sample_presentation(41, ALICE, START, START + 120)?;

    for record in [&short_lived, &long_lived] {
        completed(
            store,
            PutVleiPresentation {
                presentation: record.clone(),
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }

    let before_expiry = completed(
        store,
        ReadVleiPresentationBySaid {
            presentation_said: short_lived.presentation_said.clone(),
            evaluated_at_unix_s: START + 29,
        },
    )
    .await?;
    assert_eq!(before_expiry, Some(short_lived.clone()));

    let at_expiry = completed(
        store,
        ReadVleiPresentationBySaid {
            presentation_said: short_lived.presentation_said,
            evaluated_at_unix_s: START + 30,
        },
    )
    .await?;
    assert_eq!(at_expiry, None);

    let listed_at_expiry = completed(
        store,
        ListActiveVleiPresentations {
            holder_aid: controller(ALICE)?,
            evaluated_at_unix_s: START + 30,
        },
    )
    .await?;
    assert_eq!(listed_at_expiry, vec![long_lived]);
    Ok(())
}
