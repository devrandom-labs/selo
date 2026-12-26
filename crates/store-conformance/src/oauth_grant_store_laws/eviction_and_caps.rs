//! Laws 15–16: wall-clock-free expiry sweeps across all six grant tables and global table
//! capacity limits across distinct clients.

use selo_actors::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, EvictExpiredOAuthGrants,
    IssueAuthCodeOnce, OAuthGrantStore, OAuthGrantStoreRefusal, PutVleiPresentation,
    ReadVleiPresentationBySaid, RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce,
};
use selo_bombay::{
    DeviceFlowStanding, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};

use super::{
    ALICE, BOB, MAX_AUTH_CODES, MAX_CONSUMED_CHALLENGES, MAX_DEVICE_FLOWS, MAX_DPOP_JTIS,
    MAX_PAR_REQUESTS, MAX_VLEI_PRESENTATIONS, START, VALID_VERIFIER, command_said, issue_code_at,
    pkce_s256, poll_flow_request, refuses_grant, sample_auth_code, sample_device_flow, sample_par,
    sample_presentation, stage_flow_at, stage_par_at,
};
use crate::samples::{controller, event_said};
use crate::settlement::{ConformanceError, completed};

struct LiveEvictionSurvivors {
    par: StoredParRequest,
    code: StoredAuthCodeGrant,
    flow: StoredDeviceFlowState,
    vlei: StoredVleiPresentation,
}

async fn populate_mixed_expiry_records<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<LiveEvictionSurvivors, ConformanceError> {
    let exp_at = START + 60;
    let live_at = START + 300;
    let challenge = pkce_s256(VALID_VERIFIER);

    for tag in ["evict-par-exp-1", "evict-par-exp-2"] {
        stage_par_at(store, sample_par(tag, "evict-par-client", exp_at), START).await?;
    }
    let live_par = sample_par("evict-par-live", "evict-par-client", live_at);
    stage_par_at(store, live_par.clone(), START).await?;

    issue_code_at(
        store,
        sample_auth_code(
            "evict-code-exp",
            "evict-code-client",
            challenge.clone(),
            exp_at,
        )?,
        START,
    )
    .await?;
    let live_code = sample_auth_code("evict-code-live", "evict-code-client", challenge, live_at)?;
    issue_code_at(store, live_code.clone(), START).await?;

    for (nonce, expiry) in [("evict-chal-exp", exp_at), ("evict-chal-live", live_at)] {
        completed(
            store,
            BurnChallengeOnce {
                challenge_hash_b64: nonce.to_owned(),
                expires_at_unix_s: expiry,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }

    for (jti, expiry) in [("evict-jti-exp", exp_at), ("evict-jti-live", live_at)] {
        completed(
            store,
            BurnDpopJtiOnce {
                jkt: "evict-jkt".to_owned(),
                jti: jti.to_owned(),
                expires_at_unix_s: expiry,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }

    stage_flow_at(
        store,
        sample_device_flow("evict-dev-exp", "EVICT-EXP", "evict-dev-client", exp_at),
        START,
    )
    .await?;
    let live_flow = sample_device_flow("evict-dev-live", "EVICT-LIVE", "evict-dev-client", live_at);
    stage_flow_at(store, live_flow.clone(), START).await?;

    let exp_vlei = sample_presentation(60, ALICE, START, exp_at)?;
    let live_vlei = sample_presentation(61, ALICE, START, live_at)?;
    for presentation in [exp_vlei, live_vlei.clone()] {
        completed(
            store,
            PutVleiPresentation {
                presentation,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }

    Ok(LiveEvictionSurvivors {
        par: live_par,
        code: live_code,
        flow: live_flow,
        vlei: live_vlei,
    })
}

async fn verify_live_survivors_after_sweep<Store: OAuthGrantStore>(
    store: &mut Store,
    survivors: LiveEvictionSurvivors,
) -> Result<(), ConformanceError> {
    let consumed_par = completed(
        store,
        ConsumeParOnce {
            request_uri: survivors.par.request_uri.clone(),
            client_id: survivors.par.client_id.clone(),
            evaluated_at_unix_s: START + 62,
        },
    )
    .await?;
    assert_eq!(consumed_par, survivors.par);

    let redeemed_code = completed(
        store,
        RedeemAuthCodeOnce {
            redemption_id: command_said(70)?,
            code_hash_b64: survivors.code.code_hash_b64.clone(),
            client_id: survivors.code.client_id.clone(),
            redirect_uri: survivors.code.redirect_uri.clone(),
            pkce_code_verifier: VALID_VERIFIER.to_owned(),
            evaluated_at_unix_s: START + 62,
        },
    )
    .await?;
    assert_eq!(redeemed_code, survivors.code);

    refuses_grant(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "evict-chal-live".to_owned(),
            expires_at_unix_s: START + 400,
            evaluated_at_unix_s: START + 62,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    refuses_grant(
        store,
        BurnDpopJtiOnce {
            jkt: "evict-jkt".to_owned(),
            jti: "evict-jti-live".to_owned(),
            expires_at_unix_s: START + 400,
            evaluated_at_unix_s: START + 62,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    // Live device flow `user_code` must survive `forget_evicted_user_codes` and remain approvable!
    completed(
        store,
        ApproveDeviceFlow {
            user_code: survivors.flow.user_code.clone(),
            subject: controller(BOB)?,
            key_state_said: event_said(72)?,
            rar_caveat_json: None,
            authority_chain_saids: Vec::new(),
            evaluated_at_unix_s: START + 62,
        },
    )
    .await?;
    let polled_live = completed(
        store,
        poll_flow_request(71, &survivors.flow, &survivors.flow.client_id, START + 63)?,
    )
    .await?;
    assert!(matches!(
        polled_live.standing,
        DeviceFlowStanding::Approved { .. }
    ));

    let read_vlei = completed(
        store,
        ReadVleiPresentationBySaid {
            presentation_said: survivors.vlei.presentation_said.clone(),
            evaluated_at_unix_s: START + 62,
        },
    )
    .await?;
    assert_eq!(read_vlei, Some(survivors.vlei));
    Ok(())
}

/// Law 15: [`EvictExpiredOAuthGrants`] sweeps only expired records across all six tables,
/// preserves unexpired records (including live device `user_code` bindings), and reclaims
/// per-client quota.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the evicted count or remaining live records differ from expectation.
pub async fn eviction_sweeps_only_expired_records_and_reclaims_client_quota<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let survivors = populate_mixed_expiry_records(store).await?;

    refuses_grant(
        store,
        StageParOnce {
            entry: sample_par("evict-par-blocked", "evict-par-client", START + 300),
            evaluated_at_unix_s: START + 10,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;

    assert_eq!(
        completed(
            store,
            EvictExpiredOAuthGrants {
                evaluated_at_unix_s: START + 59,
            },
        )
        .await?,
        0
    );
    assert_eq!(
        completed(
            store,
            EvictExpiredOAuthGrants {
                evaluated_at_unix_s: START + 60,
            },
        )
        .await?,
        7
    );
    assert_eq!(
        completed(
            store,
            EvictExpiredOAuthGrants {
                evaluated_at_unix_s: START + 60,
            },
        )
        .await?,
        0
    );

    for tag in ["reclaimed-par-1", "reclaimed-par-2"] {
        stage_par_at(
            store,
            sample_par(tag, "evict-par-client", START + 300),
            START + 61,
        )
        .await?;
    }

    verify_live_survivors_after_sweep(store, survivors).await
}

async fn saturate_client_bound_tables<Store: OAuthGrantStore>(
    store: &mut Store,
    challenge: &str,
) -> Result<(), ConformanceError> {
    for idx in 0..MAX_PAR_REQUESTS {
        let client = format!("client-{idx}");
        stage_par_at(
            store,
            sample_par(&format!("cap-par-{idx}"), &client, START + 120),
            START,
        )
        .await?;
    }
    for idx in 0..MAX_AUTH_CODES {
        let client = format!("code-client-{idx}");
        issue_code_at(
            store,
            sample_auth_code(
                &format!("cap-code-{idx}"),
                &client,
                challenge.to_owned(),
                START + 120,
            )?,
            START,
        )
        .await?;
    }
    for idx in 0..MAX_DEVICE_FLOWS {
        let client = format!("dev-client-{idx}");
        stage_flow_at(
            store,
            sample_device_flow(
                &format!("cap-dev-{idx}"),
                &format!("CAP-UC-{idx}"),
                &client,
                START + 120,
            ),
            START,
        )
        .await?;
    }
    Ok(())
}

async fn saturate_non_client_tables<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    for idx in 0..MAX_CONSUMED_CHALLENGES {
        completed(
            store,
            BurnChallengeOnce {
                challenge_hash_b64: format!("cap-chal-{idx}"),
                expires_at_unix_s: START + 120,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }
    for idx in 0..MAX_DPOP_JTIS {
        completed(
            store,
            BurnDpopJtiOnce {
                jkt: format!("cap-jkt-{idx}"),
                jti: format!("cap-jti-{idx}"),
                expires_at_unix_s: START + 120,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }
    for idx in 0..MAX_VLEI_PRESENTATIONS {
        let tag = u8::try_from(idx).map_err(|err| ConformanceError::OtherRefusal {
            reason: format!("{err:?}"),
        })?;
        completed(
            store,
            PutVleiPresentation {
                presentation: sample_presentation(
                    tag.saturating_add(1),
                    ALICE,
                    START,
                    START + 120,
                )?,
                evaluated_at_unix_s: START,
            },
        )
        .await?;
    }
    Ok(())
}

/// Law 16: Across distinct `client_id`s (each well below `max_active_per_client`), saturating
/// each of the six global table limits causes the 9th live record in every table to be refused
/// with [`OAuthGrantStoreRefusal::QuotaExceeded`], while updating an existing vLEI presentation
/// SAID in place still succeeds.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn global_table_caps_refuse_overflow_across_all_six_tables<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let challenge = pkce_s256(VALID_VERIFIER);
    saturate_client_bound_tables(store, &challenge).await?;
    saturate_non_client_tables(store).await?;

    refuses_grant(
        store,
        StageParOnce {
            entry: sample_par("cap-par-8", "client-8", START + 120),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        IssueAuthCodeOnce {
            grant: sample_auth_code("cap-code-8", "code-client-8", challenge, START + 120)?,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "cap-chal-8".to_owned(),
            expires_at_unix_s: START + 120,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        BurnDpopJtiOnce {
            jkt: "cap-jkt-8".to_owned(),
            jti: "cap-jti-8".to_owned(),
            expires_at_unix_s: START + 120,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        StageDeviceFlow {
            flow: sample_device_flow("cap-dev-8", "CAP-UC-8", "dev-client-8", START + 120),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;

    // Updating an already-stored `presentation_said` at full capacity succeeds in place.
    completed(
        store,
        PutVleiPresentation {
            presentation: sample_presentation(1, ALICE, START + 1, START + 180)?,
            evaluated_at_unix_s: START + 1,
        },
    )
    .await?;

    refuses_grant(
        store,
        PutVleiPresentation {
            presentation: sample_presentation(9, ALICE, START + 1, START + 120)?,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await
}
