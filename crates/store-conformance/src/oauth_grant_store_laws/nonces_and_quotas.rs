//! Laws 8–10: single-use challenge burns, `(jkt, jti)`-scoped `DPoP` replay tracking, and
//! per-client active grant quota isolation.

use selo_actors::{
    BurnChallengeOnce, BurnDpopJtiOnce, IssueAuthCodeOnce, OAuthGrantStore, OAuthGrantStoreRefusal,
    StageDeviceFlow, StageParOnce,
};

use super::{
    MAX_ACTIVE_PER_CLIENT, START, VALID_VERIFIER, issue_code_at, pkce_s256, refuses_grant,
    sample_auth_code, sample_device_flow, sample_par, stage_flow_at, stage_par_at,
};
use crate::settlement::{ConformanceError, completed};

/// Law 8: An authentication challenge nonce burns once and rejects replay until its expiry.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn challenge_nonce_burns_once_until_expiry<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    completed(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "challenge-alpha".to_owned(),
            expires_at_unix_s: START + 60,
            evaluated_at_unix_s: START,
        },
    )
    .await?;

    completed(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "challenge-beta".to_owned(),
            expires_at_unix_s: START + 60,
            evaluated_at_unix_s: START + 1,
        },
    )
    .await?;

    refuses_grant(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "challenge-alpha".to_owned(),
            expires_at_unix_s: START + 120,
            evaluated_at_unix_s: START + 59,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    completed(
        store,
        BurnChallengeOnce {
            challenge_hash_b64: "challenge-alpha".to_owned(),
            expires_at_unix_s: START + 120,
            evaluated_at_unix_s: START + 60,
        },
    )
    .await
}

/// Law 9: `DPoP` `jti` replay tracking is scoped to `(jkt, jti)` — the same `jti` under a
/// distinct `jkt` thumbprint succeeds, while replaying `(jkt, jti)` before expiry fails.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn dpop_jti_is_scoped_per_jkt_thumbprint_and_rejects_same_jkt_replay<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    completed(
        store,
        BurnDpopJtiOnce {
            jkt: "jkt-key-a".to_owned(),
            jti: "proof-jti-1".to_owned(),
            expires_at_unix_s: START + 60,
            evaluated_at_unix_s: START,
        },
    )
    .await?;

    completed(
        store,
        BurnDpopJtiOnce {
            jkt: "jkt-key-b".to_owned(),
            jti: "proof-jti-1".to_owned(),
            expires_at_unix_s: START + 60,
            evaluated_at_unix_s: START + 1,
        },
    )
    .await?;

    completed(
        store,
        BurnDpopJtiOnce {
            jkt: "jkt-key-a".to_owned(),
            jti: "proof-jti-2".to_owned(),
            expires_at_unix_s: START + 60,
            evaluated_at_unix_s: START + 2,
        },
    )
    .await?;

    for jkt in ["jkt-key-a", "jkt-key-b"] {
        refuses_grant(
            store,
            BurnDpopJtiOnce {
                jkt: jkt.to_owned(),
                jti: "proof-jti-1".to_owned(),
                expires_at_unix_s: START + 90,
                evaluated_at_unix_s: START + 10,
            },
            &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
        )
        .await?;
    }
    Ok(())
}

async fn verify_replay_at_client_cap_reports_replayed_not_quota<Store: OAuthGrantStore>(
    store: &mut Store,
    challenge: &str,
) -> Result<(), ConformanceError> {
    // Re-submitting an *existing* live identifier while the client holds `max_active_per_client`
    // must report `AlreadyConsumedOrReplayed`, NEVER `QuotaExceeded`.
    refuses_grant(
        store,
        StageParOnce {
            entry: sample_par("noisy-par-0", "noisy-par-client", START + 120),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;
    refuses_grant(
        store,
        IssueAuthCodeOnce {
            grant: sample_auth_code(
                "noisy-code-0",
                "noisy-code-client",
                challenge.to_owned(),
                START + 120,
            )?,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;
    refuses_grant(
        store,
        StageDeviceFlow {
            flow: sample_device_flow(
                "noisy-dev-0",
                "USER-NOISY-FRESH-CODE",
                "noisy-device-client",
                START + 120,
            ),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await
}

/// Law 10: The per-client active grant cap prevents a noisy client from exhausting PAR,
/// authorization code, or device-flow capacity for other clients, while replaying an already
/// held identifier at cap still reports [`OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed`].
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn per_client_active_grant_cap_isolates_noisy_client_from_other_clients<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let challenge = pkce_s256(VALID_VERIFIER);
    for idx in 0..MAX_ACTIVE_PER_CLIENT {
        stage_par_at(
            store,
            sample_par(&format!("noisy-par-{idx}"), "noisy-par-client", START + 120),
            START,
        )
        .await?;
        issue_code_at(
            store,
            sample_auth_code(
                &format!("noisy-code-{idx}"),
                "noisy-code-client",
                challenge.clone(),
                START + 120,
            )?,
            START,
        )
        .await?;
        stage_flow_at(
            store,
            sample_device_flow(
                &format!("noisy-dev-{idx}"),
                &format!("USER-NOISY-{idx}"),
                "noisy-device-client",
                START + 120,
            ),
            START,
        )
        .await?;
    }

    verify_replay_at_client_cap_reports_replayed_not_quota(store, &challenge).await?;

    refuses_grant(
        store,
        StageParOnce {
            entry: sample_par("noisy-par-over", "noisy-par-client", START + 120),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        IssueAuthCodeOnce {
            grant: sample_auth_code(
                "noisy-code-over",
                "noisy-code-client",
                challenge.clone(),
                START + 120,
            )?,
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;
    refuses_grant(
        store,
        StageDeviceFlow {
            flow: sample_device_flow(
                "noisy-dev-over",
                "USER-NOISY-OVER",
                "noisy-device-client",
                START + 120,
            ),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::QuotaExceeded,
    )
    .await?;

    stage_par_at(
        store,
        sample_par("healthy-par", "healthy-client", START + 120),
        START + 2,
    )
    .await?;
    issue_code_at(
        store,
        sample_auth_code("healthy-code", "healthy-client", challenge, START + 120)?,
        START + 2,
    )
    .await?;
    stage_flow_at(
        store,
        sample_device_flow(
            "healthy-dev",
            "USER-HEALTHY-1",
            "healthy-client",
            START + 120,
        ),
        START + 2,
    )
    .await
}
