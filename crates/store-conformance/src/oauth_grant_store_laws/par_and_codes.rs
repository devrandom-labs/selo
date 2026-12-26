//! Laws 1–7: pushed authorization requests (RFC 9126) and PKCE `S256` single-winner
//! authorization code redemptions (RFC 7636).

use bombay::actors::external::{Outcome, Service};
use futures_util::future::join_all;
use selo_actors::{
    ConsumeParOnce, OAuthGrantStore, OAuthGrantStoreRefusal, RedeemAuthCodeOnce, StageParOnce,
    StoreFault,
};
use selo_bombay::StoredAuthCodeGrant;
use selo_core::CommandSaid;

use super::{
    NON_UNRESERVED_VERIFIER_43, SHORT_VERIFIER_42, START, VALID_VERIFIER, WRONG_VERIFIER_43,
    issue_code_at, pkce_s256, redeem_code_request, refuses_grant, sample_auth_code, sample_par,
    stage_par_at,
};
use crate::settlement::{ConformanceError, completed};

/// Law 1: A staged PAR request is consumed once by its owning client and refuses replay.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the consumed PAR record differs from the staged one.
pub async fn staged_par_is_consumed_once_and_refuses_replay<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let par = sample_par("par-once", "client-alpha", START + 60);
    stage_par_at(store, par.clone(), START).await?;

    refuses_grant(
        store,
        StageParOnce {
            entry: par.clone(),
            evaluated_at_unix_s: START + 1,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await?;

    let consumed = completed(
        store,
        ConsumeParOnce {
            request_uri: par.request_uri.clone(),
            client_id: par.client_id.clone(),
            evaluated_at_unix_s: START + 5,
        },
    )
    .await?;
    assert_eq!(consumed, par);

    refuses_grant(
        store,
        ConsumeParOnce {
            request_uri: par.request_uri,
            client_id: par.client_id,
            evaluated_at_unix_s: START + 6,
        },
        &OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed,
    )
    .await
}

/// Law 2: Presenting a staged PAR `request_uri` under a different `client_id` is refused
/// with [`OAuthGrantStoreRefusal::BindingMismatch`] without burning the staged request.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the subsequent genuine consumption does not return the intact PAR record.
pub async fn par_consumption_refuses_mismatched_client_without_burning<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let par = sample_par("par-binding", "client-alpha", START + 60);
    stage_par_at(store, par.clone(), START).await?;

    refuses_grant(
        store,
        ConsumeParOnce {
            request_uri: par.request_uri.clone(),
            client_id: "client-intruder".to_owned(),
            evaluated_at_unix_s: START + 5,
        },
        &OAuthGrantStoreRefusal::BindingMismatch,
    )
    .await?;

    let consumed = completed(
        store,
        ConsumeParOnce {
            request_uri: par.request_uri.clone(),
            client_id: par.client_id.clone(),
            evaluated_at_unix_s: START + 6,
        },
    )
    .await?;
    assert_eq!(consumed, par);
    Ok(())
}

/// Law 3: An unknown or expired PAR request (including at exact `evaluated_at == expires_at`)
/// is refused as [`OAuthGrantStoreRefusal::NotFoundOrExpired`].
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
pub async fn expired_par_is_refused_as_not_found_or_expired<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let boundary_par = sample_par("par-boundary", "client-alpha", START + 30);
    let past_par = sample_par("par-past", "client-alpha", START + 20);

    refuses_grant(
        store,
        ConsumeParOnce {
            request_uri: "urn:ietf:params:oauth:request_uri:missing".to_owned(),
            client_id: "client-alpha".to_owned(),
            evaluated_at_unix_s: START,
        },
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await?;

    stage_par_at(store, boundary_par.clone(), START).await?;
    stage_par_at(store, past_par.clone(), START).await?;

    for (par, at_unix_s) in [(boundary_par, START + 30), (past_par, START + 31)] {
        refuses_grant(
            store,
            ConsumeParOnce {
                request_uri: par.request_uri,
                client_id: par.client_id,
                evaluated_at_unix_s: at_unix_s,
            },
            &OAuthGrantStoreRefusal::NotFoundOrExpired,
        )
        .await?;
    }
    Ok(())
}

/// Law 4: An issued authorization code grant redeems with a matching RFC 7636 `S256` verifier,
/// while an expired code is refused as [`OAuthGrantStoreRefusal::NotFoundOrExpired`].
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the redeemed grant differs from the issued grant.
pub async fn issued_auth_code_redeems_with_matching_pkce_s256<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let challenge = pkce_s256(VALID_VERIFIER);
    let live = sample_auth_code("live-1", "client-alpha", challenge.clone(), START + 60)?;
    let expired = sample_auth_code("expired-1", "client-alpha", challenge, START + 10)?;

    issue_code_at(store, live.clone(), START).await?;
    issue_code_at(store, expired.clone(), START).await?;

    refuses_grant(
        store,
        redeem_code_request(1, &expired, VALID_VERIFIER, START + 10)?,
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await?;

    let redeemed = completed(
        store,
        redeem_code_request(2, &live, VALID_VERIFIER, START + 5)?,
    )
    .await?;
    assert_eq!(redeemed, live);
    Ok(())
}

async fn verify_malformed_pkce_verifiers_rejected<Store: OAuthGrantStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let short_grant = sample_auth_code(
        "short-preimage",
        "client-check",
        pkce_s256(SHORT_VERIFIER_42),
        START + 60,
    )?;
    let bad_char_grant = sample_auth_code(
        "bad-char-preimage",
        "client-check",
        pkce_s256(NON_UNRESERVED_VERIFIER_43),
        START + 60,
    )?;

    issue_code_at(store, short_grant.clone(), START).await?;
    issue_code_at(store, bad_char_grant.clone(), START).await?;

    for (tag, grant, bad_verifier) in [
        (80_u8, short_grant, SHORT_VERIFIER_42),
        (81_u8, bad_char_grant, NON_UNRESERVED_VERIFIER_43),
    ] {
        refuses_grant(
            store,
            redeem_code_request(tag, &grant, bad_verifier, START + 1)?,
            &OAuthGrantStoreRefusal::PkceVerificationFailed,
        )
        .await?;
    }
    Ok(())
}

/// Law 5: Wrong `client_id`, wrong `redirect_uri`, short (`< 43` char) or non-unreserved PKCE
/// verifiers, and wrong 43-character PKCE verifiers are refused before burning the code, so
/// the genuine redemption still succeeds afterward.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the genuine redemption after failed attempts does not return the original grant.
pub async fn auth_code_wrong_pkce_or_binding_refuses_without_burning_code<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    verify_malformed_pkce_verifiers_rejected(store).await?;

    let grant = sample_auth_code(
        "survivor",
        "client-alpha",
        pkce_s256(VALID_VERIFIER),
        START + 60,
    )?;
    issue_code_at(store, grant.clone(), START).await?;

    refuses_grant(
        store,
        RedeemAuthCodeOnce {
            client_id: "wrong-client".to_owned(),
            ..redeem_code_request(10, &grant, VALID_VERIFIER, START + 2)?
        },
        &OAuthGrantStoreRefusal::BindingMismatch,
    )
    .await?;

    refuses_grant(
        store,
        RedeemAuthCodeOnce {
            redirect_uri: "https://evil.example/callback".to_owned(),
            ..redeem_code_request(11, &grant, VALID_VERIFIER, START + 3)?
        },
        &OAuthGrantStoreRefusal::BindingMismatch,
    )
    .await?;

    for (tag, bad_verifier) in [(12_u8, SHORT_VERIFIER_42), (13_u8, WRONG_VERIFIER_43)] {
        refuses_grant(
            store,
            redeem_code_request(tag, &grant, bad_verifier, START + 4)?,
            &OAuthGrantStoreRefusal::PkceVerificationFailed,
        )
        .await?;
    }

    let redeemed = completed(
        store,
        redeem_code_request(14, &grant, VALID_VERIFIER, START + 5)?,
    )
    .await?;
    assert_eq!(redeemed, grant);
    Ok(())
}

struct TaggedRedemptionAttempt {
    redemption_id: CommandSaid,
    outcome: Outcome<RedeemAuthCodeOnce, StoreFault>,
}

struct ConcurrentRedemptionTally {
    winner: CommandSaid,
    sample_loser: CommandSaid,
}

async fn run_tagged_redemption<Store: OAuthGrantStore>(
    mut store: Store,
    operation: RedeemAuthCodeOnce,
) -> TaggedRedemptionAttempt {
    let redemption_id = operation.redemption_id.clone();
    let runner = <Store as Service<RedeemAuthCodeOnce, StoreFault>>::prepare(&mut store);
    let outcome = <Store as Service<RedeemAuthCodeOnce, StoreFault>>::run(runner, operation).await;
    TaggedRedemptionAttempt {
        redemption_id,
        outcome,
    }
}

fn tally_sixteen_redemptions(
    outcomes: Vec<TaggedRedemptionAttempt>,
    expected_grant: &StoredAuthCodeGrant,
) -> Result<ConcurrentRedemptionTally, ConformanceError> {
    let mut winners: Vec<CommandSaid> = Vec::new();
    let mut losers: Vec<CommandSaid> = Vec::new();

    for attempt in outcomes {
        match attempt.outcome {
            Outcome::Completed(grant) => {
                assert_eq!(&grant, expected_grant);
                winners.push(attempt.redemption_id);
            }
            Outcome::Rejected {
                operation,
                reason: OAuthGrantStoreRefusal::AlreadyRedeemed,
            } => {
                assert_eq!(operation.redemption_id, attempt.redemption_id);
                losers.push(attempt.redemption_id);
            }
            Outcome::Rejected { reason, .. } => {
                return Err(ConformanceError::OtherRefusal {
                    reason: format!("{reason:?}"),
                });
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(ConformanceError::Uncertain(reason));
            }
        }
    }

    assert_eq!(winners.len(), 1);
    assert_eq!(losers.len(), 15);
    let winner = winners
        .into_iter()
        .next()
        .ok_or_else(|| ConformanceError::OtherRefusal {
            reason: "missing single winner".to_owned(),
        })?;
    let sample_loser = losers
        .into_iter()
        .next()
        .ok_or_else(|| ConformanceError::OtherRefusal {
            reason: "missing loser".to_owned(),
        })?;
    Ok(ConcurrentRedemptionTally {
        winner,
        sample_loser,
    })
}

/// Law 6: Sixteen concurrent redemptions with distinct `redemption_id`s yield exact one winner
/// and fifteen [`OAuthGrantStoreRefusal::AlreadyRedeemed`] refusals; retrying the winner
/// returns the grant while any other `redemption_id` returns `AlreadyRedeemed`.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if more or fewer than one redemption wins or if the returned grant differs.
pub async fn sixteen_concurrent_redemptions_yield_one_winner_and_fifteen_already_redeemed<
    Store: OAuthGrantStore + Clone,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let grant = sample_auth_code(
        "race-16",
        "client-race",
        pkce_s256(VALID_VERIFIER),
        START + 60,
    )?;
    issue_code_at(store, grant.clone(), START).await?;

    let mut attempts = Vec::with_capacity(16);
    for slot in 0_u8..16 {
        let op = redeem_code_request(slot.saturating_add(1), &grant, VALID_VERIFIER, START + 5)?;
        attempts.push(run_tagged_redemption(store.clone(), op));
    }

    let ConcurrentRedemptionTally {
        winner: winning_id,
        sample_loser: losing_id,
    } = tally_sixteen_redemptions(join_all(attempts).await, &grant)?;

    let replayed_winner = completed(
        store,
        RedeemAuthCodeOnce {
            redemption_id: winning_id,
            ..redeem_code_request(1, &grant, VALID_VERIFIER, START + 6)?
        },
    )
    .await?;
    assert_eq!(replayed_winner, grant);

    for other_id in [losing_id, super::command_said(99)?] {
        refuses_grant(
            store,
            RedeemAuthCodeOnce {
                redemption_id: other_id,
                ..redeem_code_request(1, &grant, VALID_VERIFIER, START + 7)?
            },
            &OAuthGrantStoreRefusal::AlreadyRedeemed,
        )
        .await?;
    }
    Ok(())
}

/// Law 7: Retrying the winning `redemption_id` with valid bindings and PKCE returns the exact
/// same grant idempotently until `expires_at_unix_s`, while invalid binding/PKCE or expiry still
/// refuses.
///
/// # Errors
/// Returns [`ConformanceError`] if any store operation settles with an unexpected outcome.
///
/// # Panics
/// Panics if the idempotent retry returns a modified grant.
pub async fn retrying_winning_redemption_id_returns_same_grant_idempotently<
    Store: OAuthGrantStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let grant = sample_auth_code(
        "idempotent",
        "client-alpha",
        pkce_s256(VALID_VERIFIER),
        START + 60,
    )?;
    issue_code_at(store, grant.clone(), START).await?;

    let first = completed(
        store,
        redeem_code_request(30, &grant, VALID_VERIFIER, START + 5)?,
    )
    .await?;
    assert_eq!(first, grant);

    refuses_grant(
        store,
        RedeemAuthCodeOnce {
            client_id: "wrong-client".to_owned(),
            ..redeem_code_request(30, &grant, VALID_VERIFIER, START + 8)?
        },
        &OAuthGrantStoreRefusal::BindingMismatch,
    )
    .await?;

    refuses_grant(
        store,
        redeem_code_request(30, &grant, WRONG_VERIFIER_43, START + 9)?,
        &OAuthGrantStoreRefusal::PkceVerificationFailed,
    )
    .await?;

    let second = completed(
        store,
        redeem_code_request(30, &grant, VALID_VERIFIER, START + 20)?,
    )
    .await?;
    assert_eq!(second, grant);

    refuses_grant(
        store,
        redeem_code_request(30, &grant, VALID_VERIFIER, START + 60)?,
        &OAuthGrantStoreRefusal::NotFoundOrExpired,
    )
    .await
}
