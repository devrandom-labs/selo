//! The durable Fjall OAuth and enterprise ephemeral grant store (`PersistMode::SyncAll`),
//! held to all 16 [`selo_store_conformance::oauth_grant_store_laws!`] plus reopen
//! persistence across PAR requests, PKCE `S256` single-winner authorization-code redemption
//! tombstones, `(jkt, jti)` `DPoP` replay entries, and vLEI presentations.

mod on_disk;

use std::error::Error;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use on_disk::{Folder, OnDisk};
use selo_actors::{
    BurnDpopJtiOnce, ConsumeParOnce, IssueAuthCodeOnce, OAuthGrantStoreRefusal,
    PutVleiPresentation, ReadVleiPresentationBySaid, RedeemAuthCodeOnce, StageParOnce,
};
use selo_bombay::{StoredAuthCodeGrant, StoredParRequest, StoredVleiPresentation};
use selo_core::CommandSaid;
use selo_node::FjallOAuthGrantStore;
use selo_store_conformance::{
    completed, controller, device, event_said, oauth_law_limits, rejected,
};
use sha2::{Digest, Sha256};

type TestOutcome = Result<(), Box<dyn Error>>;

const START_UNIX_S: u64 = 1_700_000_000;
const VALID_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FIRST_REDEMPTION_SAID: &str = "EF01AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECOND_REDEMPTION_SAID: &str = "EF02AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async fn fresh_oauth_grants() -> Result<OnDisk<FjallOAuthGrantStore>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.oauth_grants(oauth_law_limits()),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_oauth_grants;

    selo_store_conformance::oauth_grant_store_laws!(fresh_oauth_grants());
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

struct ReopenGrantFixtures {
    par: StoredParRequest,
    grant: StoredAuthCodeGrant,
    presentation: StoredVleiPresentation,
    winning_id: CommandSaid,
    rival_id: CommandSaid,
}

fn build_reopen_fixtures() -> Result<ReopenGrantFixtures, Box<dyn Error>> {
    let par = StoredParRequest {
        request_uri: "urn:ietf:params:oauth:request_uri:reopen-par".to_owned(),
        client_id: "client-reopen".to_owned(),
        redirect_uri: "https://client-reopen.example/cb".to_owned(),
        pkce_s256_challenge: pkce_challenge(VALID_VERIFIER),
        scope: Some("openid vlei".to_owned()),
        state: Some("state-1".to_owned()),
        rar_authorization_details_json: None,
        dpop_jkt: Some("jkt-reopen".to_owned()),
        expires_at_unix_s: START_UNIX_S + 120,
    };
    let grant = StoredAuthCodeGrant {
        code_hash_b64: "code-hash-reopen".to_owned(),
        client_id: "client-reopen".to_owned(),
        redirect_uri: "https://client-reopen.example/cb".to_owned(),
        subject: controller(1)?,
        key_state_said: event_said(10)?,
        delegated_actor: Some(device(1)?),
        pkce_s256_challenge: pkce_challenge(VALID_VERIFIER),
        rar_caveat_json: None,
        authority_chain_saids: vec![event_said(11)?],
        dpop_jkt: Some("jkt-reopen".to_owned()),
        expires_at_unix_s: START_UNIX_S + 120,
    };
    let presentation = StoredVleiPresentation {
        presentation_said: event_said(30)?,
        holder_aid: controller(1)?,
        credential_said: event_said(31)?,
        schema_said: event_said(32)?,
        verified_at_unix_s: START_UNIX_S,
        expires_at_unix_s: START_UNIX_S + 300,
    };
    Ok(ReopenGrantFixtures {
        par,
        grant,
        presentation,
        winning_id: CommandSaid::parse(FIRST_REDEMPTION_SAID)?,
        rival_id: CommandSaid::parse(SECOND_REDEMPTION_SAID)?,
    })
}

async fn seed_grants_before_close(
    store: &mut FjallOAuthGrantStore,
    fixtures: &ReopenGrantFixtures,
) -> TestOutcome {
    completed(
        store,
        StageParOnce {
            entry: fixtures.par.clone(),
            evaluated_at_unix_s: START_UNIX_S,
        },
    )
    .await?;
    completed(
        store,
        IssueAuthCodeOnce {
            grant: fixtures.grant.clone(),
            evaluated_at_unix_s: START_UNIX_S,
        },
    )
    .await?;
    let first_redeem = completed(
        store,
        RedeemAuthCodeOnce {
            redemption_id: fixtures.winning_id.clone(),
            code_hash_b64: fixtures.grant.code_hash_b64.clone(),
            client_id: fixtures.grant.client_id.clone(),
            redirect_uri: fixtures.grant.redirect_uri.clone(),
            pkce_code_verifier: VALID_VERIFIER.to_owned(),
            evaluated_at_unix_s: START_UNIX_S + 5,
        },
    )
    .await?;
    assert_eq!(first_redeem, fixtures.grant);

    completed(
        store,
        BurnDpopJtiOnce {
            jkt: "jkt-reopen".to_owned(),
            jti: "jti-1".to_owned(),
            expires_at_unix_s: START_UNIX_S + 120,
            evaluated_at_unix_s: START_UNIX_S + 5,
        },
    )
    .await?;
    completed(
        store,
        PutVleiPresentation {
            presentation: fixtures.presentation.clone(),
            evaluated_at_unix_s: START_UNIX_S + 5,
        },
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn grants_and_redemption_tombstones_survive_when_the_tables_reopen() -> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.oauth_grants(oauth_law_limits());
    let fixtures = build_reopen_fixtures()?;
    seed_grants_before_close(&mut store, &fixtures).await?;
    drop(store);
    drop(tables);

    let reopened = folder.open().await?;
    let mut store = reopened.oauth_grants(oauth_law_limits());

    let consumed_par = completed(
        &mut store,
        ConsumeParOnce {
            request_uri: fixtures.par.request_uri.clone(),
            client_id: fixtures.par.client_id.clone(),
            evaluated_at_unix_s: START_UNIX_S + 10,
        },
    )
    .await?;
    assert_eq!(consumed_par, fixtures.par);

    let idempotent_retry = completed(
        &mut store,
        RedeemAuthCodeOnce {
            redemption_id: fixtures.winning_id,
            code_hash_b64: fixtures.grant.code_hash_b64.clone(),
            client_id: fixtures.grant.client_id.clone(),
            redirect_uri: fixtures.grant.redirect_uri.clone(),
            pkce_code_verifier: VALID_VERIFIER.to_owned(),
            evaluated_at_unix_s: START_UNIX_S + 10,
        },
    )
    .await?;
    assert_eq!(idempotent_retry, fixtures.grant);

    let replayed_other = rejected(
        &mut store,
        RedeemAuthCodeOnce {
            redemption_id: fixtures.rival_id,
            code_hash_b64: fixtures.grant.code_hash_b64,
            client_id: fixtures.grant.client_id,
            redirect_uri: fixtures.grant.redirect_uri,
            pkce_code_verifier: VALID_VERIFIER.to_owned(),
            evaluated_at_unix_s: START_UNIX_S + 11,
        },
    )
    .await?;
    assert!(matches!(
        replayed_other.reason,
        OAuthGrantStoreRefusal::AlreadyRedeemed
    ));

    let replayed_dpop = rejected(
        &mut store,
        BurnDpopJtiOnce {
            jkt: "jkt-reopen".to_owned(),
            jti: "jti-1".to_owned(),
            expires_at_unix_s: START_UNIX_S + 120,
            evaluated_at_unix_s: START_UNIX_S + 11,
        },
    )
    .await?;
    assert!(matches!(
        replayed_dpop.reason,
        OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed
    ));

    let reloaded_vlei = completed(
        &mut store,
        ReadVleiPresentationBySaid {
            presentation_said: fixtures.presentation.presentation_said.clone(),
            evaluated_at_unix_s: START_UNIX_S + 11,
        },
    )
    .await?;
    assert_eq!(reloaded_vlei, Some(fixtures.presentation));

    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}
