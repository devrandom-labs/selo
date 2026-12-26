//! The grant operations, each decided and written in one locked PostgreSQL transaction.

use std::num::NonZeroU32;

use mnesis_store::SerdeFormat;
use selo_actors::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, Cbor, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, IssueAuthCodeOnce, ListActiveVleiPresentations, OAuthGrantLimits,
    OAuthGrantStoreRefusal, PollDeviceFlow, PutVleiPresentation, ReadVleiPresentationBySaid,
    RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce,
};
use selo_bombay::{
    DeviceFlowStanding, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};
use selo_core::CommandSaid;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{PgPool, Postgres, Transaction};

use super::super::{
    PgWriteHalt, PostgresSideTableFault, begin_read_committed, commit_durable,
    pg_refused_before_commit, u64_be,
};
use super::tables::PgGrantTable;
use crate::oauth_grant_rules::{is_too_soon, open_challenge, redeem_as, room_beside};

/// The advisory lock every grant transaction holds until it ends.
const OAUTH_GRANTS_LOCK: i64 = 7_304_192_837_467;

const PAR_HELD: &str = "SELECT EXISTS(SELECT 1 FROM selo.oauth_par \
    WHERE request_uri = $1 AND expires_at_be > $2)";
const AUTH_CODE_HELD: &str = "SELECT EXISTS(SELECT 1 FROM selo.oauth_auth_codes \
    WHERE code_hash = $1 AND expires_at_be > $2)";
const CHALLENGE_HELD: &str = "SELECT EXISTS(SELECT 1 FROM selo.oauth_challenges \
    WHERE challenge_hash = $1 AND expires_at_be > $2)";
const USER_CODE_HELD: &str = "SELECT EXISTS(SELECT 1 FROM selo.oauth_device_flows \
    WHERE user_code = $1 AND expires_at_be > $2)";
const DEVICE_CODE_HELD: &str = "SELECT EXISTS(SELECT 1 FROM selo.oauth_device_flows \
    WHERE device_code_hash = $1 AND expires_at_be > $2)";

/// Why a grant write stopped.
type PgGrantHalt = PgWriteHalt<OAuthGrantStoreRefusal>;

const fn refused(refusal: OAuthGrantStoreRefusal) -> PgGrantHalt {
    PgWriteHalt::Refused(refusal)
}

fn unread(fault: PostgresSideTableFault) -> PgGrantHalt {
    pg_refused_before_commit(fault)
}

fn failed_query(error: sqlx::Error) -> PgGrantHalt {
    unread(PostgresSideTableFault::Sqlx(error))
}

fn decoded<Record: DeserializeOwned>(raw: &[u8]) -> Result<Record, PgGrantHalt> {
    Cbor.deserialize(raw)
        .map_err(|fault| unread(PostgresSideTableFault::Record(fault)))
}

fn encoded<Record: Serialize>(record: &Record) -> Result<Vec<u8>, PgGrantHalt> {
    Cbor.serialize(record)
        .map_err(|fault| unread(PostgresSideTableFault::Record(fault)))
}

fn redemption_of(consumed_by: Option<&str>) -> Result<Option<CommandSaid>, PgGrantHalt> {
    consumed_by
        .map(|said| {
            CommandSaid::parse(said).map_err(|error| {
                unread(PostgresSideTableFault::CorruptRow {
                    detail: format!("stored redemption identifier does not parse: {error}"),
                })
            })
        })
        .transpose()
}

#[derive(sqlx::FromRow)]
struct ParRow {
    consumed: bool,
    record: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct RedeemableRow {
    consumed_by: Option<String>,
    record: Vec<u8>,
}

/// How a poll of a device authorization settled.
pub(super) enum PgPollVerdict {
    /// The authorization is still pending, and the time of the poll was recorded.
    StillPending,
    /// The approved authorization was taken by the poll's redemption.
    Taken(Box<StoredDeviceFlowState>),
}

/// One locked transaction on the grant tables.
pub(super) struct PgGrantLedger<'pool> {
    tx: Transaction<'pool, Postgres>,
    limits: OAuthGrantLimits,
}

impl<'pool> PgGrantLedger<'pool> {
    /// Begin a transaction holding the grant tables' advisory lock.
    pub(super) async fn begin(
        pool: &'pool PgPool,
        limits: OAuthGrantLimits,
    ) -> Result<Self, PgGrantHalt> {
        let mut tx = begin_read_committed(pool).await.map_err(unread)?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(OAUTH_GRANTS_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(failed_query)?;
        Ok(Self { tx, limits })
    }

    /// Commit everything this transaction wrote, once the durability settings hold.
    pub(super) async fn commit(self) -> Result<(), PgGrantHalt> {
        commit_durable(self.tx).await
    }

    /// Delete the expired rows of `table`, answering how many.
    async fn evict(&mut self, table: PgGrantTable, now_unix_s: u64) -> Result<u64, PgGrantHalt> {
        table
            .evict(&mut self.tx, &u64_be(now_unix_s))
            .await
            .map_err(unread)
    }

    /// Refuse one more row in `table` when it holds as many as `most` allows. Its expired rows
    /// are deleted first.
    async fn room_in(
        &mut self,
        table: PgGrantTable,
        most: NonZeroU32,
        now_unix_s: u64,
    ) -> Result<(), PgGrantHalt> {
        self.evict(table, now_unix_s).await?;
        let held = table.held(&mut self.tx).await.map_err(unread)?;
        room_beside(held, most).map_err(refused)
    }

    /// Whether the row of `sql` (`$1` the identifier, `$2` the time) is live.
    async fn is_live(
        &mut self,
        sql: &'static str,
        id: &str,
        now_unix_s: u64,
    ) -> Result<bool, PgGrantHalt> {
        sqlx::query_scalar(sql)
            .bind(id)
            .bind(u64_be(now_unix_s).as_slice())
            .fetch_one(&mut *self.tx)
            .await
            .map_err(failed_query)
    }

    /// Refuse `client_id` one more record when it holds as many unused ones as it may.
    async fn client_room(&mut self, client_id: &str, now_unix_s: u64) -> Result<(), PgGrantHalt> {
        let active: i64 = sqlx::query_scalar(
            "SELECT \
                 (SELECT COUNT(*) FROM selo.oauth_par \
                  WHERE client_id = $1 AND NOT consumed AND expires_at_be > $2) + \
                 (SELECT COUNT(*) FROM selo.oauth_auth_codes \
                  WHERE client_id = $1 AND consumed_by IS NULL AND expires_at_be > $2) + \
                 (SELECT COUNT(*) FROM selo.oauth_device_flows \
                  WHERE client_id = $1 AND consumed_by IS NULL AND expires_at_be > $2)",
        )
        .bind(client_id)
        .bind(u64_be(now_unix_s).as_slice())
        .fetch_one(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        room_beside(active, self.limits.max_active_per_client).map_err(refused)
    }

    pub(super) async fn stage_par(&mut self, stage: &StageParOnce) -> Result<(), PgGrantHalt> {
        let now = stage.evaluated_at_unix_s;
        let entry = &stage.entry;
        let held = self.is_live(PAR_HELD, &entry.request_uri, now).await?;
        if !held {
            self.client_room(&entry.client_id, now).await?;
        }
        if entry.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        if held {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        self.room_in(PgGrantTable::Par, self.limits.max_par_requests, now)
            .await?;
        sqlx::query(
            "INSERT INTO selo.oauth_par \
                 (request_uri, client_id, consumed, expires_at_be, record) \
             VALUES ($1, $2, FALSE, $3, $4)",
        )
        .bind(&entry.request_uri)
        .bind(&entry.client_id)
        .bind(u64_be(entry.expires_at_unix_s).as_slice())
        .bind(encoded(entry)?)
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    pub(super) async fn consume_par(
        &mut self,
        consume: &ConsumeParOnce,
    ) -> Result<StoredParRequest, PgGrantHalt> {
        let row: ParRow = sqlx::query_as(
            "SELECT consumed, record FROM selo.oauth_par \
             WHERE request_uri = $1 AND expires_at_be > $2",
        )
        .bind(&consume.request_uri)
        .bind(u64_be(consume.evaluated_at_unix_s).as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(failed_query)?
        .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))?;
        let entry: StoredParRequest = decoded(&row.record)?;
        if entry.client_id != consume.client_id {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        if row.consumed {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        sqlx::query("UPDATE selo.oauth_par SET consumed = TRUE WHERE request_uri = $1")
            .bind(&consume.request_uri)
            .execute(&mut *self.tx)
            .await
            .map_err(failed_query)?;
        Ok(entry)
    }

    pub(super) async fn issue_auth_code(
        &mut self,
        issue: &IssueAuthCodeOnce,
    ) -> Result<(), PgGrantHalt> {
        let now = issue.evaluated_at_unix_s;
        let grant = &issue.grant;
        let held = self
            .is_live(AUTH_CODE_HELD, &grant.code_hash_b64, now)
            .await?;
        if !held {
            self.client_room(&grant.client_id, now).await?;
        }
        if grant.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        if held {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        self.room_in(PgGrantTable::AuthCode, self.limits.max_auth_codes, now)
            .await?;
        sqlx::query(
            "INSERT INTO selo.oauth_auth_codes \
                 (code_hash, client_id, consumed_by, expires_at_be, record) \
             VALUES ($1, $2, NULL, $3, $4)",
        )
        .bind(&grant.code_hash_b64)
        .bind(&grant.client_id)
        .bind(u64_be(grant.expires_at_unix_s).as_slice())
        .bind(encoded(grant)?)
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    pub(super) async fn redeem_auth_code(
        &mut self,
        redeem: &RedeemAuthCodeOnce,
    ) -> Result<StoredAuthCodeGrant, PgGrantHalt> {
        let row: RedeemableRow = sqlx::query_as(
            "SELECT consumed_by, record FROM selo.oauth_auth_codes \
             WHERE code_hash = $1 AND expires_at_be > $2",
        )
        .bind(&redeem.code_hash_b64)
        .bind(u64_be(redeem.evaluated_at_unix_s).as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(failed_query)?
        .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))?;
        let grant: StoredAuthCodeGrant = decoded(&row.record)?;
        if grant.client_id != redeem.client_id || grant.redirect_uri != redeem.redirect_uri {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        open_challenge(&redeem.pkce_code_verifier, &grant.pkce_s256_challenge).map_err(refused)?;
        let mut consumed_by = redemption_of(row.consumed_by.as_deref())?;
        redeem_as(&mut consumed_by, &redeem.redemption_id).map_err(refused)?;
        sqlx::query("UPDATE selo.oauth_auth_codes SET consumed_by = $2 WHERE code_hash = $1")
            .bind(&redeem.code_hash_b64)
            .bind(redeem.redemption_id.to_qb64())
            .execute(&mut *self.tx)
            .await
            .map_err(failed_query)?;
        Ok(grant)
    }

    pub(super) async fn burn_challenge(
        &mut self,
        burn: &BurnChallengeOnce,
    ) -> Result<(), PgGrantHalt> {
        let now = burn.evaluated_at_unix_s;
        if burn.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        self.evict(PgGrantTable::Challenge, now).await?;
        if self
            .is_live(CHALLENGE_HELD, &burn.challenge_hash_b64, now)
            .await?
        {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        self.room_in(
            PgGrantTable::Challenge,
            self.limits.max_consumed_challenges,
            now,
        )
        .await?;
        sqlx::query(
            "INSERT INTO selo.oauth_challenges (challenge_hash, expires_at_be) VALUES ($1, $2)",
        )
        .bind(&burn.challenge_hash_b64)
        .bind(u64_be(burn.expires_at_unix_s).as_slice())
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    pub(super) async fn burn_dpop_jti(
        &mut self,
        burn: &BurnDpopJtiOnce,
    ) -> Result<(), PgGrantHalt> {
        let now = burn.evaluated_at_unix_s;
        if burn.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        self.evict(PgGrantTable::DpopJti, now).await?;
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM selo.oauth_dpop_jtis \
             WHERE jkt = $1 AND jti = $2 AND expires_at_be > $3)",
        )
        .bind(&burn.jkt)
        .bind(&burn.jti)
        .bind(u64_be(now).as_slice())
        .fetch_one(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        if held {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        self.room_in(PgGrantTable::DpopJti, self.limits.max_dpop_jtis, now)
            .await?;
        sqlx::query(
            "INSERT INTO selo.oauth_dpop_jtis (jkt, jti, expires_at_be) VALUES ($1, $2, $3)",
        )
        .bind(&burn.jkt)
        .bind(&burn.jti)
        .bind(u64_be(burn.expires_at_unix_s).as_slice())
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    pub(super) async fn stage_device_flow(
        &mut self,
        stage: &StageDeviceFlow,
    ) -> Result<(), PgGrantHalt> {
        let now = stage.evaluated_at_unix_s;
        let flow = &stage.flow;
        if self.is_live(USER_CODE_HELD, &flow.user_code, now).await? {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        let held = self
            .is_live(DEVICE_CODE_HELD, &flow.device_code_hash_b64, now)
            .await?;
        if !held {
            self.client_room(&flow.client_id, now).await?;
        }
        if flow.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        if held {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        self.room_in(PgGrantTable::DeviceFlow, self.limits.max_device_flows, now)
            .await?;
        sqlx::query(
            "INSERT INTO selo.oauth_device_flows \
                 (device_code_hash, user_code, client_id, consumed_by, expires_at_be, record) \
             VALUES ($1, $2, $3, NULL, $4, $5)",
        )
        .bind(&flow.device_code_hash_b64)
        .bind(&flow.user_code)
        .bind(&flow.client_id)
        .bind(u64_be(flow.expires_at_unix_s).as_slice())
        .bind(encoded(flow)?)
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    /// Store `flow` as the record of its device authorization, used up by `consumed_by`.
    async fn rewrite_flow(
        &mut self,
        flow: &StoredDeviceFlowState,
        consumed_by: Option<&CommandSaid>,
    ) -> Result<(), PgGrantHalt> {
        sqlx::query(
            "UPDATE selo.oauth_device_flows SET record = $2, consumed_by = $3 \
             WHERE device_code_hash = $1",
        )
        .bind(&flow.device_code_hash_b64)
        .bind(encoded(flow)?)
        .bind(consumed_by.map(CommandSaid::to_qb64))
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    /// Record the end user's `answer` to the device authorization of `user_code`.
    ///
    /// The first answer stands: giving it again changes nothing, and another is refused.
    async fn answer_device_flow(
        &mut self,
        user_code: &str,
        answer: DeviceFlowStanding,
        now_unix_s: u64,
    ) -> Result<(), PgGrantHalt> {
        let row: RedeemableRow = sqlx::query_as(
            "SELECT consumed_by, record FROM selo.oauth_device_flows \
             WHERE user_code = $1 AND expires_at_be > $2",
        )
        .bind(user_code)
        .bind(u64_be(now_unix_s).as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(failed_query)?
        .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))?;
        let mut flow: StoredDeviceFlowState = decoded(&row.record)?;
        if matches!(flow.standing, DeviceFlowStanding::Pending { .. }) {
            flow.standing = answer;
            let consumed_by = redemption_of(row.consumed_by.as_deref())?;
            self.rewrite_flow(&flow, consumed_by.as_ref()).await
        } else if flow.standing == answer {
            Ok(())
        } else {
            Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed))
        }
    }

    pub(super) async fn approve_device_flow(
        &mut self,
        approve: &ApproveDeviceFlow,
    ) -> Result<(), PgGrantHalt> {
        self.answer_device_flow(
            &approve.user_code,
            DeviceFlowStanding::Approved {
                subject: approve.subject.clone(),
                key_state_said: approve.key_state_said.clone(),
                rar_caveat_json: approve.rar_caveat_json.clone(),
                authority_chain_saids: approve.authority_chain_saids.clone(),
            },
            approve.evaluated_at_unix_s,
        )
        .await
    }

    pub(super) async fn deny_device_flow(
        &mut self,
        deny: &DenyDeviceFlow,
    ) -> Result<(), PgGrantHalt> {
        self.answer_device_flow(
            &deny.user_code,
            DeviceFlowStanding::Denied,
            deny.evaluated_at_unix_s,
        )
        .await
    }

    /// Answer a device's poll. The time of a poll that finds the authorization pending is the
    /// one thing a refusal records, because the device's next poll is measured from it.
    pub(super) async fn poll_device_flow(
        &mut self,
        poll: &PollDeviceFlow,
    ) -> Result<PgPollVerdict, PgGrantHalt> {
        let now = poll.evaluated_at_unix_s;
        let row: RedeemableRow = sqlx::query_as(
            "SELECT consumed_by, record FROM selo.oauth_device_flows \
             WHERE device_code_hash = $1 AND expires_at_be > $2",
        )
        .bind(&poll.device_code_hash_b64)
        .bind(u64_be(now).as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(failed_query)?
        .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))?;
        let mut flow: StoredDeviceFlowState = decoded(&row.record)?;
        let mut consumed_by = redemption_of(row.consumed_by.as_deref())?;
        if flow.client_id != poll.client_id {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        let interval = u64::from(flow.poll_interval_secs);
        match &mut flow.standing {
            DeviceFlowStanding::Pending {
                last_polled_at_unix_s,
            } => {
                if last_polled_at_unix_s.is_some_and(|last| is_too_soon(last, now, interval)) {
                    return Err(refused(OAuthGrantStoreRefusal::SlowDown));
                }
                *last_polled_at_unix_s = Some(now);
                self.rewrite_flow(&flow, consumed_by.as_ref()).await?;
                Ok(PgPollVerdict::StillPending)
            }
            DeviceFlowStanding::Denied => Err(refused(OAuthGrantStoreRefusal::AccessDenied)),
            DeviceFlowStanding::Approved { .. } => {
                redeem_as(&mut consumed_by, &poll.redemption_id).map_err(refused)?;
                self.rewrite_flow(&flow, consumed_by.as_ref()).await?;
                Ok(PgPollVerdict::Taken(Box::new(flow)))
            }
        }
    }

    /// Remember a presentation, in place of an earlier record of the same one.
    pub(super) async fn put_vlei_presentation(
        &mut self,
        put: &PutVleiPresentation,
    ) -> Result<(), PgGrantHalt> {
        let now = put.evaluated_at_unix_s;
        let presentation = &put.presentation;
        if presentation.expires_at_unix_s <= now {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        self.evict(PgGrantTable::Vlei, now).await?;
        let said = presentation.presentation_said.to_qb64();
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM selo.oauth_vlei_presentations \
             WHERE presentation_said = $1)",
        )
        .bind(&said)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        if !held {
            self.room_in(PgGrantTable::Vlei, self.limits.max_vlei_presentations, now)
                .await?;
        }
        sqlx::query(
            "INSERT INTO selo.oauth_vlei_presentations \
                 (presentation_said, holder_aid, expires_at_be, record) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (presentation_said) DO UPDATE SET \
                 holder_aid = EXCLUDED.holder_aid, \
                 expires_at_be = EXCLUDED.expires_at_be, \
                 record = EXCLUDED.record",
        )
        .bind(&said)
        .bind(presentation.holder_aid.to_qb64())
        .bind(u64_be(presentation.expires_at_unix_s).as_slice())
        .bind(encoded(presentation)?)
        .execute(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        Ok(())
    }

    pub(super) async fn read_vlei_presentation(
        &mut self,
        read: &ReadVleiPresentationBySaid,
    ) -> Result<Option<StoredVleiPresentation>, PgGrantHalt> {
        let raw: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT record FROM selo.oauth_vlei_presentations \
             WHERE presentation_said = $1 AND expires_at_be > $2",
        )
        .bind(read.presentation_said.to_qb64())
        .bind(u64_be(read.evaluated_at_unix_s).as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        raw.as_deref().map(decoded).transpose()
    }

    pub(super) async fn list_vlei_presentations(
        &mut self,
        list: &ListActiveVleiPresentations,
    ) -> Result<Vec<StoredVleiPresentation>, PgGrantHalt> {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record FROM selo.oauth_vlei_presentations \
             WHERE holder_aid = $1 AND expires_at_be > $2 \
             ORDER BY presentation_said",
        )
        .bind(list.holder_aid.to_qb64())
        .bind(u64_be(list.evaluated_at_unix_s).as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(failed_query)?;
        rows.iter().map(|raw| decoded(raw)).collect()
    }

    /// Delete every expired record of every table, answering how many.
    pub(super) async fn evict_expired(
        &mut self,
        evict: EvictExpiredOAuthGrants,
    ) -> Result<u64, PgGrantHalt> {
        let mut gone: u64 = 0;
        for table in PgGrantTable::ALL {
            let evicted = self.evict(table, evict.evaluated_at_unix_s).await?;
            gone = gone
                .checked_add(evicted)
                .ok_or_else(|| unread(PostgresSideTableFault::CountOverflow))?;
        }
        Ok(gone)
    }
}
