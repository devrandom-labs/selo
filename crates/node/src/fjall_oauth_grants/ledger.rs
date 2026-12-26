//! The grant operations, each decided and written in one durable single-writer transaction.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use fjall::{Readable, SingleWriterTxKeyspace, SingleWriterWriteTx};
use selo_actors::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, IssueAuthCodeOnce, OAuthGrantLimits, OAuthGrantStoreRefusal,
    PollDeviceFlow, PutVleiPresentation, RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce,
};
use selo_bombay::{
    DeviceFlowStanding, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::records::{
    ClientRecord, ExpiringRecord, GrantTable, HeldAuthCode, HeldDeviceFlow, HeldPar, ParStanding,
    SpentNonce,
};
use crate::oauth_grant_rules::{is_too_soon, open_challenge, redeem_as, room_beside};
use crate::side_tables::{
    SideTableFault, WriteHalt, commit, read_record, read_stored, refused_before_writing,
    written_record,
};

/// Why a grant write stopped.
pub(super) type GrantHalt = WriteHalt<OAuthGrantStoreRefusal>;

/// The halt of a write the store refused, having written nothing.
const fn refused(refusal: OAuthGrantStoreRefusal) -> GrantHalt {
    WriteHalt::Refused(refusal)
}

/// The halt of a write whose table failed before anything was written.
fn unread(fault: SideTableFault) -> GrantHalt {
    refused_before_writing(fault)
}

/// One open transaction on the grant keyspace.
pub(super) struct GrantLedger<'db> {
    writing: SingleWriterWriteTx<'db>,
    grants: &'db SingleWriterTxKeyspace,
    limits: OAuthGrantLimits,
}

impl<'db> GrantLedger<'db> {
    pub(super) const fn new(
        writing: SingleWriterWriteTx<'db>,
        grants: &'db SingleWriterTxKeyspace,
        limits: OAuthGrantLimits,
    ) -> Self {
        Self {
            writing,
            grants,
            limits,
        }
    }

    /// Commit everything this transaction wrote.
    pub(super) fn commit(self) -> Result<(), GrantHalt> {
        commit(self.writing)
    }

    fn get<Record: DeserializeOwned>(
        &self,
        table: GrantTable,
        id: &[u8],
    ) -> Result<Option<Record>, GrantHalt> {
        read_record(&self.writing, self.grants, &table.key(id)).map_err(unread)
    }

    fn put<Record: Serialize>(
        &mut self,
        table: GrantTable,
        id: &[u8],
        record: &Record,
    ) -> Result<(), GrantHalt> {
        let stored = written_record(record).map_err(unread)?;
        self.writing.insert(self.grants, table.key(id), stored);
        Ok(())
    }

    fn remove(&mut self, table: GrantTable, id: &[u8]) {
        self.writing.remove(self.grants, table.key(id));
    }

    /// Every record of `table`, by its identifier.
    fn entries<Record: DeserializeOwned>(
        &self,
        table: GrantTable,
    ) -> Result<Vec<(Vec<u8>, Record)>, GrantHalt> {
        self.writing
            .prefix(self.grants, [table.mark()])
            .map(|held| {
                let (key, stored) = held.into_inner()?;
                let id = key.get(1..).unwrap_or_default().to_vec();
                read_stored(&stored).map(|record| (id, record))
            })
            .collect::<Result<Vec<_>, SideTableFault>>()
            .map_err(unread)
    }

    /// Whether `table` holds a live record under `id`.
    fn is_held<Record: DeserializeOwned + ExpiringRecord>(
        &self,
        table: GrantTable,
        id: &[u8],
        now_unix_s: u64,
    ) -> Result<bool, GrantHalt> {
        Ok(self
            .get::<Record>(table, id)?
            .is_some_and(|held| held.is_live(now_unix_s)))
    }

    /// The live record `table` holds under `id`.
    fn live<Record: DeserializeOwned + ExpiringRecord>(
        &self,
        table: GrantTable,
        id: &[u8],
        now_unix_s: u64,
    ) -> Result<Record, GrantHalt> {
        self.get::<Record>(table, id)?
            .filter(|held| held.is_live(now_unix_s))
            .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))
    }

    /// Delete the expired records of `table`, answering their identifiers.
    fn evict<Record: DeserializeOwned + ExpiringRecord>(
        &mut self,
        table: GrantTable,
        now_unix_s: u64,
    ) -> Result<Vec<Vec<u8>>, GrantHalt> {
        let expired: Vec<Vec<u8>> = self
            .entries::<Record>(table)?
            .into_iter()
            .filter(|(_, held)| !held.is_live(now_unix_s))
            .map(|(id, _)| id)
            .collect();
        for id in &expired {
            self.remove(table, id);
        }
        Ok(expired)
    }

    /// Make room in `table` for `record` under the new identifier `id`, and keep it there.
    ///
    /// A record that is expired already is refused: a single-use value kept that way would not
    /// be remembered at all, and could be used again.
    fn keep_new<Record: Serialize + DeserializeOwned + ExpiringRecord>(
        &mut self,
        table: GrantTable,
        id: &[u8],
        record: &Record,
        most: NonZeroU32,
        now_unix_s: u64,
    ) -> Result<Vec<Vec<u8>>, GrantHalt> {
        if !record.is_live(now_unix_s) {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        let evicted = self.evict::<Record>(table, now_unix_s)?;
        if self.is_held::<Record>(table, id, now_unix_s)? {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        let live = self.entries::<Record>(table)?.len();
        room_beside(live, most).map_err(refused)?;
        self.put(table, id, record)?;
        Ok(evicted)
    }

    /// How many live, unused records of `client_id` `table` holds.
    fn active_in<Record: DeserializeOwned + ClientRecord>(
        &self,
        table: GrantTable,
        client_id: &str,
        now_unix_s: u64,
    ) -> Result<usize, GrantHalt> {
        Ok(self
            .entries::<Record>(table)?
            .iter()
            .filter(|(_, held)| held.is_live(now_unix_s) && held.active_client() == Some(client_id))
            .count())
    }

    /// Refuse `client_id` one more record when it holds as many unused ones as it may.
    fn client_room(&self, client_id: &str, now_unix_s: u64) -> Result<(), GrantHalt> {
        let active = [
            self.active_in::<HeldPar>(GrantTable::Par, client_id, now_unix_s)?,
            self.active_in::<HeldAuthCode>(GrantTable::AuthCode, client_id, now_unix_s)?,
            self.active_in::<HeldDeviceFlow>(GrantTable::DeviceFlow, client_id, now_unix_s)?,
        ]
        .into_iter()
        .try_fold(0_usize, usize::checked_add)
        .ok_or_else(|| refused(OAuthGrantStoreRefusal::QuotaExceeded))?;
        room_beside(active, self.limits.max_active_per_client).map_err(refused)
    }

    pub(super) fn stage_par(&mut self, stage: &StageParOnce) -> Result<(), GrantHalt> {
        let now = stage.evaluated_at_unix_s;
        let id = stage.entry.request_uri.as_bytes();
        // A reference that was staged before is reported as used, whatever the client holds.
        if !self.is_held::<HeldPar>(GrantTable::Par, id, now)? {
            self.client_room(&stage.entry.client_id, now)?;
        }
        let held = HeldPar {
            entry: stage.entry.clone(),
            standing: ParStanding::Staged,
        };
        self.keep_new(
            GrantTable::Par,
            id,
            &held,
            self.limits.max_par_requests,
            now,
        )
        .map(drop)
    }

    pub(super) fn consume_par(
        &mut self,
        consume: &ConsumeParOnce,
    ) -> Result<StoredParRequest, GrantHalt> {
        let id = consume.request_uri.as_bytes();
        let mut held: HeldPar = self.live(GrantTable::Par, id, consume.evaluated_at_unix_s)?;
        if held.entry.client_id != consume.client_id {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        if held.standing == ParStanding::Consumed {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        held.standing = ParStanding::Consumed;
        self.put(GrantTable::Par, id, &held)?;
        Ok(held.entry)
    }

    pub(super) fn issue_auth_code(&mut self, issue: &IssueAuthCodeOnce) -> Result<(), GrantHalt> {
        let now = issue.evaluated_at_unix_s;
        let id = issue.grant.code_hash_b64.as_bytes();
        if !self.is_held::<HeldAuthCode>(GrantTable::AuthCode, id, now)? {
            self.client_room(&issue.grant.client_id, now)?;
        }
        let held = HeldAuthCode {
            grant: issue.grant.clone(),
            consumed_by: None,
        };
        self.keep_new(
            GrantTable::AuthCode,
            id,
            &held,
            self.limits.max_auth_codes,
            now,
        )
        .map(drop)
    }

    /// Redeem a code. The redemption that used the code up is answered with the same grant.
    pub(super) fn redeem_auth_code(
        &mut self,
        redeem: &RedeemAuthCodeOnce,
    ) -> Result<StoredAuthCodeGrant, GrantHalt> {
        let id = redeem.code_hash_b64.as_bytes();
        let mut held: HeldAuthCode =
            self.live(GrantTable::AuthCode, id, redeem.evaluated_at_unix_s)?;
        if held.grant.client_id != redeem.client_id
            || held.grant.redirect_uri != redeem.redirect_uri
        {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        open_challenge(&redeem.pkce_code_verifier, &held.grant.pkce_s256_challenge)
            .map_err(refused)?;
        redeem_as(&mut held.consumed_by, &redeem.redemption_id).map_err(refused)?;
        self.put(GrantTable::AuthCode, id, &held)?;
        Ok(held.grant)
    }

    pub(super) fn burn_challenge(&mut self, burn: &BurnChallengeOnce) -> Result<(), GrantHalt> {
        self.keep_new(
            GrantTable::Challenge,
            burn.challenge_hash_b64.as_bytes(),
            &SpentNonce {
                expires_at_unix_s: burn.expires_at_unix_s,
            },
            self.limits.max_consumed_challenges,
            burn.evaluated_at_unix_s,
        )
        .map(drop)
    }

    pub(super) fn burn_dpop_jti(&mut self, burn: &BurnDpopJtiOnce) -> Result<(), GrantHalt> {
        let id = written_record(&(&burn.jkt, &burn.jti)).map_err(unread)?;
        self.keep_new(
            GrantTable::DpopJti,
            &id,
            &SpentNonce {
                expires_at_unix_s: burn.expires_at_unix_s,
            },
            self.limits.max_dpop_jtis,
            burn.evaluated_at_unix_s,
        )
        .map(drop)
    }

    /// The digest of the live device authorization the end user knows as `user_code`.
    fn live_device_code(
        &self,
        user_code: &str,
        now_unix_s: u64,
    ) -> Result<Option<String>, GrantHalt> {
        let Some(device_code) = self.get::<String>(GrantTable::UserCode, user_code.as_bytes())?
        else {
            return Ok(None);
        };
        Ok(self
            .is_held::<HeldDeviceFlow>(GrantTable::DeviceFlow, device_code.as_bytes(), now_unix_s)?
            .then_some(device_code))
    }

    pub(super) fn stage_device_flow(&mut self, stage: &StageDeviceFlow) -> Result<(), GrantHalt> {
        let now = stage.evaluated_at_unix_s;
        let flow = &stage.flow;
        if self.live_device_code(&flow.user_code, now)?.is_some() {
            return Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed));
        }
        let device_code = flow.device_code_hash_b64.as_bytes();
        if !self.is_held::<HeldDeviceFlow>(GrantTable::DeviceFlow, device_code, now)? {
            self.client_room(&flow.client_id, now)?;
        }
        let held = HeldDeviceFlow {
            flow: flow.clone(),
            consumed_by: None,
        };
        self.keep_new(
            GrantTable::DeviceFlow,
            device_code,
            &held,
            self.limits.max_device_flows,
            now,
        )?;
        self.forget_evicted_user_codes()?;
        self.put(
            GrantTable::UserCode,
            flow.user_code.as_bytes(),
            &flow.device_code_hash_b64,
        )
    }

    /// Forget every user code whose device authorization is gone, or now has another code.
    fn forget_evicted_user_codes(&mut self) -> Result<(), GrantHalt> {
        let stale: BTreeSet<Vec<u8>> = self
            .entries::<String>(GrantTable::UserCode)?
            .into_iter()
            .map(|(user_code, device_code)| {
                self.get::<HeldDeviceFlow>(GrantTable::DeviceFlow, device_code.as_bytes())
                    .map(|held| {
                        let current = held.is_some_and(|held| {
                            held.flow.user_code.as_bytes() == user_code.as_slice()
                        });
                        (!current).then_some(user_code)
                    })
            })
            .filter_map(Result::transpose)
            .collect::<Result<_, GrantHalt>>()?;
        for user_code in &stale {
            self.remove(GrantTable::UserCode, user_code);
        }
        Ok(())
    }

    /// Record the end user's `answer` to the device authorization of `user_code`.
    ///
    /// The first answer stands: giving it again changes nothing, and another is refused.
    fn answer_device_flow(
        &mut self,
        user_code: &str,
        answer: DeviceFlowStanding,
        now_unix_s: u64,
    ) -> Result<(), GrantHalt> {
        let device_code = self
            .get::<String>(GrantTable::UserCode, user_code.as_bytes())?
            .ok_or(refused(OAuthGrantStoreRefusal::NotFoundOrExpired))?;
        let mut held: HeldDeviceFlow =
            self.live(GrantTable::DeviceFlow, device_code.as_bytes(), now_unix_s)?;
        if matches!(held.flow.standing, DeviceFlowStanding::Pending { .. }) {
            held.flow.standing = answer;
            self.put(GrantTable::DeviceFlow, device_code.as_bytes(), &held)
        } else if held.flow.standing == answer {
            Ok(())
        } else {
            Err(refused(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed))
        }
    }

    pub(super) fn approve_device_flow(
        &mut self,
        approve: &ApproveDeviceFlow,
    ) -> Result<(), GrantHalt> {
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
    }

    pub(super) fn deny_device_flow(&mut self, deny: &DenyDeviceFlow) -> Result<(), GrantHalt> {
        self.answer_device_flow(
            &deny.user_code,
            DeviceFlowStanding::Denied,
            deny.evaluated_at_unix_s,
        )
    }

    /// Answer a device's poll. The time of a poll that finds the authorization pending is the
    /// one thing a refusal records, because the device's next poll is measured from it.
    pub(super) fn poll_device_flow(
        &mut self,
        poll: &PollDeviceFlow,
    ) -> Result<PollVerdict, GrantHalt> {
        let now = poll.evaluated_at_unix_s;
        let id = poll.device_code_hash_b64.as_bytes();
        let mut held: HeldDeviceFlow = self.live(GrantTable::DeviceFlow, id, now)?;
        if held.flow.client_id != poll.client_id {
            return Err(refused(OAuthGrantStoreRefusal::BindingMismatch));
        }
        let interval = u64::from(held.flow.poll_interval_secs);
        match &mut held.flow.standing {
            DeviceFlowStanding::Pending {
                last_polled_at_unix_s,
            } => {
                if last_polled_at_unix_s.is_some_and(|last| is_too_soon(last, now, interval)) {
                    return Err(refused(OAuthGrantStoreRefusal::SlowDown));
                }
                *last_polled_at_unix_s = Some(now);
                self.put(GrantTable::DeviceFlow, id, &held)?;
                Ok(PollVerdict::StillPending)
            }
            DeviceFlowStanding::Denied => Err(refused(OAuthGrantStoreRefusal::AccessDenied)),
            DeviceFlowStanding::Approved { .. } => {
                redeem_as(&mut held.consumed_by, &poll.redemption_id).map_err(refused)?;
                self.put(GrantTable::DeviceFlow, id, &held)?;
                Ok(PollVerdict::Taken(Box::new(held.flow)))
            }
        }
    }

    /// Remember a presentation, in place of an earlier record of the same one.
    pub(super) fn put_vlei_presentation(
        &mut self,
        put: &PutVleiPresentation,
    ) -> Result<(), GrantHalt> {
        let now = put.evaluated_at_unix_s;
        let presentation = &put.presentation;
        if !presentation.is_live(now) {
            return Err(refused(OAuthGrantStoreRefusal::NotFoundOrExpired));
        }
        self.evict::<StoredVleiPresentation>(GrantTable::Vlei, now)?;
        let id = presentation.presentation_said.to_qb64();
        if self
            .get::<StoredVleiPresentation>(GrantTable::Vlei, id.as_bytes())?
            .is_none()
        {
            let held = self
                .entries::<StoredVleiPresentation>(GrantTable::Vlei)?
                .len();
            room_beside(held, self.limits.max_vlei_presentations).map_err(refused)?;
        }
        self.put(GrantTable::Vlei, id.as_bytes(), presentation)
    }

    /// Delete every expired record of every table, answering how many.
    pub(super) fn evict_expired(
        &mut self,
        evict: EvictExpiredOAuthGrants,
    ) -> Result<u64, GrantHalt> {
        let now = evict.evaluated_at_unix_s;
        let gone = [
            self.evict::<HeldPar>(GrantTable::Par, now)?.len(),
            self.evict::<HeldAuthCode>(GrantTable::AuthCode, now)?.len(),
            self.evict::<SpentNonce>(GrantTable::Challenge, now)?.len(),
            self.evict::<SpentNonce>(GrantTable::DpopJti, now)?.len(),
            self.evict::<HeldDeviceFlow>(GrantTable::DeviceFlow, now)?
                .len(),
            self.evict::<StoredVleiPresentation>(GrantTable::Vlei, now)?
                .len(),
        ]
        .into_iter()
        .try_fold(0_u64, |sum, evicted| {
            u64::try_from(evicted)
                .ok()
                .and_then(|evicted| sum.checked_add(evicted))
        })
        .ok_or_else(|| unread(SideTableFault::CountOverflow))?;
        self.forget_evicted_user_codes()?;
        Ok(gone)
    }
}

/// Every live vLEI presentation `source` holds in `grants`.
pub(super) fn read_vlei_presentations(
    source: &impl Readable,
    grants: &SingleWriterTxKeyspace,
    now_unix_s: u64,
) -> Result<Vec<StoredVleiPresentation>, SideTableFault> {
    source
        .prefix(grants, [GrantTable::Vlei.mark()])
        .map(|held| {
            let stored = held.value()?;
            read_stored::<StoredVleiPresentation>(&stored)
        })
        .filter(|presentation| {
            presentation
                .as_ref()
                .map_or(true, |presentation| presentation.is_live(now_unix_s))
        })
        .collect()
}

/// The live vLEI presentation `source` holds in `grants` under the SAID `said_qb64`.
pub(super) fn read_vlei_presentation(
    source: &impl Readable,
    grants: &SingleWriterTxKeyspace,
    said_qb64: &str,
    now_unix_s: u64,
) -> Result<Option<StoredVleiPresentation>, SideTableFault> {
    Ok(read_record::<StoredVleiPresentation>(
        source,
        grants,
        &GrantTable::Vlei.key(said_qb64.as_bytes()),
    )?
    .filter(|presentation| presentation.is_live(now_unix_s)))
}

/// How a poll of a device authorization settled.
pub(super) enum PollVerdict {
    /// The authorization is still pending, and the time of the poll was recorded.
    StillPending,
    /// The approved authorization was taken by the poll's redemption.
    Taken(Box<StoredDeviceFlowState>),
}
