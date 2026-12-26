//! The in-memory grant store backend: one actor owns the records, and the store asks it.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Actions, BehaviorActed, InterpreterRequests, OwnedItem};
use bombay::{Answer, CallReply, EndpointRef};
use selo_bombay::{
    DeviceFlowStanding, StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest,
    StoredVleiPresentation,
};
use selo_core::{CommandSaid, EventSaid};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, IssueAuthCodeOnce, ListActiveVleiPresentations, OAuthGrantLimits,
    OAuthGrantStoreRefusal, PollDeviceFlow, PutVleiPresentation, ReadVleiPresentationBySaid,
    RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce,
};
use crate::in_memory_table::{TableVerdict, settle_on_table};
use crate::store_fault::StoreFault;

/// Fewest characters of a PKCE code verifier (RFC 7636, section 4.1).
const MIN_VERIFIER_CHARS: usize = 43;

/// Most characters of a PKCE code verifier (RFC 7636, section 4.1).
const MAX_VERIFIER_CHARS: usize = 128;

/// A record that is live until a time the store is told.
trait ExpiringRecord {
    fn expires_at_unix_s(&self) -> u64;

    fn is_live(&self, now_unix_s: u64) -> bool {
        self.expires_at_unix_s() > now_unix_s
    }
}

/// A record that counts toward what one client may hold, until it is used up.
trait ClientRecord: ExpiringRecord {
    /// Client the record was made for, or `None` once the record is used up.
    fn active_client(&self) -> Option<&str>;
}

/// Whether a pushed authorization request was taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParStanding {
    Staged,
    Consumed,
}

#[derive(Debug)]
struct HeldPar {
    entry: StoredParRequest,
    standing: ParStanding,
}

#[derive(Debug)]
struct HeldAuthCode {
    grant: StoredAuthCodeGrant,
    consumed_by: Option<CommandSaid>,
}

#[derive(Debug)]
struct HeldDeviceFlow {
    flow: StoredDeviceFlowState,
    consumed_by: Option<CommandSaid>,
}

/// A single-use value that was used, remembered until it could not be accepted anyway.
#[derive(Debug)]
struct SpentNonce {
    expires_at_unix_s: u64,
}

/// A `DPoP` proof, named by its identifier under the key that signed it.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DpopProofId {
    jkt: String,
    jti: String,
}

impl ExpiringRecord for HeldPar {
    fn expires_at_unix_s(&self) -> u64 {
        self.entry.expires_at_unix_s
    }
}

impl ExpiringRecord for HeldAuthCode {
    fn expires_at_unix_s(&self) -> u64 {
        self.grant.expires_at_unix_s
    }
}

impl ExpiringRecord for HeldDeviceFlow {
    fn expires_at_unix_s(&self) -> u64 {
        self.flow.expires_at_unix_s
    }
}

impl ExpiringRecord for SpentNonce {
    fn expires_at_unix_s(&self) -> u64 {
        self.expires_at_unix_s
    }
}

impl ExpiringRecord for StoredVleiPresentation {
    fn expires_at_unix_s(&self) -> u64 {
        self.expires_at_unix_s
    }
}

impl ClientRecord for HeldPar {
    fn active_client(&self) -> Option<&str> {
        (self.standing == ParStanding::Staged).then_some(self.entry.client_id.as_str())
    }
}

impl ClientRecord for HeldAuthCode {
    fn active_client(&self) -> Option<&str> {
        self.consumed_by
            .is_none()
            .then_some(self.grant.client_id.as_str())
    }
}

impl ClientRecord for HeldDeviceFlow {
    fn active_client(&self) -> Option<&str> {
        self.consumed_by
            .is_none()
            .then_some(self.flow.client_id.as_str())
    }
}

/// Delete the expired records of `table`, yielding once for each.
fn evicted<Id: Ord, Kept: ExpiringRecord>(
    table: &mut BTreeMap<Id, Kept>,
    now_unix_s: u64,
) -> impl Iterator<Item = ()> {
    table
        .extract_if(.., move |_, kept| !kept.is_live(now_unix_s))
        .map(drop)
}

/// Yield once for each live, unused record of `client_id` in `table`.
fn active_of<Id, Kept: ClientRecord>(
    table: &BTreeMap<Id, Kept>,
    client_id: &str,
    now_unix_s: u64,
) -> impl Iterator<Item = ()> {
    table
        .values()
        .filter(move |kept| kept.is_live(now_unix_s) && kept.active_client() == Some(client_id))
        .map(drop)
}

/// Refuse one more record beside the `held` ones when only `most` are allowed.
fn room_beside(held: usize, most: NonZeroU32) -> Result<(), OAuthGrantStoreRefusal> {
    if u32::try_from(held).is_ok_and(|held| held < most.get()) {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::QuotaExceeded)
    }
}

/// Make room in `table` for `record` under the new identifier `id`, and keep it there.
///
/// A record that is expired already is refused: a single-use value kept that way would not be
/// remembered at all, and could be used again.
fn keep_new<Id: Ord, Kept: ExpiringRecord>(
    table: &mut BTreeMap<Id, Kept>,
    id: Id,
    record: Kept,
    most: NonZeroU32,
    now_unix_s: u64,
) -> Result<(), OAuthGrantStoreRefusal> {
    if !record.is_live(now_unix_s) {
        return Err(OAuthGrantStoreRefusal::NotFoundOrExpired);
    }
    evicted(table, now_unix_s).for_each(drop);
    if table.contains_key(&id) {
        return Err(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed);
    }
    room_beside(table.len(), most)?;
    table.insert(id, record);
    Ok(())
}

/// Let `redemption_id` use up a grant that `consumed_by` records the use of.
///
/// The redemption that used the grant up may ask again; any other is refused.
fn redeem_as(
    consumed_by: &mut Option<CommandSaid>,
    redemption_id: &CommandSaid,
) -> Result<(), OAuthGrantStoreRefusal> {
    if consumed_by.get_or_insert_with(|| redemption_id.clone()) == redemption_id {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::AlreadyRedeemed)
    }
}

/// Whether `verifier` is a code verifier RFC 7636, section 4.1, allows.
fn is_well_formed_verifier(verifier: &str) -> bool {
    (MIN_VERIFIER_CHARS..=MAX_VERIFIER_CHARS).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// Check that `verifier` opens the PKCE `S256` `challenge` (RFC 7636, section 4.6).
fn open_challenge(verifier: &str, challenge: &str) -> Result<(), OAuthGrantStoreRefusal> {
    let opened = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if is_well_formed_verifier(verifier)
        && bool::from(opened.as_bytes().ct_eq(challenge.as_bytes()))
    {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::PkceVerificationFailed)
    }
}

/// One hub's grant records, held in the memory of the actor that runs this table.
#[derive(Debug)]
pub struct InMemoryOAuthGrantTable {
    limits: OAuthGrantLimits,
    par_requests: BTreeMap<String, HeldPar>,
    auth_codes: BTreeMap<String, HeldAuthCode>,
    challenges: BTreeMap<String, SpentNonce>,
    dpop_proofs: BTreeMap<DpopProofId, SpentNonce>,
    /// Device authorizations, by device code digest.
    device_flows: BTreeMap<String, HeldDeviceFlow>,
    /// Device code digest of each device authorization, by user code.
    device_codes: BTreeMap<String, String>,
    vlei_presentations: BTreeMap<EventSaid, StoredVleiPresentation>,
}

impl InMemoryOAuthGrantTable {
    /// A table with no records, which will hold what `limits` allows.
    #[must_use]
    pub const fn new(limits: OAuthGrantLimits) -> Self {
        Self {
            limits,
            par_requests: BTreeMap::new(),
            auth_codes: BTreeMap::new(),
            challenges: BTreeMap::new(),
            dpop_proofs: BTreeMap::new(),
            device_flows: BTreeMap::new(),
            device_codes: BTreeMap::new(),
            vlei_presentations: BTreeMap::new(),
        }
    }

    /// How many live records the table holds.
    #[must_use]
    pub const fn limits(&self) -> OAuthGrantLimits {
        self.limits
    }

    /// Refuse `client_id` one more record when it holds as many unused ones as it may.
    fn client_room(&self, client_id: &str, now_unix_s: u64) -> Result<(), OAuthGrantStoreRefusal> {
        let active = active_of(&self.par_requests, client_id, now_unix_s)
            .chain(active_of(&self.auth_codes, client_id, now_unix_s))
            .chain(active_of(&self.device_flows, client_id, now_unix_s))
            .count();
        room_beside(active, self.limits.max_active_per_client)
    }

    fn stage_par(&mut self, stage: StageParOnce) -> TableVerdict<StageParOnce> {
        let StageParOnce {
            entry,
            evaluated_at_unix_s: now,
        } = stage;
        // A reference that was staged before is reported as used, whatever the client holds.
        if !is_held(&self.par_requests, &entry.request_uri, now) {
            self.client_room(&entry.client_id, now)?;
        }
        keep_new(
            &mut self.par_requests,
            entry.request_uri.clone(),
            HeldPar {
                entry,
                standing: ParStanding::Staged,
            },
            self.limits.max_par_requests,
            now,
        )
    }

    fn consume_par(&mut self, consume: &ConsumeParOnce) -> TableVerdict<ConsumeParOnce> {
        let held = live_mut(
            &mut self.par_requests,
            &consume.request_uri,
            consume.evaluated_at_unix_s,
        )?;
        if held.entry.client_id != consume.client_id {
            return Err(OAuthGrantStoreRefusal::BindingMismatch);
        }
        if held.standing == ParStanding::Consumed {
            return Err(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed);
        }
        held.standing = ParStanding::Consumed;
        Ok(held.entry.clone())
    }

    fn issue_auth_code(&mut self, issue: IssueAuthCodeOnce) -> TableVerdict<IssueAuthCodeOnce> {
        let IssueAuthCodeOnce {
            grant,
            evaluated_at_unix_s: now,
        } = issue;
        if !is_held(&self.auth_codes, &grant.code_hash_b64, now) {
            self.client_room(&grant.client_id, now)?;
        }
        keep_new(
            &mut self.auth_codes,
            grant.code_hash_b64.clone(),
            HeldAuthCode {
                grant,
                consumed_by: None,
            },
            self.limits.max_auth_codes,
            now,
        )
    }

    fn redeem_auth_code(
        &mut self,
        redeem: &RedeemAuthCodeOnce,
    ) -> TableVerdict<RedeemAuthCodeOnce> {
        let held = live_mut(
            &mut self.auth_codes,
            &redeem.code_hash_b64,
            redeem.evaluated_at_unix_s,
        )?;
        if held.grant.client_id != redeem.client_id
            || held.grant.redirect_uri != redeem.redirect_uri
        {
            return Err(OAuthGrantStoreRefusal::BindingMismatch);
        }
        open_challenge(&redeem.pkce_code_verifier, &held.grant.pkce_s256_challenge)?;
        redeem_as(&mut held.consumed_by, &redeem.redemption_id)?;
        Ok(held.grant.clone())
    }

    fn burn_challenge(&mut self, burn: BurnChallengeOnce) -> TableVerdict<BurnChallengeOnce> {
        keep_new(
            &mut self.challenges,
            burn.challenge_hash_b64,
            SpentNonce {
                expires_at_unix_s: burn.expires_at_unix_s,
            },
            self.limits.max_consumed_challenges,
            burn.evaluated_at_unix_s,
        )
    }

    fn burn_dpop_jti(&mut self, burn: BurnDpopJtiOnce) -> TableVerdict<BurnDpopJtiOnce> {
        keep_new(
            &mut self.dpop_proofs,
            DpopProofId {
                jkt: burn.jkt,
                jti: burn.jti,
            },
            SpentNonce {
                expires_at_unix_s: burn.expires_at_unix_s,
            },
            self.limits.max_dpop_jtis,
            burn.evaluated_at_unix_s,
        )
    }

    /// The digest of the live device authorization the end user knows as `user_code`.
    fn live_device_code(&self, user_code: &str, now_unix_s: u64) -> Option<&String> {
        self.device_codes
            .get(user_code)
            .filter(|device_code| is_held(&self.device_flows, device_code, now_unix_s))
    }

    fn stage_device_flow(&mut self, stage: StageDeviceFlow) -> TableVerdict<StageDeviceFlow> {
        let StageDeviceFlow {
            flow,
            evaluated_at_unix_s: now,
        } = stage;
        if self.live_device_code(&flow.user_code, now).is_some() {
            return Err(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed);
        }
        if !is_held(&self.device_flows, &flow.device_code_hash_b64, now) {
            self.client_room(&flow.client_id, now)?;
        }
        let device_code = flow.device_code_hash_b64.clone();
        let user_code = flow.user_code.clone();
        keep_new(
            &mut self.device_flows,
            device_code.clone(),
            HeldDeviceFlow {
                flow,
                consumed_by: None,
            },
            self.limits.max_device_flows,
            now,
        )?;
        self.forget_evicted_user_codes();
        self.device_codes.insert(user_code, device_code);
        Ok(())
    }

    fn forget_evicted_user_codes(&mut self) {
        let device_flows = &self.device_flows;
        self.device_codes.retain(|user_code, device_code| {
            device_flows
                .get(device_code)
                .is_some_and(|held| held.flow.user_code == *user_code)
        });
    }

    /// Record the end user's `answer` to the device authorization of `user_code`.
    ///
    /// The first answer stands: giving it again changes nothing, and another is refused.
    fn answer_device_flow(
        &mut self,
        user_code: &str,
        answer: DeviceFlowStanding,
        now_unix_s: u64,
    ) -> Result<(), OAuthGrantStoreRefusal> {
        let device_code = self
            .device_codes
            .get(user_code)
            .ok_or(OAuthGrantStoreRefusal::NotFoundOrExpired)?;
        let flow = &mut live_mut(&mut self.device_flows, device_code, now_unix_s)?.flow;
        if matches!(flow.standing, DeviceFlowStanding::Pending { .. }) {
            flow.standing = answer;
            Ok(())
        } else if flow.standing == answer {
            Ok(())
        } else {
            Err(OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed)
        }
    }

    fn approve_device_flow(
        &mut self,
        approve: ApproveDeviceFlow,
    ) -> TableVerdict<ApproveDeviceFlow> {
        self.answer_device_flow(
            &approve.user_code,
            DeviceFlowStanding::Approved {
                subject: approve.subject,
                key_state_said: approve.key_state_said,
                rar_caveat_json: approve.rar_caveat_json,
                authority_chain_saids: approve.authority_chain_saids,
            },
            approve.evaluated_at_unix_s,
        )
    }

    fn deny_device_flow(&mut self, deny: &DenyDeviceFlow) -> TableVerdict<DenyDeviceFlow> {
        self.answer_device_flow(
            &deny.user_code,
            DeviceFlowStanding::Denied,
            deny.evaluated_at_unix_s,
        )
    }

    /// Answer a device's poll. The time of a poll that finds the authorization pending is the
    /// one thing a refusal records, because the device's next poll is measured from it.
    fn poll_device_flow(&mut self, poll: &PollDeviceFlow) -> TableVerdict<PollDeviceFlow> {
        let now = poll.evaluated_at_unix_s;
        let HeldDeviceFlow { flow, consumed_by } =
            live_mut(&mut self.device_flows, &poll.device_code_hash_b64, now)?;
        if flow.client_id != poll.client_id {
            return Err(OAuthGrantStoreRefusal::BindingMismatch);
        }
        match &mut flow.standing {
            DeviceFlowStanding::Pending {
                last_polled_at_unix_s,
            } => {
                let interval = u64::from(flow.poll_interval_secs);
                if last_polled_at_unix_s.is_some_and(|last| is_too_soon(last, now, interval)) {
                    return Err(OAuthGrantStoreRefusal::SlowDown);
                }
                *last_polled_at_unix_s = Some(now);
                Err(OAuthGrantStoreRefusal::AuthorizationPending)
            }
            DeviceFlowStanding::Denied => Err(OAuthGrantStoreRefusal::AccessDenied),
            DeviceFlowStanding::Approved { .. } => {
                redeem_as(consumed_by, &poll.redemption_id)?;
                Ok(flow.clone())
            }
        }
    }

    /// Remember a presentation, in place of an earlier record of the same one.
    fn put_vlei_presentation(
        &mut self,
        put: PutVleiPresentation,
    ) -> TableVerdict<PutVleiPresentation> {
        let PutVleiPresentation {
            presentation,
            evaluated_at_unix_s: now,
        } = put;
        if !presentation.is_live(now) {
            return Err(OAuthGrantStoreRefusal::NotFoundOrExpired);
        }
        evicted(&mut self.vlei_presentations, now).for_each(drop);
        if !self
            .vlei_presentations
            .contains_key(&presentation.presentation_said)
        {
            room_beside(
                self.vlei_presentations.len(),
                self.limits.max_vlei_presentations,
            )?;
        }
        self.vlei_presentations
            .insert(presentation.presentation_said.clone(), presentation);
        Ok(())
    }

    fn read_vlei_presentation(
        &self,
        read: &ReadVleiPresentationBySaid,
    ) -> Option<StoredVleiPresentation> {
        self.vlei_presentations
            .get(&read.presentation_said)
            .filter(|presentation| presentation.is_live(read.evaluated_at_unix_s))
            .cloned()
    }

    fn list_vlei_presentations(
        &self,
        list: &ListActiveVleiPresentations,
    ) -> Vec<StoredVleiPresentation> {
        self.vlei_presentations
            .values()
            .filter(|presentation| {
                presentation.holder_aid == list.holder_aid
                    && presentation.is_live(list.evaluated_at_unix_s)
            })
            .cloned()
            .collect()
    }

    fn evict_expired(
        &mut self,
        evict: EvictExpiredOAuthGrants,
    ) -> TableVerdict<EvictExpiredOAuthGrants> {
        let now = evict.evaluated_at_unix_s;
        let gone = evicted(&mut self.par_requests, now)
            .chain(evicted(&mut self.auth_codes, now))
            .chain(evicted(&mut self.challenges, now))
            .chain(evicted(&mut self.dpop_proofs, now))
            .chain(evicted(&mut self.device_flows, now))
            .chain(evicted(&mut self.vlei_presentations, now))
            .count();
        self.forget_evicted_user_codes();
        u64::try_from(gone).map_err(|uncounted| StoreFault::new(uncounted).into())
    }
}

/// Whether `table` holds a live record under `id`.
fn is_held<Kept: ExpiringRecord>(
    table: &BTreeMap<String, Kept>,
    id: &str,
    now_unix_s: u64,
) -> bool {
    table.get(id).is_some_and(|kept| kept.is_live(now_unix_s))
}

/// The live record `table` holds under `id`.
fn live_mut<'table, Kept: ExpiringRecord>(
    table: &'table mut BTreeMap<String, Kept>,
    id: &str,
    now_unix_s: u64,
) -> Result<&'table mut Kept, OAuthGrantStoreRefusal> {
    table
        .get_mut(id)
        .filter(|kept| kept.is_live(now_unix_s))
        .ok_or(OAuthGrantStoreRefusal::NotFoundOrExpired)
}

/// Whether a poll at `now` comes less than `interval` after the one at `last`. A clock that
/// went back measures no interval, so the device is told to wait.
fn is_too_soon(last_unix_s: u64, now_unix_s: u64, interval_secs: u64) -> bool {
    now_unix_s
        .checked_sub(last_unix_s)
        .is_none_or(|elapsed| elapsed < interval_secs)
}

/// One operation asked of the table, and where its answer goes.
pub struct OAuthGrantTableAsk<Operation: OwnedItem> {
    /// The operation asked for.
    pub operation: Operation,
    /// Where the answer goes.
    pub reply: CallReply<TableVerdict<Operation>>,
}

impl<Operation> OAuthGrantTableAsk<Operation>
where
    Operation: OwnedItem<Accepted: 'static, Rejection = OAuthGrantStoreRefusal>,
{
    fn settle(self, apply: impl FnOnce(Operation) -> TableVerdict<Operation>) -> Answer {
        self.reply.respond(apply(self.operation))
    }
}

/// Every operation an [`InMemoryOAuthGrantTable`] is asked, boxed so that every call stays a
/// small message.
pub enum OAuthGrantTableCall {
    /// Hold a pushed authorization request.
    StagePar(Box<OAuthGrantTableAsk<StageParOnce>>),
    /// Take a pushed authorization request.
    ConsumePar(Box<OAuthGrantTableAsk<ConsumeParOnce>>),
    /// Hold an authorization code grant.
    IssueAuthCode(Box<OAuthGrantTableAsk<IssueAuthCodeOnce>>),
    /// Redeem an authorization code.
    RedeemAuthCode(Box<OAuthGrantTableAsk<RedeemAuthCodeOnce>>),
    /// Mark a challenge used.
    BurnChallenge(Box<OAuthGrantTableAsk<BurnChallengeOnce>>),
    /// Mark a `DPoP` proof identifier used.
    BurnDpopJti(Box<OAuthGrantTableAsk<BurnDpopJtiOnce>>),
    /// Hold a device authorization.
    StageDeviceFlow(Box<OAuthGrantTableAsk<StageDeviceFlow>>),
    /// Record an approved device authorization.
    ApproveDeviceFlow(Box<OAuthGrantTableAsk<ApproveDeviceFlow>>),
    /// Record a refused device authorization.
    DenyDeviceFlow(Box<OAuthGrantTableAsk<DenyDeviceFlow>>),
    /// Ask for the outcome of a device authorization.
    PollDeviceFlow(Box<OAuthGrantTableAsk<PollDeviceFlow>>),
    /// Remember a vLEI presentation.
    PutVleiPresentation(Box<OAuthGrantTableAsk<PutVleiPresentation>>),
    /// Read one vLEI presentation.
    ReadVleiPresentation(Box<OAuthGrantTableAsk<ReadVleiPresentationBySaid>>),
    /// Read a holder's vLEI presentations.
    ListVleiPresentations(Box<OAuthGrantTableAsk<ListActiveVleiPresentations>>),
    /// Delete the expired records.
    EvictExpired(Box<OAuthGrantTableAsk<EvictExpiredOAuthGrants>>),
}

#[bombay::actor(sends = InterpreterRequests<Answer>)]
impl InMemoryOAuthGrantTable {
    fn receive(&mut self, call: OAuthGrantTableCall) -> BehaviorActed<Self> {
        let answer = match call {
            OAuthGrantTableCall::StagePar(ask) => ask.settle(|stage| self.stage_par(stage)),
            OAuthGrantTableCall::ConsumePar(ask) => {
                ask.settle(|consume| self.consume_par(&consume))
            }
            OAuthGrantTableCall::IssueAuthCode(ask) => {
                ask.settle(|issue| self.issue_auth_code(issue))
            }
            OAuthGrantTableCall::RedeemAuthCode(ask) => {
                ask.settle(|redeem| self.redeem_auth_code(&redeem))
            }
            OAuthGrantTableCall::BurnChallenge(ask) => ask.settle(|burn| self.burn_challenge(burn)),
            OAuthGrantTableCall::BurnDpopJti(ask) => ask.settle(|burn| self.burn_dpop_jti(burn)),
            OAuthGrantTableCall::StageDeviceFlow(ask) => {
                ask.settle(|stage| self.stage_device_flow(stage))
            }
            OAuthGrantTableCall::ApproveDeviceFlow(ask) => {
                ask.settle(|approve| self.approve_device_flow(approve))
            }
            OAuthGrantTableCall::DenyDeviceFlow(ask) => {
                ask.settle(|deny| self.deny_device_flow(&deny))
            }
            OAuthGrantTableCall::PollDeviceFlow(ask) => {
                ask.settle(|poll| self.poll_device_flow(&poll))
            }
            OAuthGrantTableCall::PutVleiPresentation(ask) => {
                ask.settle(|put| self.put_vlei_presentation(put))
            }
            OAuthGrantTableCall::ReadVleiPresentation(ask) => {
                ask.settle(|read| Ok(self.read_vlei_presentation(&read)))
            }
            OAuthGrantTableCall::ListVleiPresentations(ask) => {
                ask.settle(|list| Ok(self.list_vlei_presentations(&list)))
            }
            OAuthGrantTableCall::EvictExpired(ask) => ask.settle(|evict| self.evict_expired(evict)),
        };
        Ok(Actions::send(InterpreterRequests::one(answer)))
    }
}

/// The grant store whose records live in one actor's memory.
///
/// It keeps nothing across a restart: it is the reference the durable backends are held to.
#[derive(Clone, Debug)]
pub struct InMemoryOAuthGrantStore {
    table: EndpointRef<InMemoryOAuthGrantTable>,
}

impl InMemoryOAuthGrantStore {
    /// The store over the records the actor behind `table` owns.
    #[must_use]
    pub const fn new(table: EndpointRef<InMemoryOAuthGrantTable>) -> Self {
        Self { table }
    }
}

macro_rules! asked_of_the_table {
    ($($operation:ident => $call:ident),+ $(,)?) => {$(
        impl Service<$operation, StoreFault> for InMemoryOAuthGrantStore {
            type Runner = EndpointRef<InMemoryOAuthGrantTable>;

            fn prepare(&mut self) -> Self::Runner {
                self.table.clone()
            }

            async fn run(
                table: Self::Runner,
                operation: $operation,
            ) -> Outcome<$operation, StoreFault> {
                settle_on_table(table, operation, |operation, reply| {
                    OAuthGrantTableCall::$call(Box::new(OAuthGrantTableAsk { operation, reply }))
                })
                .await
            }
        }
    )+};
}

asked_of_the_table! {
    StageParOnce => StagePar,
    ConsumeParOnce => ConsumePar,
    IssueAuthCodeOnce => IssueAuthCode,
    RedeemAuthCodeOnce => RedeemAuthCode,
    BurnChallengeOnce => BurnChallenge,
    BurnDpopJtiOnce => BurnDpopJti,
    StageDeviceFlow => StageDeviceFlow,
    ApproveDeviceFlow => ApproveDeviceFlow,
    DenyDeviceFlow => DenyDeviceFlow,
    PollDeviceFlow => PollDeviceFlow,
    PutVleiPresentation => PutVleiPresentation,
    ReadVleiPresentationBySaid => ReadVleiPresentation,
    ListActiveVleiPresentations => ListVleiPresentations,
    EvictExpiredOAuthGrants => EvictExpired,
}
