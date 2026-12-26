//! Hub role actors serving short-lived authorization grants to gateways (`selo.oauth_grants`).
//!
//! [`OAuthGrantIngress`] takes a gateway's calls, [`OAuthGrantWorker`] runs them beside each
//! other, and [`OAuthGrantBackend`] turns each into one store operation stamped with the
//! hub's own clock. [`OAuthGrantSweepActor`] deletes expired records on a timer.

mod sweeper;
mod worker;

use std::collections::BTreeSet;
use std::convert::Infallible;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::ports::identity::CallContext;
use bombay::prelude::{ActorRef, Answer, ReplyHandle, StopOnShutdown};
use selo_bombay::{
    ApproveDeviceFlowRpcRequest, BurnChallengeRpcRequest, BurnDpopJtiRpcRequest,
    ConsumeParRpcRequest, DeviceFlowStanding, IssueAuthCodeRpcRequest, OAuthGrantRpcRefusal,
    PollDeviceFlowRpcRequest, PrincipalRole, PutVleiPresentationRpcRequest,
    RedeemAuthCodeRpcRequest, StageDeviceFlowRpcRequest, StageParRpcRequest, StoredAuthCodeGrant,
    StoredDeviceFlowState, StoredParRequest, StoredVleiPresentation, principal_role,
};
use selo_core::{ControllerAid, EventSaid, InfraNodeAid};

pub use self::sweeper::{
    OAuthGrantSweepActions, OAuthGrantSweepActor, OAuthGrantSweepCommand, OAuthGrantSweepCounters,
    PeriodicOAuthGrantSweeper,
};
pub use self::worker::{
    AuthCodeRedemptionAnswer, DeviceFlowPollAnswer, OAuthGrantCommand, OAuthGrantOperation,
    OAuthGrantOperationKind, OAuthGrantOutcome, OAuthGrantRecordAnswer, OAuthGrantSettlement,
    OAuthGrantTicket, OAuthGrantWorker, OAuthGrantWrite, ParConsumptionAnswer,
    VleiPresentationAnswer, VleiPresentationListAnswer,
};
use crate::backend_call::asked;
use crate::oauth_grant_store::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    IssueAuthCodeOnce, ListActiveVleiPresentations, OAuthGrantStore, OAuthGrantStoreRefusal,
    PollDeviceFlow, PutVleiPresentation, ReadVleiPresentationBySaid, RedeemAuthCodeOnce,
    StageDeviceFlow, StageParOnce,
};
use crate::store_fault::StoreFault;
use crate::witness_ingress::WitnessClock;

const MILLIS_PER_SECOND: u64 = 1_000;

/// Serves grant operations from one store, stamped with the hub's clock.
#[derive(Clone, Debug)]
pub struct OAuthGrantBackend<Store> {
    /// Holds the records.
    pub store: Store,
    /// The hub's clock, the only one that decides when a record expires.
    pub clock: WitnessClock,
}

impl<Store> OAuthGrantBackend<Store> {
    /// Serve from `store`, telling the time by `clock`.
    #[must_use]
    pub const fn new(store: Store, clock: WitnessClock) -> Self {
        Self { store, clock }
    }
}

/// The hub's time at which one operation is evaluated.
#[derive(Clone, Copy, Debug)]
struct GrantEvaluation {
    now_unix_s: u64,
}

impl GrantEvaluation {
    /// When a record made now and held for `ttl_secs` expires.
    fn expiry_after(self, ttl_secs: u32) -> Result<u64, OAuthGrantRpcRefusal> {
        self.now_unix_s
            .checked_add(u64::from(ttl_secs))
            .ok_or(OAuthGrantRpcRefusal::Unavailable)
    }

    fn stage_par(self, request: StageParRpcRequest) -> Result<StageParOnce, OAuthGrantRpcRefusal> {
        Ok(StageParOnce {
            entry: StoredParRequest {
                request_uri: request.request_uri,
                client_id: request.client_id,
                redirect_uri: request.redirect_uri,
                pkce_s256_challenge: request.pkce_s256_challenge,
                scope: request.scope,
                state: request.state,
                rar_authorization_details_json: request.rar_authorization_details_json,
                dpop_jkt: request.dpop_jkt,
                expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            },
            evaluated_at_unix_s: self.now_unix_s,
        })
    }

    fn issue_auth_code(
        self,
        request: IssueAuthCodeRpcRequest,
    ) -> Result<IssueAuthCodeOnce, OAuthGrantRpcRefusal> {
        Ok(IssueAuthCodeOnce {
            grant: StoredAuthCodeGrant {
                code_hash_b64: request.code_hash_b64,
                client_id: request.client_id,
                redirect_uri: request.redirect_uri,
                subject: request.subject,
                key_state_said: request.key_state_said,
                delegated_actor: request.delegated_actor,
                pkce_s256_challenge: request.pkce_s256_challenge,
                rar_caveat_json: request.rar_caveat_json,
                authority_chain_saids: request.authority_chain_saids,
                dpop_jkt: request.dpop_jkt,
                expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            },
            evaluated_at_unix_s: self.now_unix_s,
        })
    }

    fn burn_challenge(
        self,
        request: BurnChallengeRpcRequest,
    ) -> Result<BurnChallengeOnce, OAuthGrantRpcRefusal> {
        Ok(BurnChallengeOnce {
            challenge_hash_b64: request.challenge_hash_b64,
            expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            evaluated_at_unix_s: self.now_unix_s,
        })
    }

    fn burn_dpop_jti(
        self,
        request: BurnDpopJtiRpcRequest,
    ) -> Result<BurnDpopJtiOnce, OAuthGrantRpcRefusal> {
        Ok(BurnDpopJtiOnce {
            jkt: request.jkt,
            jti: request.jti,
            expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            evaluated_at_unix_s: self.now_unix_s,
        })
    }

    fn stage_device_flow(
        self,
        request: StageDeviceFlowRpcRequest,
    ) -> Result<StageDeviceFlow, OAuthGrantRpcRefusal> {
        Ok(StageDeviceFlow {
            flow: StoredDeviceFlowState {
                device_code_hash_b64: request.device_code_hash_b64,
                user_code: request.user_code,
                client_id: request.client_id,
                scope: request.scope,
                poll_interval_secs: request.poll_interval_secs,
                standing: DeviceFlowStanding::Pending {
                    last_polled_at_unix_s: None,
                },
                expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            },
            evaluated_at_unix_s: self.now_unix_s,
        })
    }

    fn approve_device_flow(self, request: ApproveDeviceFlowRpcRequest) -> ApproveDeviceFlow {
        ApproveDeviceFlow {
            user_code: request.user_code,
            subject: request.subject,
            key_state_said: request.key_state_said,
            rar_caveat_json: request.rar_caveat_json,
            authority_chain_saids: request.authority_chain_saids,
            evaluated_at_unix_s: self.now_unix_s,
        }
    }

    fn put_vlei_presentation(
        self,
        request: PutVleiPresentationRpcRequest,
    ) -> Result<PutVleiPresentation, OAuthGrantRpcRefusal> {
        Ok(PutVleiPresentation {
            presentation: StoredVleiPresentation {
                presentation_said: request.presentation_said,
                holder_aid: request.holder_aid,
                credential_said: request.credential_said,
                schema_said: request.schema_said,
                verified_at_unix_s: self.now_unix_s,
                expires_at_unix_s: self.expiry_after(request.ttl_secs)?,
            },
            evaluated_at_unix_s: self.now_unix_s,
        })
    }
}

/// What a gateway is told of the store's `refusal`.
const fn refusal_on_the_wire(refusal: &OAuthGrantStoreRefusal) -> OAuthGrantRpcRefusal {
    match refusal {
        OAuthGrantStoreRefusal::Unavailable(_) => OAuthGrantRpcRefusal::Unavailable,
        OAuthGrantStoreRefusal::AlreadyRedeemed => OAuthGrantRpcRefusal::AlreadyRedeemed,
        OAuthGrantStoreRefusal::AlreadyConsumedOrReplayed => {
            OAuthGrantRpcRefusal::AlreadyConsumedOrReplayed
        }
        OAuthGrantStoreRefusal::NotFoundOrExpired => OAuthGrantRpcRefusal::NotFoundOrExpired,
        OAuthGrantStoreRefusal::BindingMismatch => OAuthGrantRpcRefusal::BindingMismatch,
        OAuthGrantStoreRefusal::PkceVerificationFailed => {
            OAuthGrantRpcRefusal::PkceVerificationFailed
        }
        OAuthGrantStoreRefusal::AuthorizationPending => OAuthGrantRpcRefusal::AuthorizationPending,
        OAuthGrantStoreRefusal::SlowDown => OAuthGrantRpcRefusal::SlowDown,
        OAuthGrantStoreRefusal::AccessDenied => OAuthGrantRpcRefusal::AccessDenied,
        OAuthGrantStoreRefusal::QuotaExceeded => OAuthGrantRpcRefusal::QuotaExceeded,
    }
}

impl<Store: OAuthGrantStore> OAuthGrantBackend<Store> {
    /// Apply `operation`, telling the gateway when its commit is uncertain.
    async fn committed<Operation>(
        &mut self,
        operation: Operation,
    ) -> Result<Operation::Accepted, OAuthGrantRpcRefusal>
    where
        Store: Service<Operation, StoreFault>,
        Operation: OwnedItem<Rejection = OAuthGrantStoreRefusal>,
    {
        match asked(&mut self.store, operation).await {
            Outcome::Completed(accepted) => Ok(accepted),
            Outcome::Rejected { reason, .. } => Err(refusal_on_the_wire(&reason)),
            Outcome::Uncertain { .. } => Err(OAuthGrantRpcRefusal::CommitUncertain),
        }
    }

    /// Ask for what `operation` reads. A read commits nothing, so one with no certain answer
    /// is only unavailable.
    async fn read<Operation>(
        &mut self,
        operation: Operation,
    ) -> Result<Operation::Accepted, OAuthGrantRpcRefusal>
    where
        Store: Service<Operation, StoreFault>,
        Operation: OwnedItem<Rejection = OAuthGrantStoreRefusal>,
    {
        match asked(&mut self.store, operation).await {
            Outcome::Completed(accepted) => Ok(accepted),
            Outcome::Rejected { reason, .. } => Err(refusal_on_the_wire(&reason)),
            Outcome::Uncertain { .. } => Err(OAuthGrantRpcRefusal::Unavailable),
        }
    }

    async fn record(
        &mut self,
        write: OAuthGrantWrite,
        at: GrantEvaluation,
    ) -> OAuthGrantRecordAnswer {
        match write {
            OAuthGrantWrite::StagePar(request) => self.committed(at.stage_par(*request)?).await,
            OAuthGrantWrite::IssueAuthCode(request) => {
                self.committed(at.issue_auth_code(*request)?).await
            }
            OAuthGrantWrite::BurnChallenge(request) => {
                self.committed(at.burn_challenge(request)?).await
            }
            OAuthGrantWrite::BurnDpopJti(request) => {
                self.committed(at.burn_dpop_jti(request)?).await
            }
            OAuthGrantWrite::StageDeviceFlow(request) => {
                self.committed(at.stage_device_flow(*request)?).await
            }
            OAuthGrantWrite::ApproveDeviceFlow(request) => {
                self.committed(at.approve_device_flow(*request)).await
            }
            OAuthGrantWrite::DenyDeviceFlow { user_code } => {
                self.committed(DenyDeviceFlow {
                    user_code,
                    evaluated_at_unix_s: at.now_unix_s,
                })
                .await
            }
            OAuthGrantWrite::PutVleiPresentation(request) => {
                self.committed(at.put_vlei_presentation(*request)?).await
            }
        }
    }

    async fn serve(&mut self, kind: OAuthGrantOperationKind) -> OAuthGrantOutcome {
        let Ok(reading) = (self.clock)() else {
            return kind.refused(OAuthGrantRpcRefusal::Unavailable);
        };
        let at = GrantEvaluation {
            now_unix_s: reading.unix_millis().div_euclid(MILLIS_PER_SECOND),
        };
        match kind {
            OAuthGrantOperationKind::Record(write) => {
                OAuthGrantOutcome::Recorded(self.record(write, at).await)
            }
            OAuthGrantOperationKind::ConsumePar(request) => OAuthGrantOutcome::ParConsumed(
                self.committed(ConsumeParOnce {
                    request_uri: request.request_uri,
                    client_id: request.client_id,
                    evaluated_at_unix_s: at.now_unix_s,
                })
                .await,
            ),
            OAuthGrantOperationKind::RedeemAuthCode(request) => {
                OAuthGrantOutcome::AuthCodeRedeemed(
                    self.committed(RedeemAuthCodeOnce {
                        redemption_id: request.redemption_id,
                        code_hash_b64: request.code_hash_b64,
                        client_id: request.client_id,
                        redirect_uri: request.redirect_uri,
                        pkce_code_verifier: request.pkce_code_verifier,
                        evaluated_at_unix_s: at.now_unix_s,
                    })
                    .await,
                )
            }
            OAuthGrantOperationKind::PollDeviceFlow(request) => {
                OAuthGrantOutcome::DeviceFlowPolled(
                    self.committed(PollDeviceFlow {
                        redemption_id: request.redemption_id,
                        device_code_hash_b64: request.device_code_hash_b64,
                        client_id: request.client_id,
                        evaluated_at_unix_s: at.now_unix_s,
                    })
                    .await,
                )
            }
            OAuthGrantOperationKind::ReadVleiPresentation(presentation_said) => {
                OAuthGrantOutcome::VleiPresentationRead(
                    self.read(ReadVleiPresentationBySaid {
                        presentation_said,
                        evaluated_at_unix_s: at.now_unix_s,
                    })
                    .await,
                )
            }
            OAuthGrantOperationKind::ListVleiPresentations(holder_aid) => {
                OAuthGrantOutcome::VleiPresentationsListed(
                    self.read(ListActiveVleiPresentations {
                        holder_aid,
                        evaluated_at_unix_s: at.now_unix_s,
                    })
                    .await,
                )
            }
        }
    }
}

impl<Store> Service<OAuthGrantOperation, Infallible> for OAuthGrantBackend<Store>
where
    Store: OAuthGrantStore + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut backend: Self,
        operation: OAuthGrantOperation,
    ) -> Outcome<OAuthGrantOperation, Infallible> {
        let OAuthGrantOperation { ticket, kind } = operation;
        Outcome::Completed(OAuthGrantSettlement {
            ticket,
            outcome: backend.serve(kind).await,
        })
    }
}

/// Admit the caller of `ctx` if it is one of `gateway_aids`.
///
/// A call context names its caller by principal alone. A non-transferable principal is the
/// key of the node that signed the call, so a pinned one is that gateway acting as itself.
fn admit_gateway(
    gateway_aids: &BTreeSet<InfraNodeAid>,
    ctx: &CallContext,
) -> Result<(), OAuthGrantRpcRefusal> {
    match principal_role(&ctx.caller().principal) {
        Ok(PrincipalRole::Infra(gateway)) if gateway_aids.contains(&gateway) => Ok(()),
        Ok(_) | Err(_) => Err(OAuthGrantRpcRefusal::UnauthorizedCaller),
    }
}

/// Remote ingress actor serving `selo.oauth_grants` over `wire = "binary"`.
///
/// Only the gateways in `gateway_aids` may call. Every other caller is refused
/// [`OAuthGrantRpcRefusal::UnauthorizedCaller`] before its call reaches the worker.
#[derive(Debug)]
pub struct OAuthGrantIngress {
    worker: ActorRef<StopOnShutdown<OAuthGrantWorker>>,
    gateway_aids: BTreeSet<InfraNodeAid>,
}

impl OAuthGrantIngress {
    /// Serve the gateways in `gateway_aids` through `worker`.
    #[must_use]
    pub const fn new(
        worker: ActorRef<StopOnShutdown<OAuthGrantWorker>>,
        gateway_aids: BTreeSet<InfraNodeAid>,
    ) -> Self {
        Self {
            worker,
            gateway_aids,
        }
    }

    fn record(
        &self,
        ctx: &CallContext,
        write: OAuthGrantWrite,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::Record { write, reply }
        })
    }
}

#[bombay::actor(remote = "selo.oauth_grants", wire = "binary")]
impl OAuthGrantIngress {
    /// Hold a pushed authorization request.
    pub fn stage_par(
        &mut self,
        ctx: CallContext,
        request: StageParRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(&ctx, OAuthGrantWrite::StagePar(Box::new(request)), reply)
    }

    /// Take a pushed authorization request, once.
    pub fn consume_par(
        &mut self,
        ctx: CallContext,
        request: ConsumeParRpcRequest,
        reply: ReplyHandle<ParConsumptionAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, &ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::ConsumePar { request, reply }
        })
    }

    /// Hold an authorization code grant.
    pub fn issue_auth_code(
        &mut self,
        ctx: CallContext,
        request: IssueAuthCodeRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(
            &ctx,
            OAuthGrantWrite::IssueAuthCode(Box::new(request)),
            reply,
        )
    }

    /// Redeem an authorization code, once.
    pub fn redeem_auth_code(
        &mut self,
        ctx: CallContext,
        request: RedeemAuthCodeRpcRequest,
        reply: ReplyHandle<AuthCodeRedemptionAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, &ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::RedeemAuthCode {
                request: Box::new(request),
                reply,
            }
        })
    }

    /// Mark an authentication challenge used, once.
    pub fn burn_challenge(
        &mut self,
        ctx: CallContext,
        request: BurnChallengeRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(&ctx, OAuthGrantWrite::BurnChallenge(request), reply)
    }

    /// Mark a `DPoP` proof identifier used, once per proof key.
    pub fn burn_dpop_jti(
        &mut self,
        ctx: CallContext,
        request: BurnDpopJtiRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(&ctx, OAuthGrantWrite::BurnDpopJti(request), reply)
    }

    /// Hold a device authorization.
    pub fn stage_device_flow(
        &mut self,
        ctx: CallContext,
        request: StageDeviceFlowRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(
            &ctx,
            OAuthGrantWrite::StageDeviceFlow(Box::new(request)),
            reply,
        )
    }

    /// Record that the end user approved a device authorization.
    pub fn approve_device_flow(
        &mut self,
        ctx: CallContext,
        request: ApproveDeviceFlowRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(
            &ctx,
            OAuthGrantWrite::ApproveDeviceFlow(Box::new(request)),
            reply,
        )
    }

    /// Record that the end user refused the device authorization of `user_code`.
    pub fn deny_device_flow(
        &mut self,
        ctx: CallContext,
        user_code: String,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(&ctx, OAuthGrantWrite::DenyDeviceFlow { user_code }, reply)
    }

    /// Ask for the outcome of a device authorization, taking it once it is approved.
    pub fn poll_device_flow(
        &mut self,
        ctx: CallContext,
        request: PollDeviceFlowRpcRequest,
        reply: ReplyHandle<DeviceFlowPollAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, &ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::PollDeviceFlow {
                request: Box::new(request),
                reply,
            }
        })
    }

    /// Remember a verified vLEI presentation.
    pub fn put_vlei_presentation(
        &mut self,
        ctx: CallContext,
        request: PutVleiPresentationRpcRequest,
        reply: ReplyHandle<OAuthGrantRecordAnswer>,
    ) -> Answer {
        self.record(
            &ctx,
            OAuthGrantWrite::PutVleiPresentation(Box::new(request)),
            reply,
        )
    }

    /// Read-only lookup of one live vLEI presentation.
    pub fn read_vlei_presentation(
        &self,
        ctx: CallContext,
        presentation_said: EventSaid,
        reply: ReplyHandle<VleiPresentationAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, &ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::ReadVleiPresentation {
                presentation_said,
                reply,
            }
        })
    }

    /// Read-only list of a holder's live vLEI presentations.
    pub fn list_active_vlei_presentations(
        &self,
        ctx: CallContext,
        holder_aid: ControllerAid,
        reply: ReplyHandle<VleiPresentationListAnswer>,
    ) -> Answer {
        if let Err(refusal) = admit_gateway(&self.gateway_aids, &ctx) {
            return reply.stage(Err(refusal));
        }
        ActorRef::local(&self.worker).deliver_with_reply(reply, move |reply| {
            OAuthGrantCommand::ListVleiPresentations { holder_aid, reply }
        })
    }
}
