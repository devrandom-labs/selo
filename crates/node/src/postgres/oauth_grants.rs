//! The hub's short-lived authorization records, kept in PostgreSQL (`selo.oauth_*`).
//!
//! Every write holds one transaction-scoped advisory lock, so the per-client and per-table
//! limits, the single redemption of a code and the single answer to a device authorization
//! are decided by one writer at a time across every connection. A refused write commits
//! nothing.

mod ledger;
mod tables;

use bombay::actors::external::{Outcome, Service};
use selo_actors::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, IssueAuthCodeOnce, ListActiveVleiPresentations, OAuthGrantLimits,
    OAuthGrantStoreRefusal, PollDeviceFlow, PutVleiPresentation, ReadVleiPresentationBySaid,
    RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce, StoreFault,
};
use sqlx::PgPool;

use self::ledger::{PgGrantLedger, PgPollVerdict};
pub(super) use self::tables::OAUTH_GRANT_DDL;
use super::{PgWriteHalt, settle_pg_write};

/// The authorization records of one hub, in the `selo` schema.
#[derive(Clone)]
pub struct PostgresOAuthGrantStore {
    pool: PgPool,
    limits: OAuthGrantLimits,
}

impl PostgresOAuthGrantStore {
    /// The records kept through `pool`, bounded by `limits`.
    #[must_use]
    pub const fn new(pool: PgPool, limits: OAuthGrantLimits) -> Self {
        Self { pool, limits }
    }

    /// How many live records the store holds.
    #[must_use]
    pub const fn limits(&self) -> OAuthGrantLimits {
        self.limits
    }

    async fn open(&self) -> Result<PgGrantLedger<'_>, PgWriteHalt<OAuthGrantStoreRefusal>> {
        PgGrantLedger::begin(&self.pool, self.limits).await
    }
}

macro_rules! ledger_operations {
    ($($operation:ty => |$ledger:ident, $asked:ident| $apply:expr),+ $(,)?) => {$(
        impl Service<$operation, StoreFault> for PostgresOAuthGrantStore {
            type Runner = Self;

            fn prepare(&mut self) -> Self {
                self.clone()
            }

            async fn run(store: Self, operation: $operation) -> Outcome<$operation, StoreFault> {
                let result = async {
                    let mut $ledger = store.open().await?;
                    let $asked = &operation;
                    let applied = $apply.await?;
                    $ledger.commit().await?;
                    Ok(applied)
                }
                .await;
                settle_pg_write(operation, result)
            }
        }
    )+};
}

ledger_operations! {
    StageParOnce => |ledger, stage| ledger.stage_par(stage),
    ConsumeParOnce => |ledger, consume| ledger.consume_par(consume),
    IssueAuthCodeOnce => |ledger, issue| ledger.issue_auth_code(issue),
    RedeemAuthCodeOnce => |ledger, redeem| ledger.redeem_auth_code(redeem),
    BurnChallengeOnce => |ledger, burn| ledger.burn_challenge(burn),
    BurnDpopJtiOnce => |ledger, burn| ledger.burn_dpop_jti(burn),
    StageDeviceFlow => |ledger, stage| ledger.stage_device_flow(stage),
    ApproveDeviceFlow => |ledger, approve| ledger.approve_device_flow(approve),
    DenyDeviceFlow => |ledger, deny| ledger.deny_device_flow(deny),
    PutVleiPresentation => |ledger, put| ledger.put_vlei_presentation(put),
    ReadVleiPresentationBySaid => |ledger, read| ledger.read_vlei_presentation(read),
    ListActiveVleiPresentations => |ledger, list| ledger.list_vlei_presentations(list),
    EvictExpiredOAuthGrants => |ledger, evict| ledger.evict_expired(*evict),
}

impl Service<PollDeviceFlow, StoreFault> for PostgresOAuthGrantStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    /// A poll that finds the authorization pending records its time, then is refused.
    async fn run(store: Self, poll: PollDeviceFlow) -> Outcome<PollDeviceFlow, StoreFault> {
        let result = async {
            let mut ledger = store.open().await?;
            let verdict = ledger.poll_device_flow(&poll).await?;
            ledger.commit().await?;
            match verdict {
                PgPollVerdict::StillPending => Err(PgWriteHalt::Refused(
                    OAuthGrantStoreRefusal::AuthorizationPending,
                )),
                PgPollVerdict::Taken(flow) => Ok(*flow),
            }
        }
        .await;
        settle_pg_write(poll, result)
    }
}
