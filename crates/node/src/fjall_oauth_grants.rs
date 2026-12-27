//! The hub's short-lived authorization records, kept in a Fjall side table.
//!
//! Every operation is one durable single-writer transaction that reads the records it decides
//! on, so two redemptions of one code never both win and a completed operation survives a
//! crash. A refused operation commits nothing.

mod ledger;
mod records;

use bombay::actors::external::{Outcome, Service};
use fjall::{SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, IssueAuthCodeOnce, ListActiveVleiPresentations, OAuthGrantLimits,
    OAuthGrantStoreRefusal, PollDeviceFlow, PutVleiPresentation, ReadVleiPresentationBySaid,
    RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce, StoreFault,
};

use self::ledger::{
    GrantHalt, GrantLedger, PollVerdict, read_vlei_presentation, read_vlei_presentations,
};
use crate::side_tables::{SideTableFault, WriteHalt, durable_write, settle_write};

/// The authorization records of one hub, in the node's side tables.
#[derive(Clone)]
pub struct FjallOAuthGrantStore {
    database: SingleWriterTxDatabase,
    grants: SingleWriterTxKeyspace,
    limits: OAuthGrantLimits,
}

impl FjallOAuthGrantStore {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        grants: SingleWriterTxKeyspace,
        limits: OAuthGrantLimits,
    ) -> Self {
        Self {
            database,
            grants,
            limits,
        }
    }

    /// How many live records the store holds.
    #[must_use]
    pub const fn limits(&self) -> OAuthGrantLimits {
        self.limits
    }

    /// Apply `decide` in one durable transaction, committed only if it decides to apply.
    fn write<Accepted>(
        &self,
        decide: impl FnOnce(&mut GrantLedger<'_>) -> Result<Accepted, GrantHalt>,
    ) -> Result<Accepted, GrantHalt> {
        let mut ledger = GrantLedger::new(durable_write(&self.database), &self.grants, self.limits);
        let applied = decide(&mut ledger)?;
        ledger.commit()?;
        Ok(applied)
    }

    /// Poll a device authorization. A poll that finds it pending records its time, then is
    /// refused.
    fn poll(&self, poll: &PollDeviceFlow) -> Result<selo_bombay::StoredDeviceFlowState, GrantHalt> {
        match self.write(|ledger| ledger.poll_device_flow(poll))? {
            PollVerdict::StillPending => Err(WriteHalt::Refused(
                OAuthGrantStoreRefusal::AuthorizationPending,
            )),
            PollVerdict::Taken(flow) => Ok(*flow),
        }
    }
}

/// The refusal of a read whose table failed.
fn unread(fault: SideTableFault) -> GrantHalt {
    WriteHalt::Refused(OAuthGrantStoreRefusal::Unavailable(StoreFault::new(fault)))
}

macro_rules! durable_grant_operations {
    ($($operation:ty => |$store:ident, $asked:ident| $apply:expr),+ $(,)?) => {$(
        impl Service<$operation, StoreFault> for FjallOAuthGrantStore {
            type Runner = Self;

            fn prepare(&mut self) -> Self {
                self.clone()
            }

            async fn run(store: Self, operation: $operation) -> Outcome<$operation, StoreFault> {
                settle_write(operation, move |$asked| {
                    let $store = &store;
                    $apply
                })
                .await
            }
        }
    )+};
}

durable_grant_operations! {
    StageParOnce => |store, stage| store.write(|ledger| ledger.stage_par(stage)),
    ConsumeParOnce => |store, consume| store.write(|ledger| ledger.consume_par(consume)),
    IssueAuthCodeOnce => |store, issue| store.write(|ledger| ledger.issue_auth_code(issue)),
    RedeemAuthCodeOnce => |store, redeem| store.write(|ledger| ledger.redeem_auth_code(redeem)),
    BurnChallengeOnce => |store, burn| store.write(|ledger| ledger.burn_challenge(burn)),
    BurnDpopJtiOnce => |store, burn| store.write(|ledger| ledger.burn_dpop_jti(burn)),
    StageDeviceFlow => |store, stage| store.write(|ledger| ledger.stage_device_flow(stage)),
    ApproveDeviceFlow => |store, approve| {
        store.write(|ledger| ledger.approve_device_flow(approve))
    },
    DenyDeviceFlow => |store, deny| store.write(|ledger| ledger.deny_device_flow(deny)),
    PollDeviceFlow => |store, poll| store.poll(poll),
    PutVleiPresentation => |store, put| store.write(|ledger| ledger.put_vlei_presentation(put)),
    ReadVleiPresentationBySaid => |store, read| {
        read_vlei_presentation(
            &store.database.read_tx(),
            &store.grants,
            &read.presentation_said.to_qb64(),
            read.evaluated_at_unix_s,
        )
        .map_err(unread)
    },
    ListActiveVleiPresentations => |store, list| {
        read_vlei_presentations(
            &store.database.read_tx(),
            &store.grants,
            list.evaluated_at_unix_s,
        )
        .map(|presentations| {
            presentations
                .into_iter()
                .filter(|presentation| presentation.holder_aid == list.holder_aid)
                .collect()
        })
        .map_err(unread)
    },
    EvictExpiredOAuthGrants => |store, evict| store.write(|ledger| ledger.evict_expired(*evict)),
}
