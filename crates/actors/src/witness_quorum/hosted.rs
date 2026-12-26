//! Verified key event logs resolved from what one witness hosts itself, for a node that asks
//! no other witness.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use bombay::actors::external::{Outcome, Service};
use selo_bombay::{KelRangeLimit, WireBoundError};
use selo_core::{CesrFrame, ControllerAid, SequenceNo};
use tokio::task::{JoinError, spawn_blocking};

use super::gatherer::{GatheredSubjectCandidates, MAX_DELEGATION_DEPTH, MAX_KEL_PAGES};
use super::verify::{GenesisKind, inspect_genesis_kind, select_quorum_verified_kel};
use super::{KEL_PAGE_LIMIT, KelResolutionError, ResolvedWitnessKel};
use crate::backend_call::asked;
use crate::external_mailbox::{ResolveSenderVerifiedKel, ResolvedSenderKel};
use crate::kel_commit_gate::{HostedKelLogReads, KelReadFault, KelReadHandle, ReadKelLog};
use crate::kel_entity::KelLogHealth;
use crate::receipt_store::ReadReceiptRange;
use crate::store_fault::StoreFault;
use crate::tel_registry::{ResolveIssuerVerifiedKel, ResolvedIssuerKel};

/// Why a witness's own logs do not tell the key state of a subject.
#[derive(Debug, thiserror::Error)]
enum HostedKelFault {
    /// A hosted log was not read.
    #[error("a hosted key event log was not read")]
    Log(#[source] KelReadFault),
    /// A hosted log failed to replay.
    #[error("the hosted key event log of {} failed to replay", .subject.to_qb64())]
    Corrupted { subject: ControllerAid },
    /// The witness's receipts were not read.
    #[error("the receipts of a hosted key event log were not read")]
    Receipts(#[source] StoreFault),
    /// The page size of a receipt read is no page size.
    #[error("the page size of a receipt read is refused")]
    PageSize(#[source] WireBoundError),
    /// The subject is delegated by an identifier the witness hosts no log of.
    #[error("the witness hosts no log of the delegator {}", .delegator.to_qb64())]
    UnknownDelegator { delegator: ControllerAid },
    /// The first event of a hosted log is no inception of its subject.
    #[error("the hosted key event log of {} begins with no inception", .subject.to_qb64())]
    NoInception { subject: ControllerAid },
    /// No prefix of the log verifies with the receipts the witness holds, or the delegations
    /// above the subject are circular or too deep.
    #[error("the hosted key event log does not verify")]
    Unverified(#[source] KelResolutionError),
    /// The verification did not run to completion.
    #[error("the verification of a hosted key event log did not finish")]
    Interrupted(#[source] JoinError),
}

/// Key event logs resolved from one witness's hosted logs and its own receipts: the issuers of
/// transaction events, and the senders of external mail.
///
/// Every resolution verifies the log again and accepts it only as far as the receipts this
/// witness holds satisfy the log's own witness thresholds: a subject that needs receipts of
/// other witnesses is refused, not taken at this witness's word. A subject with no hosted log
/// is answered `None`.
#[derive(Clone, Debug)]
pub struct HostedWitnessKels<Logs, Receipts> {
    logs: KelReadHandle<Logs>,
    receipts: Receipts,
}

impl<Logs, Receipts> HostedWitnessKels<Logs, Receipts>
where
    Logs: HostedKelLogReads,
    Receipts: Service<ReadReceiptRange, StoreFault> + Clone + 'static,
{
    /// Resolve from `logs` and the `receipts` the same witness signed for them.
    #[must_use]
    pub const fn new(logs: KelReadHandle<Logs>, receipts: Receipts) -> Self {
        Self { logs, receipts }
    }

    async fn resolved(
        &mut self,
        subject: &ControllerAid,
    ) -> Result<Option<ResolvedWitnessKel>, HostedKelFault> {
        let Some(own) = self.gathered(subject).await? else {
            return Ok(None);
        };
        let chain = self.delegation_chain(own).await?;
        spawn_blocking(move || verified_from_root(&chain))
            .await
            .map_err(HostedKelFault::Interrupted)?
            .map(Some)
    }

    /// `own` and the logs of the delegators above it, up to the one no identifier delegates.
    async fn delegation_chain(
        &mut self,
        own: GatheredSubjectCandidates,
    ) -> Result<Vec<GatheredSubjectCandidates>, HostedKelFault> {
        let mut visited = BTreeSet::from([own.subject.clone()]);
        let mut chain = vec![own];
        while let Some(delegator) = chain.last().map(delegator_of).transpose()?.flatten() {
            if chain.len() > MAX_DELEGATION_DEPTH || !visited.insert(delegator.clone()) {
                return Err(HostedKelFault::Unverified(KelResolutionError::Conflict));
            }
            let above = self
                .gathered(&delegator)
                .await?
                .ok_or(HostedKelFault::UnknownDelegator { delegator })?;
            chain.push(above);
        }
        Ok(chain)
    }

    /// The hosted log of `subject` with the receipts held for it, or `None` when the witness
    /// hosts no event of it.
    async fn gathered(
        &mut self,
        subject: &ControllerAid,
    ) -> Result<Option<GatheredSubjectCandidates>, HostedKelFault> {
        let read = ReadKelLog {
            subject: subject.clone(),
        };
        let log = match asked(&mut self.logs, read).await {
            Outcome::Completed(log) => log,
            Outcome::Rejected { reason, .. } => return Err(HostedKelFault::Log(reason)),
            Outcome::Uncertain { reason, .. } => match reason {},
        };
        if log.health() == KelLogHealth::Corrupted {
            return Err(HostedKelFault::Corrupted {
                subject: subject.clone(),
            });
        }
        if log.is_empty() {
            return Ok(None);
        }
        let frames = log
            .records()
            .iter()
            .map(|record| record.frame.clone())
            .collect();
        Ok(Some(GatheredSubjectCandidates {
            subject: subject.clone(),
            kel_candidates: vec![frames],
            pooled_receipts: self.receipts_of(subject).await?,
            unknown_count: 0,
        }))
    }

    async fn receipts_of(
        &mut self,
        subject: &ControllerAid,
    ) -> Result<Vec<CesrFrame>, HostedKelFault> {
        let limit = KelRangeLimit::new(KEL_PAGE_LIMIT).map_err(HostedKelFault::PageSize)?;
        let mut held = Vec::new();
        let mut from_sn = SequenceNo::new(0);
        for _page in 0..MAX_KEL_PAGES {
            let read = ReadReceiptRange {
                subject: subject.clone(),
                from_sn,
                limit,
            };
            let page = match asked(&mut self.receipts, read).await {
                Outcome::Completed(range) => range.receipts,
                Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                    return Err(HostedKelFault::Receipts(reason));
                }
            };
            let next = page
                .last()
                .filter(|_| page.len() == usize::from(KEL_PAGE_LIMIT))
                .and_then(|last| last.sn.value().checked_add(1));
            held.extend(page.into_iter().map(|recorded| recorded.receipt));
            let Some(next) = next else {
                break;
            };
            from_sn = SequenceNo::new(next);
        }
        Ok(held)
    }
}

/// The identifier delegating the subject of `gathered`, if its inception is a delegated one.
fn delegator_of(
    gathered: &GatheredSubjectCandidates,
) -> Result<Option<ControllerAid>, HostedKelFault> {
    match inspect_genesis_kind(&gathered.subject, &gathered.kel_candidates) {
        GenesisKind::Root => Ok(None),
        GenesisKind::Delegated(delegator) => Ok(Some(delegator)),
        GenesisKind::Indeterminate => Err(HostedKelFault::NoInception {
            subject: gathered.subject.clone(),
        }),
    }
}

/// The first log of `chain`, verified under the delegators after it, root first.
fn verified_from_root(
    chain: &[GatheredSubjectCandidates],
) -> Result<ResolvedWitnessKel, HostedKelFault> {
    chain
        .iter()
        .rev()
        .try_fold(None, |above: Option<ResolvedWitnessKel>, gathered| {
            let delegator = above.as_ref().map(|kel| &kel.verified);
            select_quorum_verified_kel(gathered, delegator, NonZeroUsize::MIN).map(Some)
        })
        .and_then(|resolved| resolved.ok_or(KelResolutionError::NotFound))
        .map_err(HostedKelFault::Unverified)
}

impl<Logs, Receipts> Service<ResolveIssuerVerifiedKel, StoreFault>
    for HostedWitnessKels<Logs, Receipts>
where
    Logs: HostedKelLogReads,
    Receipts: Service<ReadReceiptRange, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut kels: Self,
        operation: ResolveIssuerVerifiedKel,
    ) -> Outcome<ResolveIssuerVerifiedKel, StoreFault> {
        match kels.resolved(&operation.issuer).await {
            Ok(resolved) => Outcome::Completed(resolved.map(|kel| ResolvedIssuerKel {
                verified: kel.verified,
                tail_status: kel.tail_status,
            })),
            Err(fault) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(fault),
            },
        }
    }
}

impl<Logs, Receipts> Service<ResolveSenderVerifiedKel, StoreFault>
    for HostedWitnessKels<Logs, Receipts>
where
    Logs: HostedKelLogReads,
    Receipts: Service<ReadReceiptRange, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut kels: Self,
        operation: ResolveSenderVerifiedKel,
    ) -> Outcome<ResolveSenderVerifiedKel, StoreFault> {
        match kels.resolved(&operation.sender).await {
            Ok(resolved) => Outcome::Completed(resolved.map(|kel| ResolvedSenderKel {
                verified: kel.verified,
                tail_status: kel.tail_status,
            })),
            Err(fault) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(fault),
            },
        }
    }
}
