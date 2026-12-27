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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::future::{Future, ready};
    use std::io;
    use std::sync::Arc;

    use bytes::Bytes;
    use cesr::core::indexer::code::IndexMode;
    use cesr::crypto::{SignatureAlgorithm, SigningKeyMaterial};
    use cesr_stream::group::ControllerIdxSigs;
    use keri_codec::{DelegatedInceptionBuilder, InteractionBuilder, SerializedEvent};
    use keri_events::{BasicPrefix, SigningThreshold, VerifyingKey};
    use mnesis::AggregateState;
    use selo_core::{
        EventSaid, InfraNodeAid, KeyAlgorithm, KeyTransferability, SecretSeed, SoftwareKeyPair,
    };
    use selo_store_conformance::{controller, event_said};

    use super::*;
    use crate::kel_commit_gate::hosted_logs::sealed;
    use crate::kel_entity::{CommittedKelRecord, KelAggregateState, KelLedgerEvent};
    use crate::receipt_store::{ReceiptRange, RecordedReceipt};

    #[derive(Clone)]
    struct StaticLogs {
        entries: Arc<BTreeMap<ControllerAid, Option<KelAggregateState>>>,
    }

    impl sealed::Sealed for StaticLogs {}

    impl HostedKelLogReads for StaticLogs {
        fn log_of(
            &self,
            subject: ControllerAid,
        ) -> impl Future<Output = Result<KelAggregateState, KelReadFault>> + Send {
            let answer = match self.entries.get(&subject) {
                Some(Some(state)) => Ok(state.clone()),
                Some(None) => Err(KelReadFault::Busy),
                None => Ok(KelAggregateState::initial()),
            };
            ready(answer)
        }
    }

    #[derive(Clone)]
    enum StaticReceipts {
        Empty,
        Fail,
    }

    impl Service<ReadReceiptRange, StoreFault> for StaticReceipts {
        type Runner = Self;

        fn prepare(&mut self) -> Self {
            self.clone()
        }

        fn run(
            runner: Self,
            operation: ReadReceiptRange,
        ) -> impl Future<Output = Outcome<ReadReceiptRange, StoreFault>> + Send + 'static {
            let outcome = match runner {
                Self::Empty => Outcome::Completed(ReceiptRange {
                    receipts: Vec::<RecordedReceipt>::new(),
                }),
                Self::Fail => Outcome::Rejected {
                    operation,
                    reason: StoreFault::new(io::Error::other("receipt range read failed")),
                },
            };
            ready(outcome)
        }
    }

    fn witness_aid(seed_byte: u8) -> Result<InfraNodeAid, Box<dyn Error>> {
        let mut seed = [seed_byte; 32];
        let pair = SoftwareKeyPair::from_seed_with_transferability(
            KeyAlgorithm::Ed25519,
            KeyTransferability::NonTransferable,
            SecretSeed::from_bytes(&mut seed)?,
        )?;
        Ok(InfraNodeAid::new(pair.basic_prefix())?)
    }

    fn signed_event(event: &SerializedEvent, seed_byte: u8) -> Result<CesrFrame, Box<dyn Error>> {
        let signing = SigningKeyMaterial::from_seed(SignatureAlgorithm::Ed25519, &[seed_byte; 32])?;
        let sig = signing.sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
        let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
        Ok(CesrFrame::new(Bytes::from(event.frame_v1(&sigs, None)?))?)
    }

    fn delegated_dip(
        delegator: &ControllerAid,
        seed_byte: u8,
    ) -> Result<(ControllerAid, KelAggregateState), Box<dyn Error>> {
        let signing = SigningKeyMaterial::from_seed(SignatureAlgorithm::Ed25519, &[seed_byte; 32])?;
        let verkey =
            VerifyingKey::from_matter(signing.verfer(SignatureAlgorithm::Ed25519.verkey_code())?);
        let event = DelegatedInceptionBuilder::new(delegator.as_identifier().clone())
            .keys(vec![verkey])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(Vec::new())
            .next_threshold(SigningThreshold::Simple(0))
            .witnesses(Vec::<BasicPrefix<'static>>::new())
            .witness_threshold(0)
            .build()?;
        let subject = ControllerAid::incepted_by(&EventSaid::new(event.said().clone()));
        let frame = signed_event(&event, seed_byte)?;
        let state = KelAggregateState::initial().apply(&KelLedgerEvent::EventCommitted(
            CommittedKelRecord {
                sn: SequenceNo::new(0),
                event_said: EventSaid::new(event.said().clone()),
                frame,
            },
        ));
        Ok((subject, state))
    }

    #[tokio::test]
    async fn hosted_kels_rejects_log_fault_corrupted_log_receipt_fault_and_unknown_delegator()
    -> Result<(), Box<dyn Error>> {
        let witness = witness_aid(1)?;
        let (first_subject, valid_dip_state) = delegated_dip(&controller(1)?, 11)?;
        let busy_subject = controller(2)?;
        let corrupt_subject = controller(3)?;

        let non_inception = InteractionBuilder::new()
            .prefix(corrupt_subject.as_identifier().clone())
            .prior_event_said(event_said(10)?.as_said().clone())
            .sn(1)
            .anchors(Vec::new())
            .build()?;
        let bad_frame = signed_event(&non_inception, 12)?;
        let corrupted_state = KelAggregateState::initial().apply(&KelLedgerEvent::EventCommitted(
            CommittedKelRecord {
                sn: SequenceNo::new(1),
                event_said: EventSaid::new(non_inception.said().clone()),
                frame: bad_frame,
            },
        ));
        assert_eq!(corrupted_state.health(), KelLogHealth::Corrupted);

        let mut map = BTreeMap::new();
        map.insert(busy_subject.clone(), None);
        map.insert(corrupt_subject.clone(), Some(corrupted_state));
        map.insert(first_subject.clone(), Some(valid_dip_state));

        let logs = KelReadHandle::new(
            StaticLogs {
                entries: Arc::new(map),
            },
            witness,
        );
        let mut hosted = HostedWitnessKels::new(logs.clone(), StaticReceipts::Empty);

        assert!(matches!(
            hosted.resolved(&busy_subject).await,
            Err(HostedKelFault::Log(_))
        ));
        let busy_out = asked(
            &mut hosted,
            ResolveIssuerVerifiedKel {
                issuer: busy_subject,
            },
        )
        .await;
        assert!(matches!(busy_out, Outcome::Rejected { .. }));

        assert!(matches!(
            hosted.resolved(&corrupt_subject).await,
            Err(HostedKelFault::Corrupted { ref subject }) if *subject == corrupt_subject
        ));
        let corrupt_out = asked(
            &mut hosted,
            ResolveSenderVerifiedKel {
                sender: corrupt_subject,
            },
        )
        .await;
        assert!(matches!(corrupt_out, Outcome::Rejected { .. }));

        assert!(matches!(
            hosted.resolved(&first_subject).await,
            Err(HostedKelFault::UnknownDelegator { .. })
        ));
        let unknown_delegator_out = asked(
            &mut hosted,
            ResolveIssuerVerifiedKel {
                issuer: first_subject.clone(),
            },
        )
        .await;
        assert!(matches!(unknown_delegator_out, Outcome::Rejected { .. }));

        let mut failing_receipts = HostedWitnessKels::new(logs, StaticReceipts::Fail);
        assert!(matches!(
            failing_receipts.resolved(&first_subject).await,
            Err(HostedKelFault::Receipts(_))
        ));
        let receipt_fault_out = asked(
            &mut failing_receipts,
            ResolveIssuerVerifiedKel {
                issuer: first_subject,
            },
        )
        .await;
        assert!(matches!(receipt_fault_out, Outcome::Rejected { .. }));
        Ok(())
    }

    #[tokio::test]
    async fn hosted_kels_rejects_mismatched_genesis_prefix_with_no_inception()
    -> Result<(), Box<dyn Error>> {
        let witness = witness_aid(1)?;
        let (first_subject, _) = delegated_dip(&controller(1)?, 11)?;
        let (parent_aid, parent_state) = delegated_dip(&first_subject, 21)?;
        let (_child_aid, child_state) = delegated_dip(&parent_aid, 22)?;
        let mut mismatch_map = BTreeMap::new();
        mismatch_map.insert(first_subject.clone(), Some(child_state));
        mismatch_map.insert(parent_aid, Some(parent_state));
        let mismatch_logs = KelReadHandle::new(
            StaticLogs {
                entries: Arc::new(mismatch_map),
            },
            witness,
        );
        let mut mismatch_hosted = HostedWitnessKels::new(mismatch_logs, StaticReceipts::Empty);
        assert!(matches!(
            mismatch_hosted.resolved(&first_subject).await,
            Err(HostedKelFault::NoInception { ref subject }) if *subject == first_subject
        ));
        let no_inception_out = asked(
            &mut mismatch_hosted,
            ResolveIssuerVerifiedKel {
                issuer: first_subject,
            },
        )
        .await;
        assert!(
            matches!(no_inception_out, Outcome::Rejected { .. }),
            "mismatched genesis prefix must fail with NoInception"
        );
        Ok(())
    }
}
