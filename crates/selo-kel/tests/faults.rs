use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_inmemory::{
    InMemoryAllPos, InMemoryAllStream, InMemoryStore, InMemoryStoreError, InMemoryStream,
};
use mnesis_store::envelope::PendingBatch;
use mnesis_store::import::{AtomicAppend, AtomicAppendError, PlannedAppend};
use mnesis_store::{AppendError, RawEventStore, StreamKey};
use selo_kel::{CommandId, ReceiveError, ReceiveOutcome, accept_candidate, acceptance_streams};
use selo_kel::{
    EscrowOutcome, PreparedRotation, PriorLogWorker, PromotionIntent, PromotionSink,
    ProposalLogWorker, ProposalWorkError, RedriveOutcome, RotationError, pending_stream,
    promote_rotation, receive_or_park, redrive_prior, submit_rotation,
};
use selo_naming::Aid;

#[derive(Clone, Copy)]
enum Fault {
    CandidateBeforeCommit,
    CandidateAfterCommitBeforeReply,
    PendingResolutionAfterCommitBeforeReply,
    BeforeCommit,
    AfterCommitBeforeReply,
    AfterCommitAndReconcileReadFails,
    ReceiptAfterCommitBeforeReply,
    CompetingKelCommit,
    AcceptanceCancelledAfterCommit,
    PendingReadOnce,
    ProposalWorkBeforeCommit,
    ProposalWorkAfterCommitBeforeReply,
    ProposalWorkAfterCommitAndReadFails,
}

struct FaultStore {
    inner: InMemoryStore,
    fault: Fault,
    fired: AtomicBool,
    read_failed: AtomicBool,
}

impl FaultStore {
    fn new(fault: Fault) -> Self {
        Self {
            inner: InMemoryStore::new(),
            fault,
            fired: AtomicBool::new(matches!(
                fault,
                Fault::CompetingKelCommit | Fault::PendingReadOnce
            )),
            read_failed: AtomicBool::new(false),
        }
    }

    async fn fail_proposal_work_once(
        &self,
        writes: &[PlannedAppend],
    ) -> Result<(), AtomicAppendError<InMemoryStoreError>> {
        if writes.len() == 1
            && writes[0]
                .target
                .as_bytes()
                .starts_with(b"selo/proposal/work/")
            && matches!(
                self.fault,
                Fault::ProposalWorkBeforeCommit
                    | Fault::ProposalWorkAfterCommitBeforeReply
                    | Fault::ProposalWorkAfterCommitAndReadFails
            )
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            if !matches!(self.fault, Fault::ProposalWorkBeforeCommit) {
                self.inner.atomic_append_many(writes).await?;
            }
            return Err(AtomicAppendError::Store(
                InMemoryStoreError::VersionOverflow,
            ));
        }
        Ok(())
    }
}

impl RawEventStore for FaultStore {
    type Error = InMemoryStoreError;
    type Stream = InMemoryStream;
    type AllPosition = InMemoryAllPos;
    type AllStream = InMemoryAllStream;

    async fn append(
        &self,
        id: &StreamKey,
        expected_version: Option<Version>,
        envelopes: PendingBatch<'_>,
    ) -> Result<Self::AllPosition, AppendError<Self::Error>> {
        self.inner.append(id, expected_version, envelopes).await
    }

    async fn read_stream(
        &self,
        id: &StreamKey,
        from: Version,
    ) -> Result<Self::Stream, Self::Error> {
        if matches!(self.fault, Fault::PendingReadOnce)
            && id.as_bytes().starts_with(b"selo/pending/")
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            return Err(InMemoryStoreError::VersionOverflow);
        }
        if matches!(self.fault, Fault::AfterCommitAndReconcileReadFails)
            && self.fired.load(Ordering::SeqCst)
            && id.as_bytes().starts_with(b"selo/command/")
            && !self.read_failed.swap(true, Ordering::SeqCst)
        {
            return Err(InMemoryStoreError::VersionOverflow);
        }
        if matches!(self.fault, Fault::ProposalWorkAfterCommitAndReadFails)
            && self.fired.load(Ordering::SeqCst)
            && id.as_bytes().starts_with(b"selo/proposal/work/")
            && !self.read_failed.swap(true, Ordering::SeqCst)
        {
            return Err(InMemoryStoreError::VersionOverflow);
        }
        self.inner.read_stream(id, from).await
    }

    async fn read_all(
        &self,
        from: Option<Self::AllPosition>,
    ) -> Result<Self::AllStream, Self::Error> {
        self.inner.read_all(from).await
    }
}

#[test]
fn prior_worker_retries_same_pending_fact_after_transient_redrive_read()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::PendingReadOnce);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xE6; 16]);
        receive_or_park(
            &store,
            aid.clone(),
            command,
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        store.fired.store(false, Ordering::SeqCst);
        let mut worker = PriorLogWorker::new(8);
        let failed = worker.poll(&store, 32).await;
        assert!(matches!(failed, Err(selo_kel::EscrowError::Read(_))));
        assert!(worker.index().waiting_for(&aid, 0).is_empty());
        worker.poll(&store, 32).await?;
        assert_eq!(worker.index().waiting_for(&aid, 0), vec![command]);
        Ok(())
    })
}

#[test]
fn proposal_work_reconciles_precommit_and_lost_reply_without_advancing_early()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let wire = include_bytes!("corpus/multisig-icp-share-0.cesr");
        let (message, _) = EventMessage::parse(wire)?;
        let aid = Aid::new(match message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        for fault in [
            Fault::ProposalWorkBeforeCommit,
            Fault::ProposalWorkAfterCommitBeforeReply,
            Fault::ProposalWorkAfterCommitAndReadFails,
        ] {
            let store = FaultStore::new(fault);
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xE8; 16]),
                    wire.to_vec(),
                    b"share".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let mut worker = ProposalLogWorker::new(2, 2);
            assert_eq!(worker.poll(&store, 32).await?.len(), 1);
            assert!(!worker.acknowledge());
            let first = worker.record_pending(&store).await;
            match fault {
                Fault::ProposalWorkBeforeCommit => {
                    assert!(matches!(first, Err(ProposalWorkError::Atomic(_))));
                    assert!(!worker.acknowledge());
                    assert!(worker.record_pending(&store).await?);
                }
                Fault::ProposalWorkAfterCommitBeforeReply => assert!(first?),
                Fault::ProposalWorkAfterCommitAndReadFails => {
                    assert!(matches!(first, Err(ProposalWorkError::Unresolved { .. })));
                    assert!(!worker.acknowledge());
                    assert!(worker.record_pending(&store).await?);
                }
                _ => unreachable!(),
            }
            assert!(worker.acknowledge());
            let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
            assert_eq!(
                rows.iter()
                    .filter(|(_, _, row)| row.event_type() == "selo.proposal.work")
                    .count(),
                1
            );
        }
        Ok(())
    })
}

impl AtomicAppend for FaultStore {
    async fn atomic_append_many(
        &self,
        writes: &[PlannedAppend],
    ) -> Result<Option<Self::AllPosition>, AtomicAppendError<Self::Error>> {
        if writes.len() == 1
            && writes[0].target.as_bytes().starts_with(b"selo/pending/")
            && writes[0].expected_version == Some(Version::INITIAL)
            && matches!(self.fault, Fault::PendingResolutionAfterCommitBeforeReply)
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            self.inner.atomic_append_many(writes).await?;
            return Err(AtomicAppendError::Store(
                InMemoryStoreError::VersionOverflow,
            ));
        }
        if writes.len() == 2
            && matches!(
                self.fault,
                Fault::CandidateBeforeCommit | Fault::CandidateAfterCommitBeforeReply
            )
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            if matches!(self.fault, Fault::CandidateAfterCommitBeforeReply) {
                self.inner.atomic_append_many(writes).await?;
            }
            return Err(AtomicAppendError::Store(
                InMemoryStoreError::VersionOverflow,
            ));
        }
        if writes.len() == 1
            && writes[0].target.as_bytes().starts_with(b"selo/receipt/")
            && matches!(self.fault, Fault::ReceiptAfterCommitBeforeReply)
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            self.inner.atomic_append_many(writes).await?;
            return Err(AtomicAppendError::Store(
                InMemoryStoreError::VersionOverflow,
            ));
        }
        self.fail_proposal_work_once(writes).await?;
        if writes.len() == 3
            && matches!(self.fault, Fault::CompetingKelCommit)
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            let aid = issuer_aid().expect("pinned AID");
            let root = selo_kel::load_kel(&self.inner, aid)
                .await
                .expect("accepted inception loads");
            let competing = selo_kel::KelAggregate::decide(
                &root,
                include_bytes!("corpus/issuer-ixn-alt.cesr").to_vec(),
            )
            .expect("pinned competing interaction verifies")
            .into_iter()
            .next()
            .expect("competing decision emits one fact");
            selo_kel::append_acceptance(
                &self.inner,
                &root,
                &competing,
                CommandId::new([0xC5; 16]),
                b"competing".to_vec(),
            )
            .await
            .expect("competing fact commits first");
            return Err(AtomicAppendError::Conflict {
                index: 0,
                actual: Some(mnesis::version!(2)),
            });
        }
        if writes.len() == 3
            && matches!(self.fault, Fault::AcceptanceCancelledAfterCommit)
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            self.inner.atomic_append_many(writes).await?;
            std::future::pending::<()>().await;
            unreachable!("the caller cancels after the commit")
        }
        if writes.len() == 3
            && !matches!(
                self.fault,
                Fault::ReceiptAfterCommitBeforeReply
                    | Fault::CompetingKelCommit
                    | Fault::AcceptanceCancelledAfterCommit
                    | Fault::PendingResolutionAfterCommitBeforeReply
            )
            && !self.fired.swap(true, Ordering::SeqCst)
        {
            if matches!(self.fault, Fault::BeforeCommit) {
                return Err(AtomicAppendError::Store(
                    InMemoryStoreError::VersionOverflow,
                ));
            }
            self.inner.atomic_append_many(writes).await?;
            return Err(AtomicAppendError::Store(
                InMemoryStoreError::VersionOverflow,
            ));
        }
        self.inner.atomic_append_many(writes).await
    }
}

#[test]
fn candidate_request_append_ambiguity_reconciles_both_streams()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let aid = issuer_aid()?;
        let wire = include_bytes!("corpus/issuer-icp.cesr").to_vec();
        let committed = FaultStore::new(Fault::CandidateAfterCommitBeforeReply);
        let committed_id = CommandId::new([0xB8; 16]);
        let result = accept_candidate(
            &committed,
            aid.clone(),
            committed_id,
            wire.clone(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(result, ReceiveOutcome::Committed(_)));
        let (_, marker, _) = acceptance_streams(&aid, committed_id);
        let rows: Vec<_> = committed
            .read_stream(&marker, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(rows.len(), 1);

        let uncommitted = FaultStore::new(Fault::CandidateBeforeCommit);
        let pending_id = CommandId::new([0xB9; 16]);
        let uncertain = accept_candidate(
            &uncommitted,
            aid.clone(),
            pending_id,
            wire.clone(),
            b"intent".to_vec(),
        )
        .await;
        assert!(matches!(
            uncertain,
            Err(ReceiveError::AmbiguousCandidate(_))
        ));
        let candidate = selo_kel::candidate_stream(&aid, pending_id);
        let absent: Vec<_> = uncommitted
            .read_stream(&candidate, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert!(absent.is_empty());
        let retried =
            accept_candidate(&uncommitted, aid, pending_id, wire, b"intent".to_vec()).await?;
        assert!(matches!(retried, ReceiveOutcome::Committed(_)));
        Ok(())
    })
}

#[test]
fn pending_resolution_with_lost_reply_is_recovered_from_its_committed_fact()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::PendingResolutionAfterCommitBeforeReply);
        let aid = issuer_aid()?;
        let later = CommandId::new([0xBA; 16]);
        let first = CommandId::new([0xBB; 16]);
        let parked = receive_or_park(
            &store,
            aid.clone(),
            later,
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"later".to_vec(),
        )
        .await?;
        assert!(matches!(parked, EscrowOutcome::Parked { expected_sn: 0 }));
        let inception = accept_candidate(
            &store,
            aid.clone(),
            first,
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"first".to_vec(),
        )
        .await?;
        assert!(matches!(inception, ReceiveOutcome::Committed(_)));
        let result = redrive_prior(&store, aid.clone(), later).await?;
        assert!(matches!(
            result,
            RedriveOutcome::Accepted(ReceiveOutcome::Committed(_))
        ));
        let repeated = redrive_prior(&store, aid, later).await?;
        assert!(matches!(repeated, RedriveOutcome::AlreadyResolved));
        let rows: Vec<_> = store
            .read_stream(&pending_stream(later), Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(rows.len(), 2);
        Ok(())
    })
}

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(include_bytes!("corpus/issuer-icp.cesr"))?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

#[test]
fn committed_acceptance_with_lost_reply_reconciles_without_resend()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::AfterCommitBeforeReply);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xB1; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let outcome = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(outcome, ReceiveOutcome::PreviouslyCommitted));
        let repeated = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(repeated, ReceiveOutcome::PreviouslyCommitted));
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
        }
        Ok(())
    })
}

struct CountingPromotionDevice(AtomicUsize);

impl PromotionSink for CountingPromotionDevice {
    type Error = std::io::Error;

    async fn promote(
        &self,
        _command: CommandId,
        intent: PromotionIntent,
    ) -> Result<Vec<u8>, Self::Error> {
        assert_eq!(intent.ticket(), [0x77; 16]);
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(b"promoted".to_vec())
    }
}

#[test]
fn ambiguous_rotation_acceptance_never_promotes_before_a_committed_marker()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let aid = issuer_aid()?;
        let command = CommandId::new([0xE9; 16]);
        for fault in [Fault::BeforeCommit, Fault::AfterCommitBeforeReply] {
            let store = FaultStore::new(fault);
            accept_candidate(
                &store.inner,
                aid.clone(),
                CommandId::new([0xEA; 16]),
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"inception".to_vec(),
            )
            .await?;
            let device = CountingPromotionDevice(AtomicUsize::new(0));
            let prepared = PreparedRotation::new(
                include_bytes!("corpus/issuer-rot.cesr").to_vec(),
                vec![0x77; 16],
            )?;
            let result = submit_rotation(&store, aid.clone(), command, prepared).await;
            assert_eq!(device.0.load(Ordering::SeqCst), 0);
            match fault {
                Fault::BeforeCommit => {
                    assert!(matches!(
                        result,
                        Err(RotationError::Receive(ReceiveError::AmbiguousAcceptance(_)))
                    ));
                    assert!(promote_rotation(&store, command, &device).await.is_err());
                    assert_eq!(device.0.load(Ordering::SeqCst), 0);
                }
                Fault::AfterCommitBeforeReply => {
                    assert!(matches!(result, Ok(ReceiveOutcome::PreviouslyCommitted)));
                    let delivered = promote_rotation(&store, command, &device).await?;
                    assert!(matches!(delivered, selo_kel::DeliveryOutcome::Recorded(_)));
                    assert_eq!(device.0.load(Ordering::SeqCst), 1);
                }
                _ => unreachable!("only two injected outcomes are selected"),
            }
        }
        Ok(())
    })
}

#[test]
fn uncertain_precommit_error_keeps_command_unresolved_and_safe_to_reconcile()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::BeforeCommit);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xB2; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let outcome = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await;
        assert!(matches!(outcome, Err(ReceiveError::AmbiguousAcceptance(_))));
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        let retried = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(retried, ReceiveOutcome::Committed(_)));
        Ok(())
    })
}

#[test]
fn failed_reconciliation_retains_both_errors_and_retry_finds_commit()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::AfterCommitAndReconcileReadFails);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xB3; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let result = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await;
        assert!(matches!(
            result,
            Err(ReceiveError::ReconcileAcceptance {
                append: selo_kel::AppendAcceptanceError::Atomic(AtomicAppendError::Store(
                    InMemoryStoreError::VersionOverflow
                )),
                read: InMemoryStoreError::VersionOverflow,
            })
        ));
        let retried =
            accept_candidate(&store, aid, command, wire.to_vec(), b"intent".to_vec()).await?;
        assert!(matches!(retried, ReceiveOutcome::PreviouslyCommitted));
        Ok(())
    })
}

#[test]
fn receipt_commit_with_lost_reply_is_reconciled_from_durable_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::ReceiptAfterCommitBeforeReply);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xB4; 16]);
        accept_candidate(
            &store,
            aid,
            command,
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        let result = selo_kel::deliver_intent(&store, command, |_, payload| async move {
            assert_eq!(payload.as_ref(), b"intent");
            Ok::<_, std::io::Error>(b"sink-ack".to_vec())
        })
        .await?;
        assert!(matches!(
            result,
            selo_kel::DeliveryOutcome::PreviouslyRecorded
        ));
        Ok(())
    })
}

#[test]
fn confirmed_conflict_reloads_and_rejects_a_losing_signed_fork()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::CompetingKelCommit);
        let aid = issuer_aid()?;
        accept_candidate(
            &store,
            aid.clone(),
            CommandId::new([0xC1; 16]),
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"incept".to_vec(),
        )
        .await?;
        store.fired.store(false, Ordering::SeqCst);
        let losing_id = CommandId::new([0xC2; 16]);
        let losing_wire = include_bytes!("corpus/issuer-ixn.cesr");
        let result = accept_candidate(
            &store,
            aid.clone(),
            losing_id,
            losing_wire.to_vec(),
            b"losing".to_vec(),
        )
        .await;
        assert!(matches!(result, Err(ReceiveError::Decision(_))));
        let (kel, marker, outbox) = acceptance_streams(&aid, losing_id);
        let accepted: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(accepted.len(), 2);
        assert_eq!(
            accepted[1].payload(),
            include_bytes!("corpus/issuer-ixn-alt.cesr")
        );
        for key in [marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        let evidence: Vec<_> = store
            .read_stream(
                &selo_kel::candidate_stream(&aid, losing_id),
                Version::INITIAL,
            )
            .await?
            .try_collect()
            .await?;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].payload(), losing_wire);
        Ok(())
    })
}

#[test]
fn cancelled_acceptance_after_commit_recovers_by_command_marker()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = FaultStore::new(Fault::AcceptanceCancelledAfterCommit);
        let aid = issuer_aid()?;
        let command = CommandId::new([0xC6; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        {
            let pending = accept_candidate(
                &store,
                aid.clone(),
                command,
                wire.to_vec(),
                b"intent".to_vec(),
            );
            futures::pin_mut!(pending);
            assert!(matches!(
                futures::poll!(pending.as_mut()),
                std::task::Poll::Pending
            ));
        }
        let recovered = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(recovered, ReceiveOutcome::PreviouslyCommitted));
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
        }
        Ok(())
    })
}
