use std::sync::atomic::{AtomicBool, Ordering};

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
use selo_naming::Aid;

#[derive(Clone, Copy)]
enum Fault {
    BeforeCommit,
    AfterCommitBeforeReply,
    AfterCommitAndReconcileReadFails,
    ReceiptAfterCommitBeforeReply,
    CompetingKelCommit,
    AcceptanceCancelledAfterCommit,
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
            fired: AtomicBool::new(matches!(fault, Fault::CompetingKelCommit)),
            read_failed: AtomicBool::new(false),
        }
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
        if matches!(self.fault, Fault::AfterCommitAndReconcileReadFails)
            && self.fired.load(Ordering::SeqCst)
            && id.as_bytes().starts_with(b"selo/command/")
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

impl AtomicAppend for FaultStore {
    async fn atomic_append_many(
        &self,
        writes: &[PlannedAppend],
    ) -> Result<Option<Self::AllPosition>, AtomicAppendError<Self::Error>> {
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
