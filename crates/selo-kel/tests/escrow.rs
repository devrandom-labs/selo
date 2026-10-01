use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri::{Disposition, EvidenceKind};
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::{FjallStore, GlobalSeq};
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use mnesis_store::state::SnapshotStore;
use mnesis_store::{RawEventStore, SchemaVersion, StreamKey};
use selo_kel::{
    CommandId, EscrowError, EscrowOutcome, PriorCheckpointError, PriorCheckpointStatus,
    PriorLogWorker, PriorWakeIndex, ProposalAssessmentError, ProposalCheckpointError,
    ProposalCheckpointStatus, ProposalConsumeError, ProposalIndexError, ProposalLogWorker,
    ProposalReadiness, ProposalWake, ProposalWakeIndex, ProposalWorkDecodeError,
    ProposalWorkLogError, ProposalWorkLogWorker, ProposalWorkOutcome, ReceiveError, ReceiveOutcome,
    RedriveOutcome, ShareAssemblyError, accept_candidate, acceptance_streams,
    assemble_controller_shares, assemble_event_evidence, assess_proposal_wake,
    consume_proposal_work, decode_proposal_work, observed_request_ids, pending_stream,
    receive_or_park, record_candidate, recover_request, redrive_prior,
};
use selo_naming::Aid;
use std::num::NonZeroU32;

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    aid_from_wire(include_bytes!("corpus/issuer-icp.cesr"))
}

fn request_key(command: CommandId) -> StreamKey {
    let mut key = b"selo/request/".to_vec();
    key.extend_from_slice(command.as_bytes());
    StreamKey::from_bytes(key)
}

async fn poll_prior_in_single_rows(
    worker: &mut PriorLogWorker<GlobalSeq>,
    store: &FjallStore,
) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..64 {
        if worker.poll(store, 1).await? == 0 {
            return Ok(());
        }
    }
    Err(std::io::Error::other("prior worker did not drain bounded log").into())
}

async fn observe_rejected_candidate(
    store: &FjallStore,
    index: &mut ProposalWakeIndex,
    aid: &Aid,
    command: CommandId,
    wire: &[u8],
    indexed: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"observe".to_vec()
        )
        .await,
        Err(ReceiveError::Decision(_))
    ));
    let key = request_key(command);
    let row = store
        .read_stream(&key, Version::INITIAL)
        .await?
        .try_next()
        .await?
        .unwrap();
    assert_eq!(index.observe(store, &key, &row).await?, indexed);
    assert!(!index.observe(store, &key, &row).await?);
    Ok(())
}

async fn checkpoint_recorded_proposal_batch(
    worker: &mut ProposalLogWorker<GlobalSeq>,
    store: &FjallStore,
    wakes: &[ProposalWake],
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(!worker.acknowledge());
    assert!(matches!(
        worker.checkpoint(store).await,
        Err(ProposalCheckpointError::PendingWakes)
    ));
    assert!(worker.record_pending(store).await?);
    let mut retry = ProposalLogWorker::new(2, 2);
    assert_eq!(retry.poll(store, 32).await?.as_slice(), wakes);
    assert!(retry.record_pending(store).await?);
    assert!(retry.acknowledge());
    assert!(worker.acknowledge());
    assert!(worker.poll(store, 32).await?.is_empty());
    worker.checkpoint(store).await?;
    Ok(())
}

async fn assert_recorded_proposal_work(
    store: &FjallStore,
    first: CommandId,
    last_wakes: &[ProposalWake],
) -> Result<(), Box<dyn std::error::Error>> {
    let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
    let work: Vec<_> = rows
        .iter()
        .filter(|(_, _, row)| row.event_type() == "selo.proposal.work")
        .collect();
    assert_eq!(work.len(), 2);
    assert_eq!(
        decode_proposal_work(&work[0].1, &work[0].2, 1, 2)?[0].sources,
        vec![first]
    );
    assert_eq!(
        decode_proposal_work(&work[1].1, &work[1].2, 1, 2)?.as_slice(),
        last_wakes
    );
    assert!(matches!(
        decode_proposal_work(&work[1].1, &work[1].2, 1, 1),
        Err(ProposalWorkDecodeError::Capacity)
    ));
    assert!(matches!(
        decode_proposal_work(
            &StreamKey::from_slice(b"selo/proposal/work/other"),
            &work[1].2,
            1,
            2
        ),
        Err(ProposalWorkDecodeError::WrongStream)
    ));
    Ok(())
}

async fn assert_partial_proposal_awaits_signatures(
    store: &FjallStore,
    wake: &ProposalWake,
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        assess_proposal_wake(store, wake).await?,
        ProposalReadiness::Rejected {
            disposition: Disposition::Awaiting(EvidenceKind::Signatures),
            ..
        }
    ));
    let mut wrong_body = wake.clone();
    wrong_body.body_digest[0] ^= 1;
    assert!(matches!(
        assess_proposal_wake(store, &wrong_body).await,
        Err(ProposalAssessmentError::WrongBodyDigest)
    ));
    Ok(())
}

async fn assert_accepted_proposal_is_no_longer_ready(
    store: &FjallStore,
    wake: &ProposalWake,
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        assess_proposal_wake(store, wake).await?,
        ProposalReadiness::Rejected {
            disposition: Disposition::Terminal,
            reason: selo_kel::KelError::Duplicate,
        }
    ));
    Ok(())
}

async fn accept_recorded_complete_proposal(
    store: &FjallStore,
    aid: &Aid,
    body: &[u8],
    digest: [u8; 32],
    first: CommandId,
    second: CommandId,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut worker, status) =
        ProposalLogWorker::<GlobalSeq>::restore_checkpoint(store, 2, 2).await?;
    assert_eq!(status, ProposalCheckpointStatus::Restored);
    assert_eq!(worker.index().sources_for(aid, body), vec![first]);
    assert!(worker.poll(store, 32).await?.is_empty());
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            second,
            include_bytes!("corpus/multisig-icp-share-1.cesr").to_vec(),
            b"second".to_vec(),
        )
        .await,
        Err(ReceiveError::Decision(_))
    ));
    let wakes = worker.poll(store, 32).await?;
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body_digest, digest);
    assert_eq!(wakes[0].sources, vec![first, second]);
    let ProposalReadiness::Ready(full) = assess_proposal_wake(store, &wakes[0]).await? else {
        return Err("complete proposal was not ready".into());
    };
    assert_eq!(full, include_bytes!("corpus/multisig-icp-full.cesr"));
    assert!(worker.record_pending(store).await?);
    let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
    let (_, key, work) = rows
        .iter()
        .filter(|(_, _, row)| row.event_type() == "selo.proposal.work")
        .last()
        .unwrap();
    let (mut consumer, status) =
        ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(store).await?;
    assert_eq!(status, ProposalCheckpointStatus::Restored);
    assert!(matches!(
        consumer.poll(store, 32, 1, 2, b"publish").await?,
        Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Accepted(ReceiveOutcome::Committed(_))])
    ));
    assert!(matches!(
        consume_proposal_work(store, key, work, 1, 2, b"publish")
            .await?
            .as_slice(),
        [ProposalWorkOutcome::Accepted(
            ReceiveOutcome::PreviouslyCommitted
        )]
    ));
    // Drop the consumer before its cursor commit to simulate a crash.
    assert_accepted_proposal_is_no_longer_ready(store, &wakes[0]).await?;
    assert!(worker.acknowledge());
    worker.checkpoint(store).await?;
    assert!(!worker.acknowledge());
    assert_recorded_proposal_work(store, first, &wakes).await?;
    Ok(())
}

#[test]
fn proposal_log_worker_wakes_exact_body_when_second_share_arrives_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let first_wire = include_bytes!("corpus/multisig-icp-share-0.cesr");
        let (message, _) = EventMessage::parse(first_wire)?;
        let digest = *blake3::hash(message.body()).as_bytes();
        let aid = aid_from_wire(first_wire)?;
        let first = CommandId::new([0xD5; 16]);
        let second = CommandId::new([0xD6; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    first,
                    first_wire.to_vec(),
                    b"first".to_vec()
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xD8; 16]),
                    b"malformed".to_vec(),
                    b"rejected".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let (mut worker, status) =
                ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2, 2).await?;
            assert_eq!(status, ProposalCheckpointStatus::Absent);
            assert!(matches!(
                worker.poll(&store, 0).await,
                Err(ProposalIndexError::ScanLimit)
            ));
            assert!(worker.poll(&store, 1).await?.is_empty());
            let wakes = worker.poll(&store, 1).await?;
            assert_eq!(wakes.len(), 1);
            assert_eq!(wakes[0].aid, aid);
            assert_eq!(wakes[0].body_digest, digest);
            assert_eq!(wakes[0].sources, vec![first]);
            assert_partial_proposal_awaits_signatures(&store, &wakes[0]).await?;
            assert_eq!(worker.poll(&store, 32).await?, wakes);
            checkpoint_recorded_proposal_batch(&mut worker, &store, &wakes).await?;
            let (mut consumer, status) =
                ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(&store).await?;
            assert_eq!(status, ProposalCheckpointStatus::Absent);
            assert!(matches!(
                consumer.poll(&store, 32, 1, 2, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Deferred {
                    disposition: Disposition::Awaiting(EvidenceKind::Signatures),
                    ..
                }])
            ));
            consumer.checkpoint(&store).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            accept_recorded_complete_proposal(&store, &aid, message.body(), digest, first, second)
                .await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let (mut consumer, status) =
                ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(&store).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert!(matches!(
                consumer.poll(&store, 32, 1, 2, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Accepted(ReceiveOutcome::PreviouslyCommitted)])
            ));
            consumer.checkpoint(&store).await?;
            assert!(consumer.poll(&store, 32, 1, 2, b"publish").await?.is_none());
        }
        Ok(())
    })
}

#[test]
fn proposal_work_consumer_accepts_delayed_witness_receipt_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let controller_wire = include_bytes!("corpus/witness-icp-controller.cesr");
        let (message, _) = EventMessage::parse(controller_wire)?;
        let aid = aid_from_wire(controller_wire)?;
        let controller = CommandId::new([0xC0; 16]);
        let witness = CommandId::new([0xC1; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    controller,
                    controller_wire.to_vec(),
                    b"controller".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let mut source = ProposalLogWorker::<GlobalSeq>::new(2, 2);
            let wakes = source.poll(&store, 32).await?;
            assert_eq!(wakes.len(), 1);
            assert_eq!(wakes[0].sources, vec![controller]);
            assert!(source.record_pending(&store).await?);
            assert!(source.acknowledge());
            source.checkpoint(&store).await?;
            let mut consumer = ProposalWorkLogWorker::<GlobalSeq>::new();
            assert!(matches!(
                consumer.poll(&store, 32, 1, 2, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Deferred {
                    disposition: Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. }),
                    ..
                }])
            ));
            consumer.checkpoint(&store).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    witness,
                    include_bytes!("corpus/witness-icp-receipt.cesr").to_vec(),
                    b"receipt".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let (mut source, status) =
                ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2, 2).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert_eq!(
                source.index().sources_for(&aid, message.body()),
                vec![controller]
            );
            let wakes = source.poll(&store, 32).await?;
            assert_eq!(wakes.len(), 1);
            assert_eq!(wakes[0].sources, vec![controller, witness]);
            assert!(source.record_pending(&store).await?);
            assert!(source.acknowledge());
            source.checkpoint(&store).await?;
            let (mut consumer, status) =
                ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(&store).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert!(matches!(
                consumer.poll(&store, 32, 1, 2, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Accepted(ReceiveOutcome::Committed(_))])
            ));
            let accepted = selo_kel::load_kel(&store, aid.clone()).await?;
            assert!(matches!(accepted.state(), selo_kel::KelState::Live(_)));
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let (mut consumer, status) =
                ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(&store).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert!(matches!(
                consumer.poll(&store, 32, 1, 2, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Accepted(ReceiveOutcome::PreviouslyCommitted)])
            ));
            consumer.checkpoint(&store).await?;
        }
        Ok(())
    })
}

#[test]
fn content_addressed_proposal_work_still_rejects_truncated_payload()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let payload = Bytes::from_static(&[0, 0, 0, 1]);
        let mut key_bytes = b"selo/proposal/work/".to_vec();
        key_bytes.extend_from_slice(blake3::hash(&payload).as_bytes());
        let key = StreamKey::from_bytes(key_bytes);
        let head = pending_envelope(Version::INITIAL)
            .event_type("selo.proposal.work")
            .payload(payload)
            .schema_version(SchemaVersion::new(NonZeroU32::MIN))
            .build()?;
        store.append(&key, None, PendingBatch::of(&head)).await?;
        let row = store
            .read_stream(&key, Version::INITIAL)
            .await?
            .try_next()
            .await?
            .ok_or("missing proposal work")?;
        assert!(matches!(
            decode_proposal_work(&key, &row, 1, 1),
            Err(ProposalWorkDecodeError::Corrupt)
        ));
        let mut consumer = ProposalWorkLogWorker::<GlobalSeq>::new();
        assert!(matches!(
            consumer.poll(&store, 1, 1, 1, b"publish").await,
            Err(ProposalWorkLogError::Consume(ProposalConsumeError::Work(
                ProposalWorkDecodeError::Corrupt
            )))
        ));
        assert!(consumer.cursor().is_none());
        Ok(())
    })
}

#[test]
fn terminal_proposal_work_has_a_durable_resolution_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let aid = aid_from_wire(wire)?;
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xF0; 16]),
                    wire.to_vec(),
                    b"original".to_vec(),
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
            let mut source = ProposalLogWorker::<GlobalSeq>::new(1, 1);
            assert_eq!(source.poll(&store, 32).await?.len(), 1);
            assert!(source.record_pending(&store).await?);
            assert!(source.acknowledge());

            let mut consumer = ProposalWorkLogWorker::<GlobalSeq>::new();
            assert!(matches!(
                consumer.poll(&store, 32, 1, 1, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Deferred {
                    disposition: Disposition::Terminal,
                    reason: selo_kel::KelError::Duplicate,
                }])
            ));
            // A lost cursor checkpoint repeats the same terminal work fact.
            let mut retry = ProposalWorkLogWorker::<GlobalSeq>::new();
            assert!(matches!(
                retry.poll(&store, 32, 1, 1, b"publish").await?,
                Some(outcomes) if matches!(outcomes.as_slice(), [ProposalWorkOutcome::Deferred {
                    disposition: Disposition::Terminal,
                    reason: selo_kel::KelError::Duplicate,
                }])
            ));
            consumer.checkpoint(&store).await?;
            let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
            assert_eq!(
                rows.iter()
                    .filter(|(_, _, row)| row.event_type() == "selo.proposal.resolved")
                    .count(),
                1
            );
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let (mut consumer, status) =
                ProposalWorkLogWorker::<GlobalSeq>::restore_checkpoint(&store).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert!(consumer.poll(&store, 32, 1, 1, b"publish").await?.is_none());
            let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
            assert_eq!(
                rows.iter()
                    .filter(|(_, _, row)| row.event_type() == "selo.proposal.resolved")
                    .count(),
                1
            );
        }
        Ok(())
    })
}

#[test]
fn conflicting_terminal_resolution_holds_the_work_cursor() -> Result<(), Box<dyn std::error::Error>>
{
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let aid = aid_from_wire(wire)?;
        assert!(matches!(
            accept_candidate(
                &store,
                aid,
                CommandId::new([0xF1; 16]),
                wire.to_vec(),
                b"original".to_vec(),
            )
            .await?,
            ReceiveOutcome::Committed(_)
        ));
        let mut source = ProposalLogWorker::<GlobalSeq>::new(1, 1);
        assert_eq!(source.poll(&store, 32).await?.len(), 1);
        assert!(source.record_pending(&store).await?);
        let rows: Vec<_> = store.read_all(None).await?.try_collect().await?;
        let (work_position, work_key, _) = rows
            .iter()
            .find(|(_, _, row)| row.event_type() == "selo.proposal.work")
            .ok_or("missing queued proposal work")?;
        let mut resolution_key = b"selo/proposal/resolved/".to_vec();
        resolution_key.extend_from_slice(blake3::hash(work_key.as_bytes()).as_bytes());
        resolution_key.extend_from_slice(&0u32.to_be_bytes());
        let bad = pending_envelope(Version::INITIAL)
            .event_type("selo.proposal.resolved")
            .payload(Bytes::from_static(b"wrong-work-claim"))
            .schema_version(SchemaVersion::new(NonZeroU32::MIN))
            .build()?;
        store
            .append(
                &StreamKey::from_bytes(resolution_key),
                None,
                PendingBatch::of(&bad),
            )
            .await?;

        let mut consumer = ProposalWorkLogWorker::<GlobalSeq>::new();
        assert!(matches!(
            consumer.poll(&store, 32, 1, 1, b"publish").await,
            Err(ProposalWorkLogError::Consume(
                ProposalConsumeError::Resolution(selo_kel::ProposalResolutionError::Conflict)
            ))
        ));
        assert_ne!(consumer.cursor(), Some(*work_position));
        Ok(())
    })
}

#[test]
fn proposal_batch_keeps_earlier_wake_when_later_row_is_corrupt()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let wire = include_bytes!("corpus/multisig-icp-share-0.cesr");
        let aid = aid_from_wire(wire)?;
        let first = CommandId::new([0xE0; 16]);
        assert!(matches!(
            accept_candidate(&store, aid.clone(), first, wire.to_vec(), b"share".to_vec()).await,
            Err(ReceiveError::Decision(_))
        ));
        let broken = pending_envelope(Version::INITIAL)
            .event_type("selo.request.observed")
            .payload(Bytes::from_static(b"broken"))
            .schema_version(SchemaVersion::new(NonZeroU32::MIN))
            .build()?;
        store
            .append(
                &request_key(CommandId::new([0xE1; 16])),
                None,
                PendingBatch::of(&broken),
            )
            .await?;
        let mut worker = ProposalLogWorker::new(2, 2);
        assert!(matches!(
            worker.poll(&store, 32).await,
            Err(ProposalIndexError::Corrupt)
        ));
        let repeated = worker.poll(&store, 32).await?;
        assert_eq!(repeated.len(), 1);
        assert_eq!(repeated[0].sources, vec![first]);
        assert_eq!(worker.poll(&store, 32).await?, repeated);
        assert!(worker.record_pending(&store).await?);
        assert!(worker.acknowledge());
        assert!(matches!(
            worker.poll(&store, 32).await,
            Err(ProposalIndexError::Corrupt)
        ));
        Ok(())
    })
}

#[test]
fn proposal_checkpoint_replays_stale_schema_and_rejects_corrupt_current_schema()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let id = StreamKey::from_slice(b"selo/checkpoint/proposal-v1");
        let aid = aid_from_wire(include_bytes!("corpus/multisig-icp-share-0.cesr"))?;
        let first = CommandId::new([0xE7; 16]);
        assert!(matches!(
            accept_candidate(
                &store,
                aid.clone(),
                first,
                include_bytes!("corpus/multisig-icp-share-0.cesr").to_vec(),
                b"share".to_vec(),
            )
            .await,
            Err(ReceiveError::Decision(_))
        ));
        let (worker, status) =
            ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2, 2).await?;
        assert_eq!(status, ProposalCheckpointStatus::Absent);
        assert!(matches!(
            worker.checkpoint(&store).await,
            Err(ProposalCheckpointError::NoCursor)
        ));
        SnapshotStore::<Vec<u8>, GlobalSeq>::commit(
            &store,
            &id,
            NonZeroU32::MIN,
            GlobalSeq::INITIAL,
            &vec![0xff],
        )
        .await?;
        let (mut worker, status) =
            ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2, 2).await?;
        assert_eq!(
            status,
            ProposalCheckpointStatus::Stale {
                stored_schema: NonZeroU32::MIN
            }
        );
        assert_eq!(worker.cursor(), None);
        let wakes = worker.poll(&store, 32).await?;
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].sources, vec![first]);
        SnapshotStore::<Vec<u8>, GlobalSeq>::commit(
            &store,
            &id,
            NonZeroU32::new(2).unwrap(),
            GlobalSeq::INITIAL,
            &vec![0xff],
        )
        .await?;
        assert!(matches!(
            ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2, 2).await,
            Err(ProposalCheckpointError::Corrupt)
        ));
        Ok(())
    })
}

#[test]
fn committed_proposal_index_finds_exact_shares_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let wire = include_bytes!("corpus/multisig-icp-share-0.cesr");
        let (message, _) = EventMessage::parse(wire)?;
        let body = message.body().to_vec();
        let aid = aid_from_wire(wire)?;
        let first = CommandId::new([0xD0; 16]);
        let second = CommandId::new([0xD1; 16]);
        let malformed = CommandId::new([0xD3; 16]);
        let unsigned = CommandId::new([0xD4; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let mut index = ProposalWakeIndex::new(2, 2);
            for (command, source) in [
                (first, wire.as_slice()),
                (
                    second,
                    include_bytes!("corpus/multisig-icp-share-1.cesr").as_slice(),
                ),
            ] {
                observe_rejected_candidate(&store, &mut index, &aid, command, source, true).await?;
            }
            assert_eq!(index.sources_for(&aid, &body), vec![first, second]);
            assert!(index.sources_for(&aid, b"different event body").is_empty());
            assert!(index.sources_for(&issuer_aid()?, &body).is_empty());
            observe_rejected_candidate(
                &store,
                &mut index,
                &aid,
                malformed,
                b"not a KERI event",
                false,
            )
            .await?;
            observe_rejected_candidate(&store, &mut index, &aid, unsigned, &body, false).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                ProposalWakeIndex::rebuild(&store, 1, 2, 2).await,
                Err(ProposalIndexError::ScanLimit)
            ));
            assert!(matches!(
                ProposalWakeIndex::rebuild(&store, 100, 1, 2).await,
                Err(ProposalIndexError::Capacity)
            ));
            assert!(matches!(
                ProposalWakeIndex::rebuild(&store, 100, 2, 1).await,
                Err(ProposalIndexError::Capacity)
            ));
            let index = ProposalWakeIndex::rebuild(&store, 100, 2, 2).await?;
            let sources = index.sources_for(&aid, &body);
            assert_eq!(sources, vec![first, second]);
            let full = assemble_event_evidence(&store, &aid, &sources).await?;
            assert_eq!(full, include_bytes!("corpus/multisig-icp-full.cesr"));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xD2; 16]),
                    full,
                    b"publish".to_vec()
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
        }
        Ok(())
    })
}

#[test]
fn delayed_witness_receipt_assembles_after_restart_before_acceptance()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = aid_from_wire(include_bytes!("corpus/witness-icp-full.cesr"))?;
        let controller = CommandId::new([0xB0; 16]);
        let witness = CommandId::new([0xB1; 16]);
        let aggregate = CommandId::new([0xB2; 16]);
        let forged_witness = CommandId::new([0xB3; 16]);
        let forged_aggregate = CommandId::new([0xB4; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let partial = accept_candidate(
                &store,
                aid.clone(),
                controller,
                include_bytes!("corpus/witness-icp-controller.cesr").to_vec(),
                b"controller-share".to_vec(),
            )
            .await;
            assert!(matches!(
                partial,
                Err(ReceiveError::Decision(ref error))
                    if matches!(error.disposition(), Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. }))
            ));
            let (kel, _, _) = acceptance_streams(&aid, aggregate);
            assert!(
                store
                    .read_stream(&kel, Version::INITIAL)
                    .await?
                    .try_next()
                    .await?
                    .is_none()
            );
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let forged_receipt = accept_candidate(
                &store,
                aid.clone(),
                forged_witness,
                include_bytes!("corpus/witness-icp-forged-receipt.cesr").to_vec(),
                b"forged-witness".to_vec(),
            )
            .await;
            assert!(matches!(forged_receipt, Err(ReceiveError::Decision(_))));
            let forged_frame =
                assemble_event_evidence(&store, &aid, &[controller, forged_witness]).await?;
            let rejected = accept_candidate(
                &store,
                aid.clone(),
                forged_aggregate,
                forged_frame,
                b"publish-forged".to_vec(),
            )
            .await;
            assert!(matches!(
                rejected,
                Err(ReceiveError::Decision(ref error))
                    if matches!(error.disposition(), Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. }))
            ));
            let receipt = accept_candidate(
                &store,
                aid.clone(),
                witness,
                include_bytes!("corpus/witness-icp-receipt.cesr").to_vec(),
                b"witness-receipt".to_vec(),
            )
            .await;
            assert!(matches!(receipt, Err(ReceiveError::Decision(_))));
            let full = assemble_event_evidence(&store, &aid, &[controller, witness]).await?;
            assert_eq!(full, include_bytes!("corpus/witness-icp-full.cesr"));
            assert!(matches!(
                accept_candidate(&store, aid.clone(), aggregate, full, b"publish".to_vec()).await?,
                ReceiveOutcome::Committed(_)
            ));
            let (kel, _, _) = acceptance_streams(&aid, aggregate);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 1);
        }
        Ok(())
    })
}

#[test]
fn claimed_witness_positions_survive_proposal_checkpoint() -> Result<(), Box<dyn std::error::Error>>
{
    block_on(async {
        let directory = tempfile::tempdir()?;
        let controller_wire = include_bytes!("corpus/witness-quorum-controller.cesr");
        let (message, _) = EventMessage::parse(controller_wire)?;
        let aid = aid_from_wire(controller_wire)?;
        let controller = CommandId::new([0x91; 16]);
        let first = CommandId::new([0x92; 16]);
        let second = CommandId::new([0x93; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            for (command, wire) in [
                (controller, controller_wire.as_slice()),
                (
                    first,
                    include_bytes!("corpus/witness-quorum-receipt-0.cesr").as_slice(),
                ),
                (
                    second,
                    include_bytes!("corpus/witness-quorum-receipt-2.cesr").as_slice(),
                ),
            ] {
                assert!(matches!(
                    accept_candidate(
                        &store,
                        aid.clone(),
                        command,
                        wire.to_vec(),
                        b"probe".to_vec()
                    )
                    .await,
                    Err(ReceiveError::Decision(_))
                ));
            }
            let mut worker = ProposalLogWorker::<GlobalSeq>::new(3, 3);
            assert_eq!(worker.poll(&store, 32).await?.len(), 3);
            assert_eq!(
                worker
                    .index()
                    .claimed_witness_sources_for(&aid, message.body(), 0),
                vec![first]
            );
            assert_eq!(
                worker
                    .index()
                    .claimed_witness_sources_for(&aid, message.body(), 2),
                vec![second]
            );
            assert!(worker.record_pending(&store).await?);
            assert!(worker.acknowledge());
            worker.checkpoint(&store).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let (worker, status) =
                ProposalLogWorker::<GlobalSeq>::restore_checkpoint(&store, 3, 3).await?;
            assert_eq!(status, ProposalCheckpointStatus::Restored);
            assert_eq!(
                worker
                    .index()
                    .claimed_witness_sources_for(&aid, message.body(), 0),
                vec![first]
            );
            assert_eq!(
                worker
                    .index()
                    .claimed_witness_sources_for(&aid, message.body(), 1),
                Vec::<CommandId>::new()
            );
            assert_eq!(
                worker
                    .index()
                    .claimed_witness_sources_for(&aid, message.body(), 2),
                vec![second]
            );
        }
        Ok(())
    })
}

#[test]
fn sparse_witness_positions_meet_toad_two_but_duplicate_receipts_do_not()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = aid_from_wire(include_bytes!("corpus/witness-quorum-full.cesr"))?;
        let controller = CommandId::new([0xB5; 16]);
        let receipt_zero = CommandId::new([0xB6; 16]);
        let receipt_two = CommandId::new([0xB7; 16]);
        let incomplete = CommandId::new([0xB8; 16]);
        let aggregate = CommandId::new([0xB9; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            for (command, wire) in [
                (
                    controller,
                    include_bytes!("corpus/witness-quorum-controller.cesr").as_slice(),
                ),
                (
                    receipt_zero,
                    include_bytes!("corpus/witness-quorum-receipt-0.cesr").as_slice(),
                ),
            ] {
                assert!(matches!(
                    accept_candidate(
                        &store,
                        aid.clone(),
                        command,
                        wire.to_vec(),
                        b"observation".to_vec()
                    )
                    .await,
                    Err(ReceiveError::Decision(_))
                ));
            }
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let repeated =
                assemble_event_evidence(&store, &aid, &[controller, receipt_zero, receipt_zero])
                    .await?;
            let rejected = accept_candidate(
                &store,
                aid.clone(),
                incomplete,
                repeated,
                b"incomplete".to_vec(),
            )
            .await;
            assert!(matches!(
                rejected,
                Err(ReceiveError::Decision(ref error))
                    if error.disposition() == Disposition::Awaiting(EvidenceKind::WitnessReceipts { valid: 1, required: 2 })
            ));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    receipt_two,
                    include_bytes!("corpus/witness-quorum-receipt-2.cesr").to_vec(),
                    b"receipt-two".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let full =
                assemble_event_evidence(&store, &aid, &[receipt_two, controller, receipt_zero])
                    .await?;
            assert_eq!(full, include_bytes!("corpus/witness-quorum-full.cesr"));
            assert!(matches!(
                accept_candidate(&store, aid.clone(), aggregate, full, b"publish".to_vec()).await?,
                ReceiveOutcome::Committed(_)
            ));
            let (kel, _, _) = acceptance_streams(&aid, aggregate);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 1);
        }
        Ok(())
    })
}

#[test]
fn changed_witness_set_uses_new_receipt_after_restart() -> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = aid_from_wire(include_bytes!("corpus/witness-change-icp.cesr"))?;
        let controller = CommandId::new([0xC0; 16]);
        let old_receipt = CommandId::new([0xC1; 16]);
        let new_receipt = CommandId::new([0xC2; 16]);
        let old_aggregate = CommandId::new([0xC3; 16]);
        let accepted_aggregate = CommandId::new([0xC4; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xC5; 16]),
                    include_bytes!("corpus/witness-change-icp.cesr").to_vec(),
                    b"inception".to_vec(),
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
            for (command, wire) in [
                (
                    controller,
                    include_bytes!("corpus/witness-change-rot-controller.cesr").as_slice(),
                ),
                (
                    old_receipt,
                    include_bytes!("corpus/witness-change-rot-old-receipt.cesr").as_slice(),
                ),
            ] {
                assert!(matches!(
                    accept_candidate(
                        &store,
                        aid.clone(),
                        command,
                        wire.to_vec(),
                        b"evidence".to_vec()
                    )
                    .await,
                    Err(ReceiveError::Decision(_))
                ));
            }
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let old_frame =
                assemble_event_evidence(&store, &aid, &[controller, old_receipt]).await?;
            let old_result = accept_candidate(
                &store,
                aid.clone(),
                old_aggregate,
                old_frame,
                b"old-witness".to_vec(),
            )
            .await;
            assert!(matches!(
                old_result,
                Err(ReceiveError::Decision(ref error))
                    if error.disposition() == Disposition::Awaiting(EvidenceKind::WitnessReceipts { valid: 0, required: 1 })
            ));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    new_receipt,
                    include_bytes!("corpus/witness-change-rot-new-receipt.cesr").to_vec(),
                    b"new-receipt".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
            let full = assemble_event_evidence(&store, &aid, &[new_receipt, controller]).await?;
            assert_eq!(full, include_bytes!("corpus/witness-change-rot-full.cesr"));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    accepted_aggregate,
                    full,
                    b"rotation".to_vec()
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
            let (kel, _, _) = acceptance_streams(&aid, accepted_aggregate);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 2);
        }
        Ok(())
    })
}

#[test]
fn two_retained_controller_shares_assemble_and_accept_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = aid_from_wire(include_bytes!("corpus/multisig-icp-full.cesr"))?;
        let first = CommandId::new([0xA0; 16]);
        let second = CommandId::new([0xA1; 16]);
        let aggregate = CommandId::new([0xA2; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            for (command, wire) in [
                (
                    first,
                    include_bytes!("corpus/multisig-icp-share-0.cesr").as_slice(),
                ),
                (
                    second,
                    include_bytes!("corpus/multisig-icp-share-1.cesr").as_slice(),
                ),
            ] {
                let result = accept_candidate(
                    &store,
                    aid.clone(),
                    command,
                    wire.to_vec(),
                    b"share-observed".to_vec(),
                )
                .await;
                assert!(matches!(
                    result,
                    Err(ReceiveError::Decision(ref error))
                        if error.disposition() == Disposition::Awaiting(EvidenceKind::Signatures)
                ));
            }
            let (kel, _, _) = acceptance_streams(&aid, aggregate);
            assert!(
                store
                    .read_stream(&kel, Version::INITIAL)
                    .await?
                    .try_next()
                    .await?
                    .is_none()
            );
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let merged = assemble_controller_shares(&store, &aid, &[first, second]).await?;
            assert_eq!(merged, include_bytes!("corpus/multisig-icp-full.cesr"));
            let outcome = accept_candidate(
                &store,
                aid.clone(),
                aggregate,
                merged,
                b"publish-multisig-inception".to_vec(),
            )
            .await?;
            assert!(matches!(outcome, ReceiveOutcome::Committed(_)));
            let repeated = assemble_controller_shares(&store, &aid, &[second, first]).await?;
            assert_eq!(repeated, include_bytes!("corpus/multisig-icp-full.cesr"));
            let (kel, _, _) = acceptance_streams(&aid, aggregate);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 1);
        }
        Ok(())
    })
}

#[test]
fn controller_share_assembly_rejects_cross_body_substitution_and_duplicate_quorum()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = mnesis_inmemory::InMemoryStore::new();
        let aid = issuer_aid()?;
        let first = CommandId::new([0xA3; 16]);
        let conflicting = CommandId::new([0xA4; 16]);
        let wrong_aid = CommandId::new([0xA5; 16]);
        for (command, wire) in [
            (first, include_bytes!("corpus/issuer-ixn.cesr").as_slice()),
            (
                conflicting,
                include_bytes!("corpus/issuer-ixn-alt.cesr").as_slice(),
            ),
            (
                wrong_aid,
                include_bytes!("corpus/holder-icp.cesr").as_slice(),
            ),
        ] {
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    command,
                    wire.to_vec(),
                    b"probe".to_vec()
                )
                .await,
                Err(ReceiveError::Decision(_))
            ));
        }
        assert!(matches!(
            assemble_controller_shares(&store, &aid, &[first, conflicting]).await,
            Err(ShareAssemblyError::DifferentBody)
        ));
        assert!(matches!(
            assemble_controller_shares(&store, &aid, &[first, wrong_aid]).await,
            Err(ShareAssemblyError::WrongAid)
        ));
        assert!(matches!(
            assemble_controller_shares(&store, &aid, &[CommandId::new([0xA6; 16])]).await,
            Err(ShareAssemblyError::CorruptCandidate)
        ));
        let unclaimed = CommandId::new([0xA9; 16]);
        record_candidate(
            &store,
            &aid,
            unclaimed,
            include_bytes!("corpus/issuer-icp.cesr"),
        )
        .await?;
        assert!(matches!(
            assemble_controller_shares(&store, &aid, &[unclaimed]).await,
            Err(ShareAssemblyError::CorruptCandidate)
        ));

        let multisig = aid_from_wire(include_bytes!("corpus/multisig-icp-share-0.cesr"))?;
        let share = CommandId::new([0xA7; 16]);
        let first_wire = include_bytes!("corpus/multisig-icp-share-0.cesr");
        assert!(matches!(
            accept_candidate(
                &store,
                multisig.clone(),
                share,
                first_wire.to_vec(),
                b"share".to_vec(),
            )
            .await,
            Err(ReceiveError::Decision(_))
        ));
        let duplicate = assemble_controller_shares(&store, &multisig, &[share, share]).await?;
        assert_eq!(duplicate, first_wire);
        assert!(matches!(
            accept_candidate(
                &store,
                multisig,
                CommandId::new([0xA8; 16]),
                duplicate,
                b"publish".to_vec(),
            )
            .await,
            Err(ReceiveError::Decision(ref error))
                if error.disposition() == Disposition::Awaiting(EvidenceKind::Signatures)
        ));
        Ok(())
    })
}

#[test]
fn prior_checkpoint_restores_pending_index_and_cursor_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let later = CommandId::new([0xEA; 16]);
        let saved_cursor;
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let mut worker = PriorLogWorker::new(8);
            assert!(matches!(
                worker.checkpoint(&store).await,
                Err(PriorCheckpointError::NoCursor)
            ));
            assert!(matches!(
                receive_or_park(
                    &store,
                    aid.clone(),
                    later,
                    include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
                    b"later".to_vec(),
                )
                .await?,
                EscrowOutcome::Parked { expected_sn: 0 }
            ));
            worker.poll(&store, 32).await?;
            assert_eq!(worker.index().waiting_for(&aid, 0), vec![later]);
            saved_cursor = worker.cursor();
            worker.checkpoint(&store).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                PriorLogWorker::restore_checkpoint(&store, 0).await,
                Err(PriorCheckpointError::Corrupt)
            ));
            let (mut worker, status) = PriorLogWorker::restore_checkpoint(&store, 8).await?;
            assert_eq!(status, PriorCheckpointStatus::Restored);
            assert_eq!(worker.cursor(), saved_cursor);
            assert_eq!(worker.index().waiting_for(&aid, 0), vec![later]);
            accept_candidate(
                &store,
                aid.clone(),
                CommandId::new([0xEB; 16]),
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"first".to_vec(),
            )
            .await?;
            worker.poll(&store, 64).await?;
            worker.poll(&store, 64).await?;
            assert!(worker.index().waiting_for(&aid, 0).is_empty());
            worker.checkpoint(&store).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let (mut worker, status) = PriorLogWorker::restore_checkpoint(&store, 8).await?;
            assert_eq!(status, PriorCheckpointStatus::Restored);
            assert!(worker.index().waiting_for(&aid, 0).is_empty());
            assert_eq!(worker.poll(&store, 64).await?, 0);
            let (kel, _, _) = acceptance_streams(&aid, later);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 2);
        }
        Ok(())
    })
}

#[test]
fn stale_checkpoint_replays_but_corrupt_same_schema_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let id = StreamKey::from_slice(b"selo/checkpoint/prior-v1");
        let aid = issuer_aid()?;
        let command = CommandId::new([0xEC; 16]);
        receive_or_park(
            &store,
            aid.clone(),
            command,
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"later".to_vec(),
        )
        .await?;
        let (worker, status) = PriorLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2).await?;
        assert_eq!(status, PriorCheckpointStatus::Absent);
        assert_eq!(worker.cursor(), None);
        SnapshotStore::<Vec<u8>, GlobalSeq>::commit(
            &store,
            &id,
            NonZeroU32::new(2).unwrap(),
            GlobalSeq::INITIAL,
            &vec![0xff],
        )
        .await?;
        let (mut worker, status) =
            PriorLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2).await?;
        assert_eq!(
            status,
            PriorCheckpointStatus::Stale {
                stored_schema: NonZeroU32::new(2).unwrap()
            }
        );
        assert_eq!(worker.cursor(), None);
        worker.poll(&store, 32).await?;
        assert_eq!(worker.index().waiting_for(&aid, 0), vec![command]);
        SnapshotStore::<Vec<u8>, GlobalSeq>::commit(
            &store,
            &id,
            NonZeroU32::MIN,
            GlobalSeq::INITIAL,
            &vec![0xff],
        )
        .await?;
        assert!(matches!(
            PriorLogWorker::<GlobalSeq>::restore_checkpoint(&store, 2).await,
            Err(PriorCheckpointError::Corrupt)
        ));
        Ok(())
    })
}

#[test]
fn committed_log_worker_redrives_prior_after_restart_without_a_manual_wake()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let later = CommandId::new([0xE4; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let parked = receive_or_park(
                &store,
                aid.clone(),
                later,
                include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
                b"publish-ixn".to_vec(),
            )
            .await?;
            assert!(matches!(parked, EscrowOutcome::Parked { expected_sn: 0 }));
            let mut worker = PriorLogWorker::new(8);
            assert!(matches!(
                worker.poll(&store, 0).await,
                Err(EscrowError::ScanLimit)
            ));
            assert_eq!(worker.cursor(), None);
            poll_prior_in_single_rows(&mut worker, &store).await?;
            assert_eq!(worker.index().waiting_for(&aid, 0), vec![later]);
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            accept_candidate(
                &store,
                aid.clone(),
                CommandId::new([0xE5; 16]),
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"publish-icp".to_vec(),
            )
            .await?;
            let mut worker = PriorLogWorker::new(8);
            poll_prior_in_single_rows(&mut worker, &store).await?;
            assert!(worker.index().waiting_for(&aid, 0).is_empty());
            let (kel, _, _) = acceptance_streams(&aid, later);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 2);
            let mut restarted = PriorLogWorker::new(8);
            poll_prior_in_single_rows(&mut restarted, &store).await?;
            assert!(restarted.index().waiting_for(&aid, 0).is_empty());
            let repeated: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(repeated.len(), 2);
        }
        Ok(())
    })
}

#[test]
fn live_worker_poll_wakes_only_after_a_committed_predecessor()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = mnesis_inmemory::InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0xE7; 16]);
        receive_or_park(
            &store,
            aid.clone(),
            command,
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        let mut worker = PriorLogWorker::new(8);
        assert!(worker.poll(&store, 32).await? > 0);
        assert_eq!(worker.index().waiting_for(&aid, 0), vec![command]);
        assert_eq!(worker.poll(&store, 32).await?, 0);
        accept_candidate(
            &store,
            aid.clone(),
            CommandId::new([0xE8; 16]),
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"inception".to_vec(),
        )
        .await?;
        assert!(worker.poll(&store, 32).await? > 0);
        worker.poll(&store, 32).await?;
        assert!(worker.index().waiting_for(&aid, 0).is_empty());
        let (_, marker, outbox) = acceptance_streams(&aid, command);
        for key in [marker, outbox] {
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

fn aid_from_wire(wire: &[u8]) -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(wire)?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

#[test]
fn prior_index_wakes_only_the_matching_aid_and_missing_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = mnesis_inmemory::InMemoryStore::new();
        let issuer = issuer_aid()?;
        let holder = aid_from_wire(include_bytes!("corpus/holder-icp.cesr"))?;
        let issuer_first = CommandId::new([0xE0; 16]);
        let issuer_later = CommandId::new([0xE2; 16]);
        let holder_later = CommandId::new([0xE3; 16]);
        let first = accept_candidate(
            &store,
            issuer.clone(),
            issuer_first,
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"issuer-first".to_vec(),
        )
        .await?;
        assert!(matches!(first, ReceiveOutcome::Committed(_)));
        let later = receive_or_park(
            &store,
            issuer.clone(),
            issuer_later,
            include_bytes!("corpus/issuer-ixn-2.cesr").to_vec(),
            b"issuer-later".to_vec(),
        )
        .await?;
        assert!(matches!(later, EscrowOutcome::Parked { expected_sn: 1 }));
        let holder_wait = receive_or_park(
            &store,
            holder.clone(),
            holder_later,
            include_bytes!("corpus/holder-ixn.cesr").to_vec(),
            b"holder-later".to_vec(),
        )
        .await?;
        assert!(matches!(
            holder_wait,
            EscrowOutcome::Parked { expected_sn: 0 }
        ));
        assert!(matches!(
            PriorWakeIndex::rebuild(&store, 30, 1).await,
            Err(EscrowError::ScanLimit)
        ));
        assert!(matches!(
            PriorWakeIndex::rebuild(&store, 1, 2).await,
            Err(EscrowError::ScanLimit)
        ));
        let mut index = PriorWakeIndex::rebuild(&store, 30, 2).await?;
        assert_eq!(index.waiting_for(&issuer, 1), vec![issuer_later]);
        assert_eq!(index.waiting_for(&holder, 0), vec![holder_later]);
        assert!(index.waiting_for(&issuer, 0).is_empty());
        assert!(index.waiting_for(&holder, 1).is_empty());

        let missing = accept_candidate(
            &store,
            issuer.clone(),
            CommandId::new([0xE1; 16]),
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"issuer-middle".to_vec(),
        )
        .await?;
        assert!(matches!(missing, ReceiveOutcome::Committed(_)));
        for command in index.waiting_for(&issuer, 1) {
            let result = redrive_prior(&store, issuer.clone(), command).await?;
            assert!(matches!(
                result,
                RedriveOutcome::Accepted(ReceiveOutcome::Committed(_))
            ));
            let rows: Vec<_> = store
                .read_stream(&pending_stream(command), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            index.observe(&pending_stream(command), &rows[1])?;
        }
        assert!(index.waiting_for(&issuer, 1).is_empty());
        assert_eq!(index.waiting_for(&holder, 0), vec![holder_later]);
        Ok(())
    })
}

#[test]
fn request_observed_before_parking_is_recovered_from_the_committed_log()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let later = CommandId::new([0xD3; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let rejected = accept_candidate(
                &store,
                aid.clone(),
                later,
                include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
                b"later-intent".to_vec(),
            )
            .await;
            assert!(matches!(rejected, Err(selo_kel::ReceiveError::Decision(_))));
            let pending: Vec<_> = store
                .read_stream(&pending_stream(later), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(pending.is_empty());
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                observed_request_ids(&store, 1, 2).await,
                Err(EscrowError::ScanLimit)
            ));
            assert!(matches!(
                observed_request_ids(&store, 8, 0).await,
                Err(EscrowError::ScanLimit)
            ));
            let ids = observed_request_ids(&store, 8, 2).await?;
            assert_eq!(ids, vec![later]);
            let recovered = recover_request(&store, later).await?;
            assert!(matches!(
                recovered,
                EscrowOutcome::Parked { expected_sn: 0 }
            ));
            let pending: Vec<_> = store
                .read_stream(&pending_stream(later), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].event_type(), "selo.pending.prior");
        }
        Ok(())
    })
}

#[test]
fn resolved_pending_fact_without_a_committed_command_marker_is_corrupt()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = mnesis_inmemory::InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0xD4; 16]);
        let parked = receive_or_park(
            &store,
            aid.clone(),
            command,
            include_bytes!("corpus/issuer-ixn.cesr").to_vec(),
            b"intent".to_vec(),
        )
        .await?;
        assert!(matches!(parked, EscrowOutcome::Parked { expected_sn: 0 }));
        let mut payload = aid.as_ref().to_vec();
        payload.push(0);
        let forged = pending_envelope(mnesis::version!(2))
            .event_type("selo.pending.resolved")
            .payload(Bytes::from(payload))
            .build()?;
        store
            .append(
                &pending_stream(command),
                Some(Version::INITIAL),
                PendingBatch::of(&forged),
            )
            .await?;
        let result = redrive_prior(&store, aid, command).await;
        assert!(matches!(result, Err(EscrowError::Corrupt)));
        Ok(())
    })
}

#[test]
fn out_of_order_signed_event_survives_restart_and_redrives_only_after_prior()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let later = CommandId::new([0xD1; 16]);
        let first = CommandId::new([0xD0; 16]);
        let ixn = include_bytes!("corpus/issuer-ixn.cesr").to_vec();
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let parked = receive_or_park(
                &store,
                aid.clone(),
                later,
                ixn.clone(),
                b"publish-ixn".to_vec(),
            )
            .await?;
            assert!(matches!(parked, EscrowOutcome::Parked { expected_sn: 0 }));
            let pending: Vec<_> = store
                .read_stream(&pending_stream(later), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(pending.len(), 1);
            let (_, marker, outbox) = acceptance_streams(&aid, later);
            for key in [marker, outbox] {
                let rows: Vec<_> = store
                    .read_stream(&key, Version::INITIAL)
                    .await?
                    .try_collect()
                    .await?;
                assert!(rows.is_empty());
            }
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let waiting = redrive_prior(&store, aid.clone(), later).await?;
            assert!(matches!(waiting, RedriveOutcome::StillWaiting));
            let accepted = accept_candidate(
                &store,
                aid.clone(),
                first,
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"publish-icp".to_vec(),
            )
            .await?;
            assert!(matches!(accepted, ReceiveOutcome::Committed(_)));
            let redriven = redrive_prior(&store, aid.clone(), later).await?;
            assert!(matches!(
                redriven,
                RedriveOutcome::Accepted(ReceiveOutcome::Committed(_))
            ));
            let again = redrive_prior(&store, aid.clone(), later).await?;
            assert!(matches!(again, RedriveOutcome::AlreadyResolved));
            let pending: Vec<_> = store
                .read_stream(&pending_stream(later), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(pending.len(), 2);
            assert_eq!(pending[1].event_type(), "selo.pending.resolved");
            let (kel, _, _) = acceptance_streams(&aid, later);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 2);
            assert_eq!(accepted[1].payload(), ixn);
        }
        Ok(())
    })
}
