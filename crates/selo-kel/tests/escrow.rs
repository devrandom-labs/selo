use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_store::RawEventStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use selo_kel::{
    CommandId, EscrowError, EscrowOutcome, PriorLogWorker, PriorWakeIndex, ReceiveOutcome,
    RedriveOutcome, accept_candidate, acceptance_streams, observed_request_ids, pending_stream,
    receive_or_park, recover_request, redrive_prior,
};
use selo_naming::Aid;

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    aid_from_wire(include_bytes!("corpus/issuer-icp.cesr"))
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
            worker.poll(&store, 32).await?;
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
            worker.poll(&store, 64).await?;
            worker.poll(&store, 64).await?;
            assert!(worker.index().waiting_for(&aid, 0).is_empty());
            let (kel, _, _) = acceptance_streams(&aid, later);
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 2);
            let mut restarted = PriorLogWorker::new(8);
            restarted.poll(&store, 64).await?;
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
