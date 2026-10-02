use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use mnesis_store::{RawEventStore, SchemaVersion};
use selo_kel::{
    CommandId, ReceiveError, ReceiveOutcome, accept_candidate, acceptance_streams, candidate_stream,
};
use selo_naming::Aid;
use std::num::NonZeroU32;

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(include_bytes!("corpus/issuer-icp.cesr"))?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

#[test]
fn duplicate_delivery_recovers_the_committed_command_without_new_effects()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0x41; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let first = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"announce".to_vec(),
        )
        .await?;
        assert!(matches!(first, ReceiveOutcome::Committed(_)));
        let repeated = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"announce".to_vec(),
        )
        .await?;
        assert!(matches!(repeated, ReceiveOutcome::PreviouslyCommitted));
        let (kel, marker, intent) = acceptance_streams(&aid, command);
        for key in [kel, marker, intent, candidate_stream(&aid, command)] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
        }
        let collision = accept_candidate(
            &store,
            aid,
            command,
            wire.to_vec(),
            b"changed-intent".to_vec(),
        )
        .await;
        assert!(matches!(collision, Err(ReceiveError::CommandIdCollision)));
        Ok(())
    })
}

#[test]
fn invalid_outgoing_intent_is_a_terminal_input_error_not_an_ambiguous_commit()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0x61; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let result =
            accept_candidate(&store, aid.clone(), command, wire.to_vec(), Vec::new()).await;
        assert!(matches!(
            result,
            Err(ReceiveError::Append(
                selo_kel::AppendAcceptanceError::EmptyIntent
            ))
        ));
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        let evidence: Vec<_> = store
            .read_stream(&candidate_stream(&aid, command), Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(evidence.len(), 1);
        Ok(())
    })
}

#[test]
fn rejected_command_cannot_reuse_its_id_with_a_different_intent()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0x62; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr").to_vec();
        let first = accept_candidate(&store, aid.clone(), command, wire.clone(), Vec::new()).await;
        assert!(matches!(
            first,
            Err(ReceiveError::Append(
                selo_kel::AppendAcceptanceError::EmptyIntent
            ))
        ));
        let second =
            accept_candidate(&store, aid.clone(), command, wire, b"changed".to_vec()).await;
        assert!(matches!(second, Err(ReceiveError::CommandIdCollision)));
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        Ok(())
    })
}

#[test]
fn rejected_command_claim_survives_fjall_restart() -> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0x63; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr").to_vec();
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let first =
                accept_candidate(&store, aid.clone(), command, wire.clone(), Vec::new()).await;
            assert!(matches!(
                first,
                Err(ReceiveError::Append(
                    selo_kel::AppendAcceptanceError::EmptyIntent
                ))
            ));
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let repeated =
                accept_candidate(&store, aid.clone(), command, wire.clone(), Vec::new()).await;
            assert!(matches!(
                repeated,
                Err(ReceiveError::Append(
                    selo_kel::AppendAcceptanceError::EmptyIntent
                ))
            ));
            let changed = accept_candidate(&store, aid, command, wire, b"different".to_vec()).await;
            assert!(matches!(changed, Err(ReceiveError::CommandIdCollision)));
        }
        Ok(())
    })
}

#[test]
fn rejected_command_id_cannot_be_rebound_to_another_aid() -> Result<(), Box<dyn std::error::Error>>
{
    block_on(async {
        let store = InMemoryStore::new();
        let issuer = issuer_aid()?;
        let (holder_message, _) = EventMessage::parse(include_bytes!("corpus/holder-icp.cesr"))?;
        let holder = Aid::new(match holder_message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let command = CommandId::new([0x64; 16]);
        let wire = include_bytes!("corpus/issuer-ixn.cesr").to_vec();
        let first =
            accept_candidate(&store, issuer, command, wire.clone(), b"intent".to_vec()).await;
        assert!(matches!(first, Err(ReceiveError::Decision(_))));
        let second =
            accept_candidate(&store, holder.clone(), command, wire, b"intent".to_vec()).await;
        assert!(matches!(second, Err(ReceiveError::CommandIdCollision)));
        let rows: Vec<_> = store
            .read_stream(&candidate_stream(&holder, command), Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert!(rows.is_empty());
        Ok(())
    })
}

#[test]
fn restart_after_commit_before_delivery_recovers_exact_outbox()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0x71; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let outcome = accept_candidate(
                &store,
                aid.clone(),
                command,
                wire.to_vec(),
                b"deliver-after-restart".to_vec(),
            )
            .await?;
            assert!(matches!(outcome, ReceiveOutcome::Committed(_)));
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let outcome = accept_candidate(
                &store,
                aid.clone(),
                command,
                wire.to_vec(),
                b"deliver-after-restart".to_vec(),
            )
            .await?;
            assert!(matches!(outcome, ReceiveOutcome::PreviouslyCommitted));
            let (_, _, outbox) = acceptance_streams(&aid, command);
            let rows: Vec<_> = store
                .read_stream(&outbox, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].payload(), b"deliver-after-restart");
            let restored = selo_kel::load_kel(&store, aid).await?;
            assert_eq!(restored.version(), Some(Version::INITIAL));
        }
        Ok(())
    })
}

#[test]
fn losing_fork_remains_evidence_after_the_canonical_head_advances()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let icp = include_bytes!("corpus/issuer-icp.cesr");
        let ixn = include_bytes!("corpus/issuer-ixn.cesr");
        let fork = include_bytes!("corpus/issuer-ixn-alt.cesr");
        accept_candidate(
            &store,
            aid.clone(),
            CommandId::new([0x51; 16]),
            icp.to_vec(),
            b"incept".to_vec(),
        )
        .await?;
        accept_candidate(
            &store,
            aid.clone(),
            CommandId::new([0x52; 16]),
            ixn.to_vec(),
            b"interact".to_vec(),
        )
        .await?;
        let losing_id = CommandId::new([0x53; 16]);
        let outcome = accept_candidate(
            &store,
            aid.clone(),
            losing_id,
            fork.to_vec(),
            b"fork".to_vec(),
        )
        .await;
        assert!(matches!(outcome, Err(ReceiveError::Decision(_))));
        let rows: Vec<_> = store
            .read_stream(&candidate_stream(&aid, losing_id), Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].payload(), fork);
        let (kel, _, _) = acceptance_streams(&aid, losing_id);
        let accepted: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[1].payload(), ixn);
        Ok(())
    })
}

#[test]
fn unsupported_accepted_fact_schema_fails_closed_on_rehydration()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let (kel, _, _) = acceptance_streams(&aid, CommandId::new([0x91; 16]));
        let foreign = pending_envelope(Version::INITIAL)
            .event_type("selo.kel.accepted")
            .payload(Bytes::from_static(include_bytes!("corpus/issuer-icp.cesr")))
            .schema_version(SchemaVersion::new(
                NonZeroU32::new(2).ok_or("invalid schema")?,
            ))
            .build()?;
        store.append(&kel, None, PendingBatch::of(&foreign)).await?;
        let result = selo_kel::load_kel(&store, aid).await;
        assert!(matches!(
            result,
            Err(selo_kel::LoadKelError::UnsupportedSchemaVersion(2))
        ));
        Ok(())
    })
}

#[test]
#[ignore = "blocked on a published CESR release containing A01 basic-prefix validation"]
fn basic_prefix_cannot_be_controlled_by_an_unrelated_signed_key()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let wire = include_bytes!("corpus/invalid-basic-key.cesr");
        let aid = Aid::new("DEPIjjhH8mxoUqbrIeKv0mWS1Nj-K8Z0ikpuehf6t7Kf")?;
        let store = InMemoryStore::new();
        let command = CommandId::new([0xA9; 16]);
        let outcome = accept_candidate(
            &store,
            aid.clone(),
            command,
            wire.to_vec(),
            b"forged-identity".to_vec(),
        )
        .await;
        assert!(
            matches!(outcome, Err(ReceiveError::Decision(_))),
            "forged basic inception outcome: {outcome:?}"
        );
        let (kel, marker, outbox) = acceptance_streams(&aid, command);
        for key in [kel, marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        Ok(())
    })
}

#[test]
fn acceptance_future_is_send_for_an_async_bombay_interpreter()
-> Result<(), Box<dyn std::error::Error>> {
    fn requires_send<T: Send>(_: T) {}

    let store = InMemoryStore::new();
    let future = accept_candidate(
        &store,
        issuer_aid()?,
        CommandId::new([0xAA; 16]),
        include_bytes!("corpus/issuer-icp.cesr").to_vec(),
        b"intent".to_vec(),
    );
    requires_send(future);
    Ok(())
}
