use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::{AggregateRoot, Version};
use mnesis_inmemory::InMemoryStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use mnesis_store::import::AtomicAppendError;
use mnesis_store::{RawEventStore, SchemaVersion};
use selo_kel::{
    AppendAcceptanceError, CommandId, CommandResolution, KelAggregate, KelState,
    acceptance_streams, append_acceptance, candidate_stream, load_kel, reconcile_command,
    record_candidate,
};
use selo_naming::Aid;
use std::num::NonZeroU32;

#[test]
fn accepted_event_command_identity_and_outgoing_intent_commit_together()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let (message, _) = EventMessage::parse(wire)?;
        let aid = Aid::new(match message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let root = AggregateRoot::<KelAggregate>::new(aid);
        let accepted = KelAggregate::decide(&root, wire.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty decision")?;
        let command = CommandId::new([0xA1; 16]);
        let store = InMemoryStore::new();
        let position =
            append_acceptance(&store, &root, &accepted, command, b"send-receipt".to_vec()).await?;
        let (kel, commands, intents) = acceptance_streams(root.id(), command);
        let kel_events: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        let command_events: Vec<_> = store
            .read_stream(&commands, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        let intent_events: Vec<_> = store
            .read_stream(&intents, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(kel_events.len(), 1);
        assert_eq!(kel_events[0].payload(), wire);
        assert_eq!(command_events.len(), 1);
        assert_eq!(intent_events.len(), 1);
        assert_eq!(intent_events[0].payload(), b"send-receipt");
        assert_eq!(position.as_u64(), 3);
        assert_eq!(
            reconcile_command(&store, root.id(), command, &accepted, b"send-receipt").await?,
            CommandResolution::Matches
        );
        assert_eq!(
            reconcile_command(&store, root.id(), command, &accepted, b"other-intent").await?,
            CommandResolution::Different
        );
        assert_eq!(
            reconcile_command(
                &store,
                root.id(),
                CommandId::new([0xB1; 16]),
                &accepted,
                b"send-receipt"
            )
            .await?,
            CommandResolution::Missing
        );
        assert!(matches!(root.state(), KelState::Empty));
        Ok(())
    })
}

#[test]
fn foreign_command_marker_schema_cannot_claim_a_prior_commit()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let (message, _) = EventMessage::parse(wire)?;
        let aid = Aid::new(match message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let root = AggregateRoot::<KelAggregate>::new(aid);
        let accepted = KelAggregate::decide(&root, wire.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty decision")?;
        let command = CommandId::new([0xF1; 16]);
        let original = InMemoryStore::new();
        append_acceptance(&original, &root, &accepted, command, b"intent".to_vec()).await?;
        let (_, marker, _) = acceptance_streams(root.id(), command);
        let mut original_rows = original.read_stream(&marker, Version::INITIAL).await?;
        let row = original_rows.try_next().await?.ok_or("missing marker")?;
        let foreign = pending_envelope(Version::INITIAL)
            .event_type("selo.command.accepted")
            .payload(Bytes::copy_from_slice(row.payload()))
            .schema_version(SchemaVersion::new(
                NonZeroU32::new(2).ok_or("invalid schema")?,
            ))
            .build()?;
        let foreign_store = InMemoryStore::new();
        foreign_store
            .append(&marker, None, PendingBatch::of(&foreign))
            .await?;
        assert_eq!(
            reconcile_command(&foreign_store, root.id(), command, &accepted, b"intent").await?,
            CommandResolution::Different
        );
        Ok(())
    })
}

#[test]
fn competing_signed_events_survive_canonical_head_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let icp = include_bytes!("corpus/issuer-icp.cesr");
        let ixn = include_bytes!("corpus/issuer-ixn.cesr");
        let alternate = include_bytes!("corpus/issuer-ixn-alt.cesr");
        let (seed, _) = EventMessage::parse(icp)?;
        let aid = Aid::new(match seed.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let (first_ixn, _) = EventMessage::parse(ixn)?;
        let (other_ixn, _) = EventMessage::parse(alternate)?;
        assert_ne!(first_ixn.event().said(), other_ixn.event().said());
        let mut root = AggregateRoot::<KelAggregate>::new(aid);
        let inception = KelAggregate::decide(&root, icp.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty inception")?;
        let store = InMemoryStore::new();
        append_acceptance(
            &store,
            &root,
            &inception,
            CommandId::new([0x10; 16]),
            b"announce".to_vec(),
        )
        .await?;
        root.replay(Version::INITIAL, &inception)?;
        let first_id = CommandId::new([0x11; 16]);
        let other_id = CommandId::new([0x12; 16]);
        record_candidate(&store, root.id(), first_id, ixn).await?;
        record_candidate(&store, root.id(), other_id, alternate).await?;
        let first = KelAggregate::decide(&root, ixn.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty first")?;
        let other = KelAggregate::decide(&root, alternate.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty other")?;
        append_acceptance(&store, &root, &first, first_id, b"first".to_vec()).await?;
        let conflict = append_acceptance(&store, &root, &other, other_id, b"other".to_vec()).await;
        assert!(matches!(
            conflict,
            Err(AppendAcceptanceError::Atomic(AtomicAppendError::Conflict {
                index: 0,
                ..
            }))
        ));
        for (id, expected) in [(first_id, ixn.as_slice()), (other_id, alternate.as_slice())] {
            let key = candidate_stream(root.id(), id);
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].payload(), expected);
        }
        let (kel, _, _) = acceptance_streams(root.id(), first_id);
        let rows: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].payload(), ixn);
        Ok(())
    })
}

#[test]
fn reused_command_id_rolls_back_the_kel_append_and_intent() -> Result<(), Box<dyn std::error::Error>>
{
    block_on(async {
        let icp = include_bytes!("corpus/issuer-icp.cesr");
        let ixn = include_bytes!("corpus/issuer-ixn.cesr");
        let (message, _) = EventMessage::parse(icp)?;
        let aid = Aid::new(match message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let mut root = AggregateRoot::<KelAggregate>::new(aid);
        let first = KelAggregate::decide(&root, icp.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty inception")?;
        let store = InMemoryStore::new();
        let command = CommandId::new([0xA1; 16]);
        append_acceptance(&store, &root, &first, command, b"first-intent".to_vec()).await?;
        root.replay(Version::INITIAL, &first)?;
        let second = KelAggregate::decide(&root, ixn.to_vec())?
            .into_iter()
            .next()
            .ok_or("empty interaction")?;
        let failure =
            append_acceptance(&store, &root, &second, command, b"replayed-intent".to_vec()).await;
        assert!(matches!(
            failure,
            Err(AppendAcceptanceError::Atomic(AtomicAppendError::Conflict {
                index: 1,
                ..
            }))
        ));
        let (kel, _, intent) = acceptance_streams(root.id(), command);
        let kel_rows: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        let intent_rows: Vec<_> = store
            .read_stream(&intent, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(kel_rows.len(), 1);
        assert_eq!(kel_rows[0].payload(), icp);
        assert_eq!(intent_rows.len(), 1);
        assert_eq!(intent_rows[0].payload(), b"first-intent");
        assert_eq!(
            reconcile_command(&store, root.id(), command, &second, b"replayed-intent").await?,
            CommandResolution::Different
        );
        let fresh_command = CommandId::new([0xA2; 16]);
        let position = append_acceptance(
            &store,
            &root,
            &second,
            fresh_command,
            b"second-intent".to_vec(),
        )
        .await?;
        assert_eq!(position.as_u64(), 6);
        let kel_rows: Vec<_> = store
            .read_stream(&kel, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(kel_rows.len(), 2);
        assert_eq!(kel_rows[1].payload(), ixn);
        let restored = load_kel(&store, root.id().clone()).await?;
        assert_eq!(restored.version(), Some(mnesis::version!(2)));
        let KelState::Live(snapshot) = restored.state() else {
            return Err("restored KEL is not live".into());
        };
        assert_eq!(snapshot.view().sn().value(), 1);
        Ok(())
    })
}
