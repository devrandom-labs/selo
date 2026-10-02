use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_store::RawEventStore;
use mnesis_store::envelope::pending_envelope;
use mnesis_store::import::{AtomicAppend, PlannedAppend};
use selo_kel::{
    CommandId, DeliveryError, DeliveryOutcome, KelError, LoadKelError, accept_candidate,
    acceptance_streams, deliver_intent, receipt_stream,
};
use selo_naming::Aid;

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(include_bytes!("corpus/issuer-icp.cesr"))?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

#[test]
fn committed_intent_delivers_once_and_receipt_survives_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0xD1; 16]);
        let calls = Arc::new(AtomicUsize::new(0));
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let missing = deliver_intent(&store, command, |_, _| async {
                Ok::<_, std::io::Error>(b"sink-ack".to_vec())
            })
            .await;
            assert!(matches!(
                missing,
                Err(selo_kel::DeliveryError::MissingIntent)
            ));
            accept_candidate(
                &store,
                aid.clone(),
                command,
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"publish".to_vec(),
            )
            .await?;
            let (_, _, outbox) = acceptance_streams(&aid, command);
            let rows: Vec<_> = store
                .read_stream(&outbox, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 1);
            let counted = Arc::clone(&calls);
            let delivered = deliver_intent(&store, command, move |seen, payload| async move {
                assert_eq!(seen, command);
                assert_eq!(payload.as_ref(), b"publish");
                counted.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::io::Error>(b"sink-ack".to_vec())
            })
            .await?;
            assert!(matches!(delivered, DeliveryOutcome::Recorded(_)));
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let counted = Arc::clone(&calls);
            let repeated = deliver_intent(&store, command, move |_, _| async move {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::io::Error>(b"different".to_vec())
            })
            .await?;
            assert!(matches!(repeated, DeliveryOutcome::PreviouslyRecorded));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let receipt: Vec<_> = store
                .read_stream(&receipt_stream(command), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(receipt.len(), 1);
            assert_eq!(receipt[0].event_type(), "selo.intent.delivered");
            assert_eq!(&receipt[0].payload()[32..], b"sink-ack");
        }
        Ok(())
    })
}

#[test]
fn sink_ack_loss_replays_idempotently_before_receipt_is_recorded()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0xD2; 16]);
        let effects = Arc::new(Mutex::new(HashSet::new()));
        {
            let store = FjallStore::builder(directory.path()).open()?;
            accept_candidate(
                &store,
                aid,
                command,
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"publish".to_vec(),
            )
            .await?;
            let observed = Arc::clone(&effects);
            let failed = deliver_intent(&store, command, move |seen, _| async move {
                observed.lock().expect("effect set lock").insert(seen);
                Err::<Vec<u8>, _>(std::io::Error::other("reply lost after effect"))
            })
            .await;
            assert!(matches!(failed, Err(selo_kel::DeliveryError::Sink(_))));
            let rows: Vec<_> = store
                .read_stream(&receipt_stream(command), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let observed = Arc::clone(&effects);
            let recovered = deliver_intent(&store, command, move |seen, payload| async move {
                assert_eq!(payload.as_ref(), b"publish");
                observed.lock().expect("effect set lock").insert(seen);
                Ok::<_, std::io::Error>(b"sink-ack".to_vec())
            })
            .await?;
            assert!(matches!(recovered, DeliveryOutcome::Recorded(_)));
            assert_eq!(effects.lock().expect("effect set lock").len(), 1);
        }
        Ok(())
    })
}

#[test]
fn invalid_accepted_kel_blocks_committed_intent_before_sink_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0xD3; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            accept_candidate(
                &store,
                aid.clone(),
                command,
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"publish".to_vec(),
            )
            .await?;
            let (kel, _, _) = acceptance_streams(&aid, command);
            let corrupt = PlannedAppend {
                target: kel,
                expected_version: Some(Version::INITIAL),
                head: pending_envelope(mnesis::version!(2))
                    .event_type("selo.kel.accepted")
                    .payload(Bytes::from_static(b"invalid accepted frame"))
                    .build()?,
                tail: Vec::new(),
            };
            assert!(store.atomic_append_many(&[corrupt]).await?.is_some());
        }
        let store = FjallStore::builder(directory.path()).open()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let result = deliver_intent(&store, command, move |_, _| async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::io::Error>(b"sink-ack".to_vec())
        })
        .await;
        assert!(matches!(
            result,
            Err(DeliveryError::UntrustedKel(LoadKelError::Decision(
                KelError::Wire(_)
            )))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let receipts: Vec<_> = store
            .read_stream(&receipt_stream(command), Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert!(receipts.is_empty());
        Ok(())
    })
}

#[test]
fn orphan_outbox_without_command_marker_never_calls_sink() -> Result<(), Box<dyn std::error::Error>>
{
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let command = CommandId::new([0xD4; 16]);
        let aid = issuer_aid()?;
        let (_, _, outbox) = acceptance_streams(&aid, command);
        let forged = PlannedAppend {
            target: outbox,
            expected_version: None,
            head: pending_envelope(Version::INITIAL)
                .event_type("selo.intent.pending")
                .payload(Bytes::from_static(b"publish"))
                .build()?,
            tail: Vec::new(),
        };
        assert!(store.atomic_append_many(&[forged]).await?.is_some());
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let result = deliver_intent(&store, command, move |_, _| async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::io::Error>(b"sink-ack".to_vec())
        })
        .await;
        assert!(matches!(result, Err(DeliveryError::MissingMarker)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        Ok(())
    })
}

#[test]
fn marker_with_valid_aid_but_unrelated_accepted_wire_cannot_deliver()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let aid = issuer_aid()?;
        let accepted_command = CommandId::new([0xD5; 16]);
        let forged_command = CommandId::new([0xD6; 16]);
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        accept_candidate(
            &store,
            aid.clone(),
            accepted_command,
            wire.to_vec(),
            b"original".to_vec(),
        )
        .await?;
        let (message, _) = EventMessage::parse(wire)?;
        let intent = b"publish";
        let mut claim = Vec::new();
        claim.extend_from_slice(aid.as_ref());
        claim.push(0);
        claim.extend_from_slice(message.event().said().to_qb64().as_bytes());
        claim.push(0);
        claim.extend_from_slice(&[0x7F; 32]);
        claim.extend_from_slice(blake3::hash(intent).as_bytes());
        let (_, marker, outbox) = acceptance_streams(&aid, forged_command);
        let forged = [
            PlannedAppend {
                target: marker,
                expected_version: None,
                head: pending_envelope(Version::INITIAL)
                    .event_type("selo.command.accepted")
                    .payload(Bytes::from(claim))
                    .build()?,
                tail: Vec::new(),
            },
            PlannedAppend {
                target: outbox,
                expected_version: None,
                head: pending_envelope(Version::INITIAL)
                    .event_type("selo.intent.pending")
                    .payload(Bytes::from_static(intent))
                    .build()?,
                tail: Vec::new(),
            },
        ];
        assert!(store.atomic_append_many(&forged).await?.is_some());
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let result = deliver_intent(&store, forged_command, move |_, _| async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::io::Error>(b"sink-ack".to_vec())
        })
        .await;
        assert!(matches!(result, Err(DeliveryError::UnboundMarker)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        Ok(())
    })
}
