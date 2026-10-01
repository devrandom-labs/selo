use futures::TryStreamExt;
use futures::executor::block_on;
use keri::{Disposition, EvidenceKind, Rejection};
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_store::RawEventStore;
use selo_kel::{
    CommandId, KelError, KelState, ReceiveError, ReceiveOutcome, accept_candidate,
    acceptance_streams, assemble_event_evidence, candidate_stream, load_kel,
};
use selo_naming::Aid;

fn aid_from_wire(wire: &[u8]) -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(wire)?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

async fn observe_rejected(store: &FjallStore, aid: &Aid, id: u8, wire: &[u8]) {
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            CommandId::new([id; 16]),
            wire.to_vec(),
            b"publish".to_vec(),
        )
        .await,
        Err(ReceiveError::Decision(_))
    ));
}

async fn observe_initial_rekey(
    store: &FjallStore,
    aid: &Aid,
    icp: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            CommandId::new([0xA0; 16]),
            icp.to_vec(),
            b"publish".to_vec(),
        )
        .await?,
        ReceiveOutcome::Committed(_)
    ));
    for (id, wire) in [
        (
            0xA1,
            include_bytes!("corpus/group-rekey-rot-share-0.cesr").as_slice(),
        ),
        (
            0xA2,
            include_bytes!("corpus/group-rekey-rot-share-1.cesr").as_slice(),
        ),
        (
            0xA3,
            include_bytes!("corpus/group-rekey-rot-old-receipt.cesr").as_slice(),
        ),
    ] {
        observe_rejected(store, aid, id, wire).await;
    }
    let old = assemble_event_evidence(
        store,
        aid,
        &[
            CommandId::new([0xA1; 16]),
            CommandId::new([0xA2; 16]),
            CommandId::new([0xA3; 16]),
        ],
    )
    .await?;
    let old_result = accept_candidate(
        store,
        aid.clone(),
        CommandId::new([0xA5; 16]),
        old,
        b"publish".to_vec(),
    )
    .await;
    assert!(matches!(old_result, Err(ReceiveError::Decision(ref error))
        if error.disposition() == Disposition::Awaiting(EvidenceKind::WitnessReceipts { valid: 0, required: 1 })));
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            CommandId::new([0xA6; 16]),
            include_bytes!("corpus/group-rekey-rot-wrong-ondex.cesr").to_vec(),
            b"publish".to_vec(),
        )
        .await,
        Err(ReceiveError::Decision(KelError::Rejected(
            Rejection::PriorNextThresholdUnsatisfied { exposed: 1 }
        )))
    ));
    Ok(())
}

#[test]
fn sparse_prior_next_rekey_and_witness_change_survive_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let icp = include_bytes!("corpus/group-rekey-icp-full.cesr");
        let aid = aid_from_wire(icp)?;
        let first = CommandId::new([0xA1; 16]);
        let second = CommandId::new([0xA2; 16]);
        let new_receipt = CommandId::new([0xA4; 16]);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            observe_initial_rekey(&store, &aid, icp).await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            observe_rejected(
                &store,
                &aid,
                0xA4,
                include_bytes!("corpus/group-rekey-rot-new-receipt.cesr"),
            )
            .await;
            let full = assemble_event_evidence(&store, &aid, &[new_receipt, second, first]).await?;
            assert_eq!(full, include_bytes!("corpus/group-rekey-rot-full.cesr"));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xA7; 16]),
                    full,
                    b"publish".to_vec()
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let old = include_bytes!("corpus/group-rekey-ixn-old-authority.cesr");
            let (old_message, _) = EventMessage::parse(old)?;
            let (new_message, _) =
                EventMessage::parse(include_bytes!("corpus/group-rekey-ixn-full.cesr"))?;
            assert_eq!(old_message.body(), new_message.body());
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xA8; 16]),
                    old.to_vec(),
                    b"publish".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(KelError::Rejected(
                    Rejection::MissingSignatures { verified: 0 }
                )))
            ));
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([0xA9; 16]),
                    include_bytes!("corpus/group-rekey-ixn-full.cesr").to_vec(),
                    b"publish".to_vec(),
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
            let root = load_kel(&store, aid.clone()).await?;
            let KelState::Live(history) = root.state() else {
                return Err("expected accepted rekey history".into());
            };
            assert_eq!(history.view().sn().value(), 2);
            let (kel, _, _) = acceptance_streams(&aid, CommandId::new([0xA9; 16]));
            let accepted: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(accepted.len(), 3);
            let competing: Vec<_> = store
                .read_stream(
                    &candidate_stream(&aid, CommandId::new([0xA8; 16])),
                    Version::INITIAL,
                )
                .await?
                .try_collect()
                .await?;
            assert_eq!(competing.len(), 1);
            assert_eq!(competing[0].payload(), old);
        }
        Ok(())
    })
}
