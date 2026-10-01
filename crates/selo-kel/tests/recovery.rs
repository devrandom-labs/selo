use futures::TryStreamExt;
use futures::executor::block_on;
use keri::{KeyState, Signed};
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_store::RawEventStore;
use selo_kel::{
    CommandId, KelError, KelState, ReceiveError, ReceiveOutcome, accept_candidate,
    acceptance_streams, candidate_stream, load_kel,
};
use selo_naming::Aid;

fn assert_alternate_valid(icp: &[u8], alternate: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let (inception, _) = EventMessage::parse(icp)?;
    let (rotation, _) = EventMessage::parse(alternate)?;
    KeyState::incept(&Signed::from(&inception))?.ingest(&Signed::from(&rotation))?;
    Ok(())
}

fn aid_from_wire(wire: &[u8]) -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(wire)?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

async fn assert_old_branch_rejected(store: &FjallStore, aid: &Aid, wire: &[u8]) {
    assert!(matches!(
        accept_candidate(
            store,
            aid.clone(),
            CommandId::new([7; 16]),
            wire.to_vec(),
            b"publish".to_vec(),
        )
        .await,
        Err(ReceiveError::Decision(KelError::Rejected(_)))
    ));
}

#[test]
fn witnessed_rotation_recovers_interactions_without_erasing_the_accepted_log()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let icp = include_bytes!("corpus/witness-change-icp.cesr");
        let alternate = include_bytes!("corpus/recovery-rot-alternate.cesr");
        assert_alternate_valid(icp, alternate)?;
        let aid = aid_from_wire(icp)?;
        let directory = tempfile::tempdir()?;
        let wires: [&[u8]; 5] = [
            icp,
            include_bytes!("corpus/recovery-ixn-1.cesr"),
            include_bytes!("corpus/recovery-ixn-2.cesr"),
            include_bytes!("corpus/recovery-rot-full.cesr"),
            include_bytes!("corpus/recovery-new-ixn-2.cesr"),
        ];
        {
            let store = FjallStore::builder(directory.path()).open()?;
            for (index, wire) in wires[..4].iter().enumerate() {
                assert!(matches!(
                    accept_candidate(
                        &store,
                        aid.clone(),
                        CommandId::new([u8::try_from(index)?; 16]),
                        wire.to_vec(),
                        b"publish".to_vec(),
                    )
                    .await?,
                    ReceiveOutcome::Committed(_)
                ));
            }
            let restored = load_kel(&store, aid.clone()).await?;
            let KelState::Live(history) = restored.state() else {
                return Err("expected live recovery head".into());
            };
            assert_eq!(history.view().sn().value(), 1);
            let (kel, _, _) = acceptance_streams(&aid, CommandId::new([3; 16]));
            let rows: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 4);
            assert_eq!(rows[2].payload(), wires[2]);
            assert_eq!(rows[3].payload(), wires[3]);
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let conflicting = CommandId::new([6; 16]);
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    conflicting,
                    alternate.to_vec(),
                    b"publish".to_vec(),
                )
                .await,
                Err(ReceiveError::Decision(KelError::Duplicitous))
            ));
            let competing: Vec<_> = store
                .read_stream(&candidate_stream(&aid, conflicting), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(competing.len(), 1);
            assert_eq!(competing[0].payload(), alternate);
            assert_old_branch_rejected(&store, &aid, wires[2]).await;
            assert!(matches!(
                accept_candidate(
                    &store,
                    aid.clone(),
                    CommandId::new([4; 16]),
                    wires[4].to_vec(),
                    b"publish".to_vec(),
                )
                .await?,
                ReceiveOutcome::Committed(_)
            ));
            let old = accept_candidate(
                &store,
                aid.clone(),
                CommandId::new([5; 16]),
                wires[2].to_vec(),
                b"publish".to_vec(),
            )
            .await;
            assert!(matches!(old, Err(ReceiveError::Decision(_))));
            let restored = load_kel(&store, aid.clone()).await?;
            let KelState::Live(history) = restored.state() else {
                return Err("expected live post-recovery head".into());
            };
            assert_eq!(history.view().sn().value(), 2);
            let (kel, _, _) = acceptance_streams(&aid, CommandId::new([4; 16]));
            let rows: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 5);
        }
        Ok(())
    })
}
