use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::{AggregateRoot, Version, version};
use selo_kel::{KelAggregate, KelError, KelState};
use selo_naming::Aid;

#[test]
fn accepted_inception_rehydrates_with_distinct_storage_version_and_protocol_sn()
-> Result<(), Box<dyn std::error::Error>> {
    let wire = include_bytes!("corpus/issuer-icp.cesr");
    let (message, rest) = EventMessage::parse(wire)?;
    assert!(rest.is_empty());
    let aid = Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?;
    let mut root = AggregateRoot::<KelAggregate>::new(aid);
    assert!(matches!(root.state(), KelState::Empty));

    let decided = KelAggregate::decide(&root, wire.to_vec())?;
    let accepted = decided.into_iter().next().ok_or("empty events")?;
    root.replay(Version::INITIAL, &accepted)?;
    let KelState::Live(snapshot) = root.state() else {
        panic!("expected live key state")
    };
    assert_eq!(snapshot.view().sn().value(), 0);
    assert_eq!(root.version(), Some(Version::INITIAL));
    Ok(())
}

#[test]
fn replay_detects_a_repeated_protocol_event_at_a_new_store_version()
-> Result<(), Box<dyn std::error::Error>> {
    let icp = include_bytes!("corpus/issuer-icp.cesr");
    let ixn = include_bytes!("corpus/issuer-ixn.cesr");
    let (message, _) = EventMessage::parse(icp)?;
    let aid = Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?;
    let mut root = AggregateRoot::<KelAggregate>::new(aid);
    let first = KelAggregate::decide(&root, icp.to_vec())?;
    let first = first.into_iter().next().ok_or("empty inception")?;
    root.replay(Version::INITIAL, &first)?;
    let next = KelAggregate::decide(&root, ixn.to_vec())?;
    let next = next.into_iter().next().ok_or("empty interaction")?;
    root.replay(version!(2), &next)?;
    assert!(matches!(root.state(), KelState::Live(_)));
    root.replay(version!(3), &next)?;
    assert!(matches!(root.state(), KelState::Corrupt));
    Ok(())
}

#[test]
fn candidate_cannot_enter_an_unrelated_aid_stream() -> Result<(), Box<dyn std::error::Error>> {
    let wire = include_bytes!("corpus/issuer-icp.cesr");
    let (message, _) = EventMessage::parse(wire)?;
    let actual = match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    };
    let mut wrong = actual.into_bytes();
    wrong[1] = if wrong[1] == b'A' { b'B' } else { b'A' };
    let root = AggregateRoot::<KelAggregate>::new(Aid::new(String::from_utf8(wrong)?)?);
    assert!(matches!(
        KelAggregate::decide(&root, wire.to_vec()),
        Err(KelError::WrongAid)
    ));
    assert!(matches!(root.state(), KelState::Empty));
    assert_eq!(root.version(), None);
    Ok(())
}
