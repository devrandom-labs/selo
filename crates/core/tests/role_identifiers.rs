//! Role-branded identifiers, bounded wire byte frames, overflow-checked sequence
//! numbers, and pre-verified event admission.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

use bytes::Bytes;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::ControllerIdxSigs;
use keri_codec::{
    DelegatedInceptionBuilder, InceptionBuilder, InteractionBuilder, ParsedCesrFrame,
    SerializedEvent,
};
use keri_events::{BasicPrefix, Digest, Identifier, Said, SigningThreshold, VerifyingKey};
use selo_core::{
    BoundedTeaserBytes, CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid,
    EnvelopeSaid, EventSaid, FrameValidationError, HIGH_ASSURANCE_MAX_FRAME_BYTES, InfraNodeAid,
    MAX_PUSH_TEASER_WIRE_BYTES, PreVerifiedEvent, PreVerifiedEventError, RoleIdentifierError,
    SequenceNo, SequenceOverflowError, TeaserBoundError,
};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

fn cbor<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded)?;
    Ok(encoded)
}

fn from_cbor<T: serde::de::DeserializeOwned>(
    encoded: &[u8],
) -> Result<T, ciborium::de::Error<std::io::Error>> {
    ciborium::from_reader(encoded)
}

struct Keys {
    pair: KeyPair<Ed25519>,
    verifying: VerifyingKey<'static>,
    commitment: Digest<'static>,
}

fn keys() -> Result<Keys, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    let verifying = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let commitment = Digest::from_matter(digest(DigestCode::Blake3_512, &verifying.to_qb64b())?);
    Ok(Keys {
        pair,
        verifying,
        commitment,
    })
}

fn non_transferable_prefix() -> Result<BasicPrefix<'static>, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    Ok(BasicPrefix::from_matter(
        pair.verfer(VerKeyCode::Ed25519N)?.into_static(),
    ))
}

fn said_of(payload: &[u8]) -> Result<Said<'static>, Box<dyn std::error::Error>> {
    Ok(Said::from_matter(digest(DigestCode::Blake3_256, payload)?))
}

fn signed(
    event: &SerializedEvent,
    signer: &Keys,
) -> Result<ParsedCesrFrame, Box<dyn std::error::Error>> {
    let sig = signer
        .pair
        .sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let raw = event.frame_v1(&sigs, None)?;
    Ok(ParsedCesrFrame::parse(
        Bytes::from(raw),
        DEFAULT_CESR_FRAME_LIMITS,
    )?)
}

fn inception(current: &Keys, next: &Keys) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

// ---------------------------------------------------------------- InfraNodeAid

#[test]
fn infra_node_aid_accepts_a_non_transferable_basic_prefix() -> TestOutcome {
    let prefix = non_transferable_prefix()?;
    let qb64 = prefix.to_qb64();

    let aid = InfraNodeAid::new(prefix.clone())?;

    assert_eq!(aid.as_basic_prefix(), &prefix);
    assert_eq!(aid.to_qb64(), qb64);
    assert_eq!(InfraNodeAid::parse(&qb64)?, aid);
    Ok(())
}

#[test]
fn infra_node_aid_rejects_a_transferable_basic_prefix() -> TestOutcome {
    let pair = KeyPair::<Ed25519>::generate()?;
    let transferable = BasicPrefix::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
    let qb64 = transferable.to_qb64();

    assert_eq!(
        InfraNodeAid::new(transferable),
        Err(RoleIdentifierError::TransferableInfraPrefix)
    );
    assert_eq!(
        InfraNodeAid::parse(&qb64),
        Err(RoleIdentifierError::TransferableInfraPrefix)
    );
    Ok(())
}

#[test]
fn infra_node_aid_rejects_a_self_addressing_identifier_and_noncanonical_text() -> TestOutcome {
    let said_qb64 = said_of(b"not-a-key")?.to_qb64();
    let mut trailing = non_transferable_prefix()?.to_qb64();
    trailing.push_str("AAAA");

    assert_eq!(
        InfraNodeAid::parse(&said_qb64),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(
        InfraNodeAid::parse(&trailing),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(InfraNodeAid::parse(""), Err(RoleIdentifierError::Malformed));
    Ok(())
}

// ------------------------------------------------- ControllerAid / DeviceNodeAid

#[test]
fn controller_and_device_aids_round_trip_canonical_qb64_through_cbor_text() -> TestOutcome {
    let identifier = Identifier::SelfAddressing(said_of(b"controller")?);
    let qb64 = said_of(b"controller")?.to_qb64();

    let controller = ControllerAid::new(identifier.clone());
    let device = DeviceNodeAid::new(identifier.clone());

    assert_eq!(controller.as_identifier(), &identifier);
    assert_eq!(device.as_identifier(), &identifier);
    assert_eq!(controller.to_qb64(), qb64);
    assert_eq!(ControllerAid::parse(&qb64)?, controller);
    assert_eq!(DeviceNodeAid::parse(&qb64)?, device);

    // CBOR major type 3 (text string), 44 characters: 0x78 0x2C followed by the qb64 text.
    let encoded = cbor(&controller)?;
    assert_eq!(encoded.len(), 46);
    assert_eq!(&encoded[..2], &[0x78, 0x2C]);
    assert_eq!(&encoded[2..], qb64.as_bytes());
    assert_eq!(from_cbor::<ControllerAid>(&encoded)?, controller);
    assert_eq!(from_cbor::<DeviceNodeAid>(&cbor(&device)?)?, device);
    Ok(())
}

#[test]
fn role_aids_refuse_malformed_text_on_parse_and_on_deserialize() -> TestOutcome {
    let mut trailing = said_of(b"controller")?.to_qb64();
    trailing.push('A');

    assert_eq!(
        ControllerAid::parse(&trailing),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(
        DeviceNodeAid::parse("not base64 !"),
        Err(RoleIdentifierError::Malformed)
    );
    assert!(from_cbor::<ControllerAid>(&cbor(&trailing)?).is_err());
    assert!(from_cbor::<InfraNodeAid>(&cbor(&trailing)?).is_err());
    Ok(())
}

#[test]
fn role_aids_order_and_hash_by_canonical_identity() -> TestOutcome {
    let first = ControllerAid::new(Identifier::SelfAddressing(said_of(b"a")?));
    let second = ControllerAid::new(Identifier::SelfAddressing(said_of(b"b")?));

    let ordered: BTreeSet<ControllerAid> = [first.clone(), second.clone(), first.clone()]
        .into_iter()
        .collect();
    let hashed: HashSet<ControllerAid> = [first.clone(), second.clone(), first.clone()]
        .into_iter()
        .collect();

    assert_eq!(ordered.len(), 2);
    assert_eq!(hashed.len(), 2);
    assert_eq!(first.cmp(&first), Ordering::Equal);
    assert_eq!(first.cmp(&second), second.cmp(&first).reverse());
    assert_ne!(first.cmp(&second), Ordering::Equal);
    Ok(())
}

// ------------------------------------------------------------------ SAID roles

#[test]
fn said_roles_round_trip_and_reject_non_digest_text() -> TestOutcome {
    let said = said_of(b"event")?;
    let qb64 = said.to_qb64();
    let key_qb64 = non_transferable_prefix()?.to_qb64();

    assert_eq!(EventSaid::new(said.clone()).as_said(), &said);
    assert_eq!(EventSaid::parse(&qb64)?.to_qb64(), qb64);
    assert_eq!(CommandSaid::parse(&qb64)?.to_qb64(), qb64);
    assert_eq!(EnvelopeSaid::parse(&qb64)?.to_qb64(), qb64);
    assert_eq!(DelEvidenceSaid::parse(&qb64)?.to_qb64(), qb64);
    assert_eq!(
        from_cbor::<EventSaid>(&cbor(&EventSaid::new(said.clone()))?)?,
        EventSaid::new(said)
    );

    assert_eq!(
        EventSaid::parse(&key_qb64),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(
        CommandSaid::parse(&key_qb64),
        Err(RoleIdentifierError::Malformed)
    );
    assert!(from_cbor::<EnvelopeSaid>(&cbor(&key_qb64)?).is_err());
    Ok(())
}

// ------------------------------------------------------------------ SequenceNo

#[test]
fn sequence_no_next_is_checked_at_every_boundary() {
    assert_eq!(SequenceNo::ZERO.value(), 0);
    assert_eq!(SequenceNo::ZERO.next(), Ok(SequenceNo::new(1)));
    assert_eq!(
        SequenceNo::new(u128::from(u64::MAX)).next(),
        Ok(SequenceNo::new(u128::from(u64::MAX) + 1))
    );
    assert_eq!(
        SequenceNo::new(u128::MAX - 1).next(),
        Ok(SequenceNo::new(u128::MAX))
    );
    assert_eq!(
        SequenceNo::new(u128::MAX).next(),
        Err(SequenceOverflowError)
    );
}

#[test]
fn sequence_no_preserves_the_full_keri_ordinal_range() {
    let beyond_u64 = u128::from(u64::MAX) + 1;

    assert_eq!(
        SequenceNo::from(Number::new(beyond_u64)).value(),
        beyond_u64
    );
    assert_eq!(SequenceNo::from(Number::new(u128::MAX)).value(), u128::MAX);
    assert_eq!(
        Number::from(SequenceNo::new(beyond_u64)).value(),
        beyond_u64
    );
}

#[test]
fn sequence_no_serializes_as_canonical_keri_hex_text() -> TestOutcome {
    let beyond_u64 = SequenceNo::new(u128::from(u64::MAX) + 1);

    assert_eq!(serde_json::to_string(&SequenceNo::ZERO)?, "\"0\"");
    assert_eq!(serde_json::to_string(&SequenceNo::new(255))?, "\"ff\"");
    assert_eq!(serde_json::to_string(&beyond_u64)?, "\"10000000000000000\"");
    assert_eq!(
        serde_json::to_string(&SequenceNo::new(u128::MAX))?,
        "\"ffffffffffffffffffffffffffffffff\""
    );
    // CBOR: text string of length 1 holding "0".
    assert_eq!(cbor(&SequenceNo::ZERO)?, vec![0x61, b'0']);
    assert_eq!(from_cbor::<SequenceNo>(&cbor(&beyond_u64)?)?, beyond_u64);
    assert_eq!(
        from_cbor::<SequenceNo>(&cbor(&SequenceNo::new(u128::MAX))?)?,
        SequenceNo::new(u128::MAX)
    );
    Ok(())
}

#[test]
fn sequence_no_rejects_non_canonical_or_out_of_range_text() {
    for rejected in [
        "\"\"",
        "\"00\"",
        "\"01\"",
        "\"FF\"",
        "\"0x1\"",
        "\"+1\"",
        "\" 1\"",
        "\"g\"",
        "\"100000000000000000000000000000000\"",
        "1",
    ] {
        assert!(
            serde_json::from_str::<SequenceNo>(rejected).is_err(),
            "{rejected} must be rejected"
        );
    }
}

// ------------------------------------------------------------------- CesrFrame

#[test]
fn cesr_frame_enforces_the_exact_128_kib_boundary() -> TestOutcome {
    assert_eq!(HIGH_ASSURANCE_MAX_FRAME_BYTES, 131_072);

    let at_limit = Bytes::from(vec![b'x'; HIGH_ASSURANCE_MAX_FRAME_BYTES]);
    let frame = CesrFrame::new(at_limit.clone())?;
    assert_eq!(frame.as_bytes(), &at_limit[..]);
    assert_eq!(frame.into_bytes(), at_limit);

    assert_eq!(CesrFrame::new(Bytes::from_static(b"x"))?.as_bytes(), b"x");
    assert!(matches!(
        CesrFrame::new(Bytes::new()),
        Err(FrameValidationError::Empty)
    ));
    assert!(matches!(
        CesrFrame::new(Bytes::from(vec![b'x'; HIGH_ASSURANCE_MAX_FRAME_BYTES + 1])),
        Err(FrameValidationError::Oversize { len: 131_073 })
    ));
    Ok(())
}

#[test]
fn cesr_frame_encodes_as_one_cbor_major_type_2_byte_string() -> TestOutcome {
    // 300 bytes: header 0x59 (major type 2, 16-bit length) + 0x01 0x2C + payload.
    let payload: Vec<u8> = (0..300_u16).map(|i| i.to_le_bytes()[0]).collect();
    let frame = CesrFrame::new(Bytes::from(payload.clone()))?;

    let encoded = cbor(&frame)?;

    assert_eq!(encoded.len(), 303);
    assert_eq!(&encoded[..3], &[0x59, 0x01, 0x2C]);
    assert_eq!(&encoded[3..], payload.as_slice());
    assert_eq!(from_cbor::<CesrFrame>(&encoded)?, frame);

    // The same bytes as a CBOR array of integers (the encoding serde derives for
    // `Vec<u8>`) costs 555 bytes: 3 header bytes, 48 one-byte and 252 two-byte items.
    assert_eq!(cbor(&payload)?.len(), 555);

    // At the ceiling the overhead is exactly the 5-byte header (0x5A + 32-bit length).
    let ceiling = CesrFrame::new(Bytes::from(vec![0xAB; HIGH_ASSURANCE_MAX_FRAME_BYTES]))?;
    let encoded_ceiling = cbor(&ceiling)?;
    assert_eq!(encoded_ceiling.len(), HIGH_ASSURANCE_MAX_FRAME_BYTES + 5);
    assert_eq!(&encoded_ceiling[..5], &[0x5A, 0x00, 0x02, 0x00, 0x00]);
    Ok(())
}

#[test]
fn cesr_frame_deserialization_re_enforces_the_bound() -> TestOutcome {
    let oversize = serde_bytes::ByteBuf::from(vec![0_u8; HIGH_ASSURANCE_MAX_FRAME_BYTES + 1]);
    let empty = serde_bytes::ByteBuf::new();

    assert!(from_cbor::<CesrFrame>(&cbor(&oversize)?).is_err());
    assert!(from_cbor::<CesrFrame>(&cbor(&empty)?).is_err());
    // Formats without native bytes carry the frame as integers; the bound still applies
    // and an element outside `0..=255` is refused.
    assert_eq!(
        serde_json::from_str::<CesrFrame>("[1,2,3]")?.as_bytes(),
        &[1_u8, 2, 3]
    );
    assert!(serde_json::from_str::<CesrFrame>("[]").is_err());
    assert!(serde_json::from_str::<CesrFrame>("[1,256,3]").is_err());
    assert!(from_cbor::<CesrFrame>(&cbor(&"text")?).is_err());
    Ok(())
}

// ----------------------------------------------------------- BoundedTeaserBytes

#[test]
fn bounded_teaser_enforces_the_exact_2048_byte_boundary() -> TestOutcome {
    assert_eq!(MAX_PUSH_TEASER_WIRE_BYTES, 2_048);

    let at_limit = Bytes::from(vec![7_u8; MAX_PUSH_TEASER_WIRE_BYTES]);
    let teaser = BoundedTeaserBytes::new(at_limit.clone())?;
    assert_eq!(teaser.as_bytes(), &at_limit[..]);

    assert_eq!(
        BoundedTeaserBytes::new(Bytes::from(vec![7_u8; MAX_PUSH_TEASER_WIRE_BYTES + 1])),
        Err(TeaserBoundError::Oversize { len: 2_049 })
    );
    assert_eq!(
        BoundedTeaserBytes::new(Bytes::new()),
        Err(TeaserBoundError::Empty)
    );

    let encoded = cbor(&teaser)?;
    assert_eq!(&encoded[..3], &[0x59, 0x08, 0x00]);
    assert_eq!(encoded.len(), MAX_PUSH_TEASER_WIRE_BYTES + 3);
    assert_eq!(from_cbor::<BoundedTeaserBytes>(&encoded)?, teaser);

    let oversize = serde_bytes::ByteBuf::from(vec![7_u8; MAX_PUSH_TEASER_WIRE_BYTES + 1]);
    assert!(from_cbor::<BoundedTeaserBytes>(&cbor(&oversize)?).is_err());
    Ok(())
}

// ------------------------------------------------------------- PreVerifiedEvent

#[test]
fn pre_verified_event_binds_subject_said_and_sequence_from_the_parsed_frame() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let ixn = InteractionBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp.said().clone())
        .sn(1)
        .anchors(vec![])
        .build()?;
    let frame = signed(&ixn, &current)?;

    let admitted = PreVerifiedEvent::admit(frame.clone(), None)?;

    assert_eq!(admitted.subject(), &ControllerAid::new(aid));
    assert_eq!(admitted.event_said(), &EventSaid::new(ixn.said().clone()));
    assert_eq!(admitted.sn(), SequenceNo::new(1));
    assert_eq!(admitted.delegator(), None);
    assert_eq!(admitted.frame(), &frame);
    Ok(())
}

#[test]
fn pre_verified_event_rejects_a_subject_named_as_its_own_delegator() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let frame = signed(&icp, &current)?;

    let outcome = PreVerifiedEvent::admit(frame, Some(ControllerAid::new(aid)));

    assert_eq!(outcome.err(), Some(PreVerifiedEventError::SelfDelegation));
    Ok(())
}

#[test]
fn pre_verified_event_takes_the_delegator_a_delegated_inception_names() -> TestOutcome {
    let (root_key, root_next, device_key, device_next) = (keys()?, keys()?, keys()?, keys()?);
    let root_icp = inception(&root_key, &root_next)?;
    let root_aid = root_icp.identifier().ok_or("root has no identifier")?;
    let dip = DelegatedInceptionBuilder::new(root_aid.clone())
        .keys(vec![device_key.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![device_next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let frame = signed(&dip, &device_key)?;
    let stranger = ControllerAid::new(Identifier::SelfAddressing(said_of(b"stranger")?));

    let from_event = PreVerifiedEvent::admit(frame.clone(), None)?;
    let confirmed =
        PreVerifiedEvent::admit(frame.clone(), Some(ControllerAid::new(root_aid.clone())))?;
    let contradicted = PreVerifiedEvent::admit(frame, Some(stranger));

    assert_eq!(
        from_event.delegator(),
        Some(&ControllerAid::new(root_aid.clone()))
    );
    assert_eq!(confirmed.delegator(), Some(&ControllerAid::new(root_aid)));
    assert_eq!(
        contradicted.err(),
        Some(PreVerifiedEventError::DelegatorMismatch)
    );
    Ok(())
}
