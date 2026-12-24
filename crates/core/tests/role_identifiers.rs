//! Role-branded identifiers, bounded wire byte frames, sealed push teasers,
//! overflow-checked sequence numbers, and pre-verified event admission.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Number;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::FrameWorkLimits;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::version::{CesrEncode, V1};
use keri_codec::{
    CesrFrameLimits, CodecError, DelegatedInceptionBuilder, DelegatedRotationBuilder,
    DeserializeError, InceptionBuilder, InteractionBuilder, JsonLimits, ParsedCesrFrame,
    ParsedFrameError, RotationBuilder, SerializedEvent,
};
use keri_events::{BasicPrefix, Digest, Identifier, Said, Seal, SigningThreshold, VerifyingKey};
use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid, EnvelopeSaid, EventSaid,
    FrameValidationError, HIGH_ASSURANCE_MAX_FRAME_BYTES, InfraNodeAid, MAX_PUSH_TEASER_WIRE_BYTES,
    MIN_SEALED_WIRE_BYTES, PreVerifiedEvent, PreVerifiedEventError, RelayCryptoError,
    RoleIdentifierError, SealedPushTeaser, SealedRelayEnvelope, SequenceNo, SequenceOverflowError,
    XWingKeyPurpose,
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

/// The message of the semantic rejection `encoded` draws when decoded as `T`:
/// a refusal of the value, never a CBOR syntax or framing failure.
fn cbor_rejection<T: serde::de::DeserializeOwned + std::fmt::Debug>(
    encoded: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    match from_cbor::<T>(encoded) {
        Err(ciborium::de::Error::Semantic(_, message)) => Ok(message),
        other => Err(format!("expected a semantic rejection, got {other:?}").into()),
    }
}

/// The message of the data rejection `text` draws when decoded as `T`, without
/// the source position `serde_json` appends to some of them: a refusal of the
/// value, never a JSON syntax failure.
fn json_rejection<T: serde::de::DeserializeOwned + std::fmt::Debug>(
    text: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match serde_json::from_str::<T>(text) {
        Err(refusal) if refusal.is_data() => {
            let message = refusal.to_string();
            let end = message.rfind(" at line ").unwrap_or(message.len());
            Ok(message[..end].to_owned())
        }
        other => Err(format!("expected a data rejection, got {other:?}").into()),
    }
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

fn transferable_prefix() -> Result<BasicPrefix<'static>, Box<dyn std::error::Error>> {
    let pair = KeyPair::<Ed25519>::generate()?;
    Ok(BasicPrefix::from_matter(
        pair.verfer(VerKeyCode::Ed25519)?.into_static(),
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

/// `body` followed by one CESR genus 1.00 attachment group holding `signer`'s
/// signature at key index 0.
fn signed_body(body: &[u8], signer: &Keys) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sig = signer.pair.sign_indexed(body, 0, IndexMode::Both)?;
    let sigs = ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&sigs, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body.to_vec();
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(wire)
}

fn parsed(raw: Vec<u8>) -> Result<ParsedCesrFrame, ParsedFrameError> {
    ParsedCesrFrame::parse(Bytes::from(raw), DEFAULT_CESR_FRAME_LIMITS)
}

/// `event`'s body with `edit` applied and its `BLAKE3-256` SAID recomputed
/// wherever the original SAID stood, so the edited body is self-consistent.
fn resealed(
    event: &SerializedEvent,
    edit: impl Fn(&str) -> String,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let said = event.said().to_qb64();
    let placeholder = "#".repeat(said.len());
    let blank = edit(std::str::from_utf8(event.as_bytes())?).replace(&said, &placeholder);
    let resealed = digest(DigestCode::Blake3_256, blank.as_bytes())?.to_qb64();
    Ok(blank.replace(&placeholder, &resealed).into_bytes())
}

fn inception(current: &Keys, next: &Keys) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InceptionBuilder::new()
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

fn delegated_inception(
    delegator: Identifier<'static>,
    current: &Keys,
    next: &Keys,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(DelegatedInceptionBuilder::new(delegator)
        .keys(vec![current.verifying.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![next.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?)
}

fn interaction(
    prefix: &Identifier<'static>,
    prior: &Said<'static>,
    anchors: Vec<Seal<'static>>,
) -> Result<SerializedEvent, Box<dyn std::error::Error>> {
    Ok(InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(prior.clone())
        .sn(1)
        .anchors(anchors)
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

    let controller = ControllerAid::new(identifier.clone())?;
    let device = DeviceNodeAid::new(identifier.clone())?;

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
fn controller_aid_admits_a_transferable_basic_prefix_and_refuses_a_non_transferable_one()
-> TestOutcome {
    let transferable = transferable_prefix()?;
    let infra = non_transferable_prefix()?;
    let infra_qb64 = infra.to_qb64();
    let refusal = RoleIdentifierError::NonTransferableController;

    let admitted = ControllerAid::new(Identifier::Basic(transferable.clone()))?;
    assert_eq!(admitted.as_identifier(), &Identifier::Basic(transferable));

    assert_eq!(ControllerAid::new(Identifier::Basic(infra)), Err(refusal));
    assert_eq!(ControllerAid::parse(&infra_qb64), Err(refusal));
    assert_eq!(
        cbor_rejection::<ControllerAid>(&cbor(&infra_qb64)?)?,
        refusal.to_string()
    );
    assert_eq!(
        json_rejection::<ControllerAid>(&serde_json::to_string(&infra_qb64)?)?,
        refusal.to_string()
    );
    Ok(())
}

#[test]
fn device_node_aid_refuses_every_basic_prefix() -> TestOutcome {
    let refusal = RoleIdentifierError::DeviceNotSelfAddressing;

    for basic in [transferable_prefix()?, non_transferable_prefix()?] {
        let qb64 = basic.to_qb64();

        assert_eq!(DeviceNodeAid::new(Identifier::Basic(basic)), Err(refusal));
        assert_eq!(DeviceNodeAid::parse(&qb64), Err(refusal));
        assert_eq!(
            cbor_rejection::<DeviceNodeAid>(&cbor(&qb64)?)?,
            refusal.to_string()
        );
        assert_eq!(
            json_rejection::<DeviceNodeAid>(&serde_json::to_string(&qb64)?)?,
            refusal.to_string()
        );
    }
    Ok(())
}

#[test]
fn role_aids_refuse_malformed_text_on_parse_and_on_deserialize() -> TestOutcome {
    let mut trailing = said_of(b"controller")?.to_qb64();
    trailing.push('A');
    let malformed = RoleIdentifierError::Malformed.to_string();

    assert_eq!(
        ControllerAid::parse(&trailing),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(
        DeviceNodeAid::parse("not base64 !"),
        Err(RoleIdentifierError::Malformed)
    );
    assert_eq!(
        cbor_rejection::<ControllerAid>(&cbor(&trailing)?)?,
        malformed
    );
    assert_eq!(
        cbor_rejection::<DeviceNodeAid>(&cbor(&trailing)?)?,
        malformed
    );
    assert_eq!(
        cbor_rejection::<InfraNodeAid>(&cbor(&trailing)?)?,
        malformed
    );
    Ok(())
}

#[test]
fn role_aids_order_and_hash_by_canonical_identity() -> TestOutcome {
    let first = ControllerAid::new(Identifier::SelfAddressing(said_of(b"a")?))?;
    let second = ControllerAid::new(Identifier::SelfAddressing(said_of(b"b")?))?;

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
    assert_eq!(
        cbor_rejection::<EnvelopeSaid>(&cbor(&key_qb64)?)?,
        RoleIdentifierError::Malformed.to_string()
    );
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
fn sequence_no_rejects_non_canonical_or_out_of_range_text() -> TestOutcome {
    for non_canonical in [
        "\"\"",
        "\"00\"",
        "\"01\"",
        "\"FF\"",
        "\"0x1\"",
        "\"+1\"",
        "\" 1\"",
        "\"g\"",
        "\"100000000000000000000000000000000\"",
    ] {
        assert_eq!(
            json_rejection::<SequenceNo>(non_canonical)?,
            "sequence number is not canonical KERI hex",
            "{non_canonical} must be rejected"
        );
    }
    assert_eq!(
        json_rejection::<SequenceNo>("1")?,
        "invalid type: integer `1`, expected a string"
    );
    Ok(())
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

    assert_eq!(
        cbor_rejection::<CesrFrame>(&cbor(&oversize)?)?,
        FrameValidationError::Oversize { len: 131_073 }.to_string()
    );
    assert_eq!(
        cbor_rejection::<CesrFrame>(&cbor(&empty)?)?,
        FrameValidationError::Empty.to_string()
    );
    // Formats without native bytes carry the frame as integers; the bound still applies
    // and an element outside `0..=255` is refused.
    assert_eq!(
        serde_json::from_str::<CesrFrame>("[1,2,3]")?.as_bytes(),
        &[1_u8, 2, 3]
    );
    assert_eq!(
        json_rejection::<CesrFrame>("[]")?,
        FrameValidationError::Empty.to_string()
    );
    assert_eq!(
        json_rejection::<CesrFrame>("[1,256,3]")?,
        "invalid value: integer `256`, expected u8"
    );
    assert_eq!(
        cbor_rejection::<CesrFrame>(&cbor(&"text")?)?,
        "invalid type: string, expected byte buffer"
    );
    Ok(())
}

// ------------------------------------------------------------- SealedPushTeaser

/// `len` bytes that carry a push teaser's outer header and nothing decryptable.
fn teaser_wire(len: usize) -> Bytes {
    let mut wire = vec![7_u8; len];
    if let Some(header) = wire.get_mut(..2) {
        header.copy_from_slice(&[0x01, 0x02]);
    }
    Bytes::from(wire)
}

#[test]
fn sealed_push_teaser_enforces_its_exact_wire_bounds() -> TestOutcome {
    assert_eq!(MIN_SEALED_WIRE_BYTES, 1_250);
    assert_eq!(MAX_PUSH_TEASER_WIRE_BYTES, 2_048);

    let smallest = SealedPushTeaser::from_bytes(teaser_wire(MIN_SEALED_WIRE_BYTES))?;
    assert_eq!(smallest.as_bytes().len(), 1_250);
    let largest = SealedPushTeaser::from_bytes(teaser_wire(MAX_PUSH_TEASER_WIRE_BYTES))?;
    assert_eq!(largest.as_bytes(), &teaser_wire(2_048)[..]);
    assert_eq!(largest.clone().into_bytes(), teaser_wire(2_048));

    assert!(matches!(
        SealedPushTeaser::from_bytes(teaser_wire(MIN_SEALED_WIRE_BYTES - 1)),
        Err(RelayCryptoError::WireFrameTooShort {
            actual: 1_249,
            min: 1_250
        })
    ));
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::new()),
        Err(RelayCryptoError::WireFrameTooShort {
            actual: 0,
            min: 1_250
        })
    ));
    assert!(matches!(
        SealedPushTeaser::from_bytes(teaser_wire(MAX_PUSH_TEASER_WIRE_BYTES + 1)),
        Err(RelayCryptoError::PushTeaserTooLarge {
            wire_bytes: 2_049,
            max_bytes: 2_048
        })
    ));

    Ok(())
}

#[test]
fn sealed_push_teaser_admits_only_its_own_outer_header() -> TestOutcome {
    let mut unknown_version = teaser_wire(MIN_SEALED_WIRE_BYTES).to_vec();
    unknown_version[0] = 0x02;
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::from(unknown_version)),
        Err(RelayCryptoError::UnsupportedWireVersion { version: 0x02 })
    ));
    let mut relay_purpose = teaser_wire(MIN_SEALED_WIRE_BYTES).to_vec();
    relay_purpose[1] = 0x01;
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::from(relay_purpose.clone())),
        Err(RelayCryptoError::WirePurposeMismatch {
            expected: XWingKeyPurpose::PushTeaser,
            actual: 0x01
        })
    ));
    // The refused bytes are a well-formed relay envelope header.
    assert_eq!(
        SealedRelayEnvelope::from_bytes(Bytes::from(relay_purpose.clone()))?.as_bytes(),
        relay_purpose.as_slice()
    );
    Ok(())
}

#[test]
fn sealed_push_teaser_is_one_cbor_byte_string_and_compact_base64url_json() -> TestOutcome {
    let teaser = SealedPushTeaser::from_bytes(teaser_wire(MAX_PUSH_TEASER_WIRE_BYTES))?;

    // CBOR major type 2 with a 16-bit length: 0x59 0x08 0x00, then the frame verbatim.
    let encoded = cbor(&teaser)?;
    assert_eq!(&encoded[..3], &[0x59, 0x08, 0x00]);
    assert_eq!(&encoded[3..], teaser.as_bytes());
    assert_eq!(encoded.len(), MAX_PUSH_TEASER_WIRE_BYTES + 3);
    assert_eq!(from_cbor::<SealedPushTeaser>(&encoded)?, teaser);

    // JSON: 2,731 unpadded Base64 characters between two quotes. An integer
    // array (what serde derives for `Vec<u8>`) of these one-digit bytes, the
    // shortest such array, already takes 4,097.
    let json = serde_json::to_string(&teaser)?;
    assert_eq!(
        json,
        format!("\"{}\"", URL_SAFE_NO_PAD.encode(teaser.as_bytes()))
    );
    assert_eq!(json.len(), 2_733);
    assert_eq!(
        serde_json::to_string(&teaser.as_bytes().to_vec())?.len(),
        4_097
    );
    assert_eq!(serde_json::from_str::<SealedPushTeaser>(&json)?, teaser);
    Ok(())
}

#[test]
fn sealed_push_teaser_decoding_re_enforces_bounds_header_and_form() -> TestOutcome {
    let too_large = RelayCryptoError::<Infallible>::PushTeaserTooLarge {
        wire_bytes: 2_049,
        max_bytes: 2_048,
    }
    .to_string();
    let empty = RelayCryptoError::<Infallible>::WireFrameTooShort {
        actual: 0,
        min: 1_250,
    }
    .to_string();
    let relay_purpose = RelayCryptoError::<Infallible>::WirePurposeMismatch {
        expected: XWingKeyPurpose::PushTeaser,
        actual: 0x01,
    }
    .to_string();
    let oversize = teaser_wire(MAX_PUSH_TEASER_WIRE_BYTES + 1);
    let mut relay_wire = teaser_wire(MIN_SEALED_WIRE_BYTES).to_vec();
    relay_wire[1] = 0x01;
    let expected_form = "a sealed frame as one byte string or unpadded URL-safe Base64 text";

    // Binary encoding.
    let as_cbor_bytes = |wire: &[u8]| cbor(&serde_bytes::Bytes::new(wire));
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&as_cbor_bytes(&oversize)?)?,
        too_large
    );
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&as_cbor_bytes(&[])?)?,
        empty
    );
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&as_cbor_bytes(&relay_wire)?)?,
        relay_purpose
    );
    // CBOR major type 3 (text) and major type 4 (array) are not a byte string.
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&cbor(&"text")?)?,
        "invalid type: string, expected byte buffer"
    );
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&cbor(&vec![1_u8, 2, 3])?)?,
        format!("invalid type: sequence, expected {expected_form}")
    );

    // Human-readable encoding.
    let as_json_text = |wire: &[u8]| format!("\"{}\"", URL_SAFE_NO_PAD.encode(wire));
    assert_eq!(
        json_rejection::<SealedPushTeaser>(&as_json_text(&oversize))?,
        too_large
    );
    assert_eq!(json_rejection::<SealedPushTeaser>("\"\"")?, empty);
    assert_eq!(
        json_rejection::<SealedPushTeaser>(&as_json_text(&relay_wire))?,
        relay_purpose
    );
    assert_eq!(
        json_rejection::<SealedPushTeaser>("[1,2,3]")?,
        format!("invalid type: sequence, expected {expected_form}")
    );
    Ok(())
}

// ------------------------------------------------------------- PreVerifiedEvent

#[test]
fn pre_verified_event_binds_subject_said_and_sequence_from_the_parsed_frame() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let ixn = interaction(&aid, icp.said(), vec![])?;
    let frame = signed(&ixn, &current)?;

    let admitted = PreVerifiedEvent::admit(frame.clone(), None)?;

    assert_eq!(admitted.subject(), &ControllerAid::new(aid)?);
    assert_eq!(admitted.event_said(), &EventSaid::new(ixn.said().clone()));
    assert_eq!(admitted.sn(), SequenceNo::new(1));
    assert_eq!(admitted.delegator(), None);
    assert_eq!(admitted.frame(), &frame);
    Ok(())
}

#[test]
fn pre_verified_event_admits_an_inception_at_zero_with_no_delegator() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;

    let admitted = PreVerifiedEvent::admit(signed(&icp, &current)?, None)?;

    assert_eq!(admitted.subject(), &ControllerAid::new(aid)?);
    assert_eq!(admitted.sn(), SequenceNo::ZERO);
    assert_eq!(admitted.delegator(), None);
    Ok(())
}

#[test]
fn pre_verified_event_refuses_a_delegator_for_a_non_delegated_inception_or_rotation() -> TestOutcome
{
    let (current, next, after) = (keys()?, keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let rot = RotationBuilder::new()
        .prefix(aid.clone())
        .prior_event_said(icp.said().clone())
        .keys(vec![next.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![after.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let stranger = ControllerAid::new(Identifier::SelfAddressing(said_of(b"stranger")?))?;
    let own = ControllerAid::new(aid)?;

    for delegator in [stranger, own] {
        assert_eq!(
            PreVerifiedEvent::admit(signed(&icp, &current)?, Some(delegator.clone())).err(),
            Some(PreVerifiedEventError::DelegatorOnNonDelegatedEvent)
        );
        assert_eq!(
            PreVerifiedEvent::admit(signed(&rot, &next)?, Some(delegator)).err(),
            Some(PreVerifiedEventError::DelegatorOnNonDelegatedEvent)
        );
    }
    assert_eq!(
        PreVerifiedEvent::admit(signed(&rot, &next)?, None)?.delegator(),
        None
    );
    Ok(())
}

#[test]
fn pre_verified_event_rejects_a_subject_named_as_its_own_delegator() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let ixn = interaction(&aid, icp.said(), vec![])?;

    let outcome = PreVerifiedEvent::admit(signed(&ixn, &current)?, Some(ControllerAid::new(aid)?));

    assert_eq!(outcome.err(), Some(PreVerifiedEventError::SelfDelegation));
    Ok(())
}

#[test]
fn pre_verified_event_takes_the_delegator_a_delegated_inception_names() -> TestOutcome {
    let (root_key, root_next, device_key, device_next) = (keys()?, keys()?, keys()?, keys()?);
    let root_icp = inception(&root_key, &root_next)?;
    let root_aid = root_icp.identifier().ok_or("root has no identifier")?;
    let dip = delegated_inception(root_aid.clone(), &device_key, &device_next)?;
    let frame = signed(&dip, &device_key)?;
    let stranger = ControllerAid::new(Identifier::SelfAddressing(said_of(b"stranger")?))?;
    let root = ControllerAid::new(root_aid)?;

    let from_event = PreVerifiedEvent::admit(frame.clone(), None)?;
    let confirmed = PreVerifiedEvent::admit(frame.clone(), Some(root.clone()))?;
    let contradicted = PreVerifiedEvent::admit(frame, Some(stranger));

    assert_eq!(from_event.delegator(), Some(&root));
    assert_eq!(confirmed.delegator(), Some(&root));
    assert_eq!(
        contradicted.err(),
        Some(PreVerifiedEventError::DelegatorMismatch)
    );
    Ok(())
}

#[test]
fn pre_verified_event_requires_the_delegator_of_a_delegated_rotation() -> TestOutcome {
    let (root_key, root_next, device_key, device_next, device_after) =
        (keys()?, keys()?, keys()?, keys()?, keys()?);
    let root_aid = inception(&root_key, &root_next)?
        .identifier()
        .ok_or("root has no identifier")?;
    let dip = delegated_inception(root_aid.clone(), &device_key, &device_next)?;
    let device_aid = dip.identifier().ok_or("device has no identifier")?;
    let drt = DelegatedRotationBuilder::new()
        .prefix(device_aid)
        .prior_event_said(dip.said().clone())
        .keys(vec![device_next.verifying.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![device_after.commitment.clone()])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let root = ControllerAid::new(root_aid)?;

    let orphaned = PreVerifiedEvent::admit(signed(&drt, &device_next)?, None);
    let bound = PreVerifiedEvent::admit(signed(&drt, &device_next)?, Some(root.clone()))?;

    assert_eq!(
        orphaned.err(),
        Some(PreVerifiedEventError::DelegatedRotationWithoutDelegator)
    );
    assert_eq!(bound.delegator(), Some(&root));
    Ok(())
}

#[test]
fn pre_verified_event_refuses_a_delegated_inception_naming_a_non_transferable_delegator()
-> TestOutcome {
    let (device_key, device_next) = (keys()?, keys()?);
    let infra = Identifier::Basic(non_transferable_prefix()?);
    let dip = delegated_inception(infra, &device_key, &device_next)?;

    let outcome = PreVerifiedEvent::admit(signed(&dip, &device_key)?, None);

    assert_eq!(
        outcome.err(),
        Some(PreVerifiedEventError::NamedDelegator(
            RoleIdentifierError::NonTransferableController
        ))
    );
    Ok(())
}

#[test]
fn pre_verified_event_refuses_a_non_transferable_subject() -> TestOutcome {
    let node = KeyPair::<Ed25519>::generate()?;
    let node_key = VerifyingKey::from_matter(node.verfer(VerKeyCode::Ed25519N)?.into_static());
    let node_qb64 = node_key.to_qb64();
    let self_addressing = InceptionBuilder::new()
        .keys(vec![node_key.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .next_threshold(SigningThreshold::Simple(0))
        .build()?;
    let said = self_addressing.said().to_qb64();
    let body = resealed(&self_addressing, |text| {
        text.replace(
            &format!(r#""i":"{said}""#),
            &format!(r#""i":"{node_qb64}""#),
        )
    })?;
    let signer = Keys {
        pair: node,
        verifying: node_key,
        commitment: keys()?.commitment,
    };

    let outcome = PreVerifiedEvent::admit(parsed(signed_body(&body, &signer)?)?, None);

    assert_eq!(
        outcome.err(),
        Some(PreVerifiedEventError::Subject(
            RoleIdentifierError::NonTransferableController
        ))
    );
    Ok(())
}

#[test]
fn pre_verified_event_refuses_an_inception_away_from_sequence_number_zero() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let moved = resealed(&icp, |text| text.replace(r#""s":"0""#, r#""s":"1""#))?;
    let frame = parsed(signed_body(&moved, &current)?)?;
    assert_eq!(frame.sequence_no(), Number::new(1));

    let outcome = PreVerifiedEvent::admit(frame, None);

    assert_eq!(
        outcome.err(),
        Some(PreVerifiedEventError::InceptionNotAtZero)
    );
    Ok(())
}

#[test]
fn pre_verified_event_refuses_a_delegated_inception_away_from_sequence_number_zero() -> TestOutcome
{
    let (root_key, root_next, device_key, device_next) = (keys()?, keys()?, keys()?, keys()?);
    let root_aid = inception(&root_key, &root_next)?
        .identifier()
        .ok_or("root has no identifier")?;
    let dip = delegated_inception(root_aid, &device_key, &device_next)?;
    let moved = resealed(&dip, |text| text.replace(r#""s":"0""#, r#""s":"2""#))?;

    let outcome = PreVerifiedEvent::admit(parsed(signed_body(&moved, &device_key)?)?, None);

    assert_eq!(
        outcome.err(),
        Some(PreVerifiedEventError::InceptionNotAtZero)
    );
    Ok(())
}

#[test]
fn pre_verified_event_refuses_an_interaction_at_sequence_number_zero() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    let ixn = interaction(&aid, icp.said(), vec![])?;
    let moved = resealed(&ixn, |text| text.replace(r#""s":"1""#, r#""s":"0""#))?;
    let frame = parsed(signed_body(&moved, &current)?)?;
    assert_eq!(frame.sequence_no(), Number::new(0));

    let outcome = PreVerifiedEvent::admit(frame, None);

    assert_eq!(outcome.err(), Some(PreVerifiedEventError::SuccessorAtZero));
    Ok(())
}

#[test]
fn pre_verified_event_refuses_a_frame_with_no_controller_signature() -> TestOutcome {
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let bare = parsed(icp.as_bytes().to_vec())?;
    // One attachment group holding a controller signature group of count zero.
    let mut counted = icp.as_bytes().to_vec();
    counted.extend_from_slice(b"-VAB-AAA");
    let empty_group = parsed(counted)?;
    assert_eq!(bare.controller_sigs().len(), 0);
    assert_eq!(empty_group.controller_sigs().len(), 0);

    assert_eq!(
        PreVerifiedEvent::admit(bare, None).err(),
        Some(PreVerifiedEventError::Unsigned)
    );
    assert_eq!(
        PreVerifiedEvent::admit(empty_group, None).err(),
        Some(PreVerifiedEventError::Unsigned)
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pre_verified_event_enforces_the_exact_128_kib_frame_boundary() -> TestOutcome {
    // The default frame policy admits up to 1 MiB and 1,024 JSON members; a
    // caller may parse under any policy, so admission re-applies the mesh bound.
    let roomy = CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: 1_048_576,
            max_attachment_bytes: 1_048_576,
            max_attachment_groups: 64,
            max_signatures: 128,
            max_nesting_depth: 8,
        },
        JsonLimits::new(8_192, 32),
    );
    let (current, next) = (keys()?, keys()?);
    let icp = inception(&current, &next)?;
    let aid = icp.identifier().ok_or("inception has no identifier")?;
    // `digest_seals` 53-byte digest seals and one event seal whose sequence
    // number has `ordinal_digits` hex digits give byte-exact control of the
    // frame length.
    let frame_of = |digest_seals: u32,
                    ordinal_digits: u32|
     -> Result<ParsedCesrFrame, Box<dyn std::error::Error>> {
        let ordinal = 16_u128
            .checked_pow(ordinal_digits - 1)
            .ok_or("ordinal overflow")?;
        let anchors = (0..digest_seals)
            .map(|seal| said_of(&seal.to_be_bytes()).map(|d| Seal::Digest { d }))
            .chain(std::iter::once(Ok(Seal::Event {
                i: aid.clone(),
                s: Number::new(ordinal),
                d: icp.said().clone(),
            })))
            .collect::<Result<Vec<_>, _>>()?;
        let ixn = interaction(&aid, icp.said(), anchors)?;
        Ok(ParsedCesrFrame::parse(
            Bytes::from(signed_body(ixn.as_bytes(), &current)?),
            roomy,
        )?)
    };
    let at_limit = frame_of(2_465, 18)?;
    let over = frame_of(2_465, 19)?;
    assert_eq!(at_limit.raw().len(), HIGH_ASSURANCE_MAX_FRAME_BYTES);
    assert_eq!(over.raw().len(), HIGH_ASSURANCE_MAX_FRAME_BYTES + 1);

    assert_eq!(
        PreVerifiedEvent::admit(at_limit, None)?.sn(),
        SequenceNo::new(1)
    );
    assert_eq!(
        PreVerifiedEvent::admit(over, None).err(),
        Some(PreVerifiedEventError::Oversize { len: 131_073 })
    );
    Ok(())
}

#[test]
fn a_delegated_inception_with_a_basic_prefix_subject_never_parses() -> TestOutcome {
    let (root_key, root_next, device_key, device_next) = (keys()?, keys()?, keys()?, keys()?);
    let root_aid = inception(&root_key, &root_next)?
        .identifier()
        .ok_or("root has no identifier")?;
    let dip = delegated_inception(root_aid, &device_key, &device_next)?;
    let said = dip.said().to_qb64();
    let basic = device_key.verifying.to_qb64();
    let body = resealed(&dip, |text| {
        text.replace(&format!(r#""i":"{said}""#), &format!(r#""i":"{basic}""#))
    })?;

    let outcome = parsed(signed_body(&body, &device_key)?);

    assert!(
        matches!(
            outcome,
            Err(ParsedFrameError::Body(CodecError::Deserialize(
                DeserializeError::DelegatedPrefix(_)
            )))
        ),
        "{outcome:?}"
    );
    Ok(())
}
