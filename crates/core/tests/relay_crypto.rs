//! Comprehensive unit, adversarial, security, secret-hygiene, and property-based tests
//! for RFC 9180 HPKE `XWing + AesGcm256` Relay E2EE and Push-Decrypt Subkey teaser crypto.

use core::cmp::Ordering;
use core::convert::Infallible;
use core::hash::{Hash, Hasher};
use core::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::digest;
use keri::Rejection;
use keri_codec::InceptionBuilder;
use keri_events::{BasicPrefix, Identifier, Said, SigningThreshold, VerifyingKey};
use p256::elliptic_curve::ops::Reduce;
use p256::{Scalar, U256};
use proptest::prelude::*;
use selo_core::{
    Base64DecodeError, CommandSaid, DecryptionKeySlot, DeviceNodeAid, EnvelopeContext,
    EnvelopeSaid, ExposeSecret, HIGH_ASSURANCE_MAX_FRAME_BYTES, HpkeError, InceptionConfig,
    InfraNodeAid, KeyAlgorithm, KeyTransferability, MAX_INNER_SIGNATURES,
    MAX_PUSH_TEASER_WIRE_BYTES, MIN_SEALED_WIRE_BYTES, PushTeaserContext, RelayCryptoError,
    RetirePreviousOutcome, RoleIdentifierError, SealedPushTeaser, SealedRelayEnvelope, SecretSeed,
    SenderAid, SenderAuthority, SenderSigningSlot, Signer, SoftwareCustody, SoftwareKeyPair,
    TryCryptoRng, TryRng, WakeClass, XWING_ENCAPPED_KEY_BYTES, XWING_KEY_ID_BYTES,
    XWING_PUBLIC_KEY_BYTES, XWingEncryptionKeyring, XWingKeyId, XWingKeyPair, XWingKeyPurpose,
    XWingKeySlot, XWingPublicKey, delegate_incept, envelope_signing_transcript, incept, interact,
    open_push_teaser, open_relay, pq_pre_rotation_commitment, push_teaser_signing_transcript,
    seal_push_teaser, seal_push_teaser_with_signatures, seal_relay, seal_relay_with_signatures,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::Deserialize;
use serde::de::value::{BytesDeserializer, Error as ValueError};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

/// Deterministic sans-IO test CSPRNG backed by BLAKE3 XOF (zero ambient OS entropy).
struct DeterministicTestRng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicTestRng {
    fn from_tag(tag: &[u8]) -> Self {
        let hash = blake3::hash(tag);
        Self {
            seed: *hash.as_bytes(),
            counter: 0,
        }
    }

    fn fill_block(&mut self, dst: &mut [u8]) {
        let mut hasher = blake3::Hasher::new_keyed(&self.seed);
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let mut reader = hasher.finalize_xof();
        reader.fill(dst);
    }
}

impl TryRng for DeterministicTestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.fill_block(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.fill_block(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_block(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicTestRng {}

struct CountingSigner<'a, S: Signer> {
    inner: &'a S,
    sign_calls: AtomicUsize,
}

impl<'a, S: Signer> CountingSigner<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            sign_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.sign_calls.load(AtomicOrdering::SeqCst)
    }
}

impl<S: Signer> Signer for CountingSigner<'_, S> {
    type Error = S::Error;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        self.inner.current_verifying_key()
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        self.sign_calls.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner.sign_indexed(payload, index, ondex)
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        self.inner.sign_unindexed(payload)
    }
}

struct ControllerFixture {
    custody: SoftwareCustody,
    kel: VerifiedKel,
    aid: Identifier<'static>,
}

struct MultisigFixture {
    kel: VerifiedKel,
    aid: Identifier<'static>,
}

fn test_seed(tag: u8) -> Result<SecretSeed, Box<dyn core::error::Error>> {
    let mut raw = *blake3::hash(&[b's', b'e', b'e', b'd', tag]).as_bytes();
    Ok(SecretSeed::from_bytes(&mut raw)?)
}

fn incept_controller(
    algorithm: KeyAlgorithm,
    seed_tag: u8,
) -> Result<ControllerFixture, Box<dyn core::error::Error>> {
    let custody = SoftwareCustody::from_seed(algorithm, test_seed(seed_tag)?)?;
    let config = InceptionConfig::from_custody(&custody)?;
    let incepted = incept(&custody, &config)?;
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel = verifier.verify_kel_stream(incepted.inception_frame.as_bytes())?;
    let aid = incepted.aid.as_identifier().clone();
    Ok(ControllerFixture { custody, kel, aid })
}

fn sender_of(aid: &Identifier<'static>) -> SenderAid {
    SenderAid::new(aid.clone())
}

fn device_of(aid: &Identifier<'static>) -> Result<DeviceNodeAid, RoleIdentifierError> {
    DeviceNodeAid::new(aid.clone())
}

fn make_context(
    sender_aid: &Identifier<'static>,
    recipient_aid: &Identifier<'static>,
    command_payload: &[u8],
    wake_class: WakeClass,
) -> Result<EnvelopeContext, Box<dyn core::error::Error>> {
    let sender = sender_of(sender_aid);
    let recipient = device_of(recipient_aid)?;
    let command_said = CommandSaid::derive(&sender, &recipient, command_payload)?;
    Ok(EnvelopeContext::new(
        sender,
        recipient,
        command_said,
        wake_class,
    ))
}

/// The SAID of the envelope a teaser announces, in the tests that seal no such envelope.
const ANNOUNCED_ENVELOPE: &str = "EAnnouncedAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The context of a teaser that announces an envelope sent under `envelope`.
fn teaser_context(envelope: &EnvelopeContext) -> Result<PushTeaserContext, RoleIdentifierError> {
    Ok(PushTeaserContext::new(
        envelope.clone(),
        EnvelopeSaid::parse(ANNOUNCED_ENVELOPE)?,
    ))
}

fn cbor<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded)?;
    Ok(encoded)
}

/// The message of the semantic rejection `encoded` draws when decoded as `T`:
/// a refusal of the value, never a CBOR syntax or framing failure.
fn cbor_rejection<T: serde::de::DeserializeOwned + core::fmt::Debug>(
    encoded: &[u8],
) -> Result<String, Box<dyn core::error::Error>> {
    match ciborium::from_reader::<T, _>(encoded) {
        Err(ciborium::de::Error::Semantic(_, message)) => Ok(message),
        other => Err(format!("expected a semantic rejection, got {other:?}").into()),
    }
}

/// The message of the data rejection `text` draws when decoded as `T`, without
/// the source position `serde_json` appends to some of them: a refusal of the
/// value, never a JSON syntax failure.
fn json_rejection<T: serde::de::DeserializeOwned + core::fmt::Debug>(
    text: &str,
) -> Result<String, Box<dyn core::error::Error>> {
    match serde_json::from_str::<T>(text) {
        Err(refusal) if refusal.is_data() => {
            let message = refusal.to_string();
            let end = message.rfind(" at line ").unwrap_or(message.len());
            Ok(message[..end].to_owned())
        }
        other => Err(format!("expected a data rejection, got {other:?}").into()),
    }
}

fn make_keypair(
    purpose: XWingKeyPurpose,
    tag: u8,
) -> Result<XWingKeyPair, Box<dyn core::error::Error>> {
    Ok(XWingKeyPair::from_seed(purpose, test_seed(tag)?)?)
}

/// All 7 RFC 7748 Curve25519 low-order u-coordinates plus a non-canonical high-bit-set `2^255`.
const X25519_LOW_ORDER_POINTS: [[u8; 32]; 8] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
];

fn incept_multisig_kel(
    members: &[&SoftwareKeyPair],
    threshold: SigningThreshold,
) -> Result<MultisigFixture, Box<dyn core::error::Error>> {
    let mut keys = Vec::with_capacity(members.len());
    let mut next_digests = Vec::with_capacity(members.len());
    for kp in members {
        let vk = kp.current_verifying_key()?;
        next_digests.push(pq_pre_rotation_commitment(&vk)?);
        keys.push(vk);
    }
    let icp = InceptionBuilder::new()
        .keys(keys)
        .threshold(threshold.clone())
        .next_keys(next_digests)
        .next_threshold(threshold)
        .build()?;

    let mut attached = Vec::with_capacity(members.len());
    for (idx, kp) in members.iter().enumerate() {
        let index = u32::try_from(idx)?;
        attached.push(kp.sign_indexed(icp.as_bytes(), index, None)?);
    }
    let group = cesr_stream::group::ControllerIdxSigs::from_indexed_signatures(&attached)?;
    let framed = icp.frame_v1(&group, None)?;
    let verifier = Verifier::new(VerificationPolicy::standard());
    let kel = verifier.verify_kel_stream(&framed)?;
    let aid = kel.state().prefix().clone().into_static();
    Ok(MultisigFixture { kel, aid })
}

fn high_s_twin(
    low_siger: &Siger<'static>,
    index: u32,
) -> Result<Siger<'static>, Box<dyn core::error::Error>> {
    let raw_low = low_siger.raw();
    assert_eq!(raw_low.len(), 64);
    let mut high_raw = [0u8; 64];
    high_raw[..32].copy_from_slice(&raw_low[..32]);
    let s_scalar = Scalar::reduce(U256::from_be_slice(&raw_low[32..64]));
    high_raw[32..64].copy_from_slice(&(-s_scalar).to_bytes());
    assert_ne!(high_raw, raw_low);
    let indexer = IndexerBuilder::new()
        .with_code(IndexedSigCode::ECDSA256r1Crt)
        .with_index(index)?
        .with_raw(high_raw.to_vec())?;
    Ok(Siger::new(indexer))
}

fn assert_relay_round_trip(
    alg: KeyAlgorithm,
    tag: u8,
    payload: &[u8],
    rng: &mut DeterministicTestRng,
) -> TestOutcome {
    let sender = incept_controller(alg, tag)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, tag + 10)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, tag + 20)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"cmd:approve-pr:42",
        WakeClass::UserActionRequired,
    )?;
    let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;
    let sealed = seal_relay(&ctx, relay_keyring.active_public_key(), &slot, payload, rng)?;
    assert_eq!(sealed.recipient_key_id(), relay_keyring.active_key_id());
    assert_eq!(
        sealed.encapped_key_bytes(),
        &sealed.as_bytes()
            [2 + XWING_KEY_ID_BYTES..2 + XWING_KEY_ID_BYTES + XWING_ENCAPPED_KEY_BYTES]
    );
    assert_ne!(sealed.ciphertext_bytes(), b"");

    let reparsed = SealedRelayEnvelope::from_bytes(sealed.clone().into_bytes())?;
    assert_eq!(reparsed, sealed);

    let opened = open_relay(
        &ctx,
        &relay_keyring,
        SenderAuthority::from(&sender.kel),
        &reparsed,
    )?;
    assert_eq!(opened.plaintext(), payload);
    assert_eq!(opened.context(), &ctx);
    assert_eq!(
        opened.decrypted_with(),
        DecryptionKeySlot::Active {
            version: 1,
            key_id: relay_keyring.active_key_id(),
        }
    );
    assert_eq!(opened.verified_signature_count(), 1);
    assert_eq!(opened.into_plaintext().as_slice(), payload);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn round_trip_relay_ed25519_and_p256() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"round-trip-relay");
    for (alg, tag) in [(KeyAlgorithm::Ed25519, 1u8), (KeyAlgorithm::Secp256r1, 2u8)] {
        assert_relay_round_trip(alg, tag, b"", &mut rng)?;
        assert_relay_round_trip(
            alg,
            tag,
            b"Research agent finished - approve PR merge?",
            &mut rng,
        )?;
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn round_trip_push_teaser_ed25519_and_p256() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"round-trip-push");
    for (alg, tag) in [(KeyAlgorithm::Ed25519, 3u8), (KeyAlgorithm::Secp256r1, 4u8)] {
        let sender = incept_controller(alg, tag)?;
        let recipient = incept_controller(KeyAlgorithm::Ed25519, tag + 10)?;
        let push_keyring =
            XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, tag + 30)?);
        let ctx = make_context(
            &sender.aid,
            &recipient.aid,
            b"cmd:push:42",
            WakeClass::UserActionRequired,
        )?;
        let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;
        let teaser_pt = b"Research agent finished -- approve PR merge?";
        let sealed_teaser = seal_push_teaser(
            &teaser_context(&ctx)?,
            push_keyring.active_public_key(),
            &slot,
            teaser_pt,
            &mut rng,
        )?;
        assert!(sealed_teaser.as_bytes().len() <= MAX_PUSH_TEASER_WIRE_BYTES);
        assert_eq!(
            sealed_teaser.recipient_key_id(),
            push_keyring.active_key_id()
        );
        assert_eq!(
            sealed_teaser.encapped_key_bytes(),
            &sealed_teaser.as_bytes()
                [2 + XWING_KEY_ID_BYTES..2 + XWING_KEY_ID_BYTES + XWING_ENCAPPED_KEY_BYTES]
        );
        assert_ne!(sealed_teaser.ciphertext_bytes(), b"");

        let reparsed = SealedPushTeaser::from_bytes(sealed_teaser.clone().into_bytes())?;
        let opened = open_push_teaser(
            &teaser_context(&ctx)?,
            &push_keyring,
            SenderAuthority::from(&sender.kel),
            &reparsed,
        )?;
        assert_eq!(opened.plaintext(), teaser_pt);
        assert_eq!(opened.context(), &teaser_context(&ctx)?);
        assert_eq!(
            opened.decrypted_with(),
            DecryptionKeySlot::Active {
                version: 1,
                key_id: push_keyring.active_key_id(),
            }
        );
        assert_eq!(opened.verified_signature_count(), 1);
        assert_eq!(opened.into_plaintext().as_slice(), teaser_pt);
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn round_trip_large_relay_payload_and_delegated_aid() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"large-delegated");
    let root_custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, test_seed(41)?)?;
    let root_config = InceptionConfig::from_custody(&root_custody)?;
    let mut root_icp = incept(&root_custody, &root_config)?;
    let verifier = Verifier::new(VerificationPolicy::standard());
    let root_kel = verifier.verify_kel_stream(root_icp.inception_frame.as_bytes())?;

    let agent_custody = SoftwareCustody::from_seed(KeyAlgorithm::Secp256r1, test_seed(42)?)?;
    let agent_config = InceptionConfig::from_custody(&agent_custody)?;
    let delegated = delegate_incept(root_icp.aid.clone(), &agent_custody, &agent_config)?;
    let anchor = interact(
        &mut root_icp.controller,
        &root_custody,
        &root_kel,
        vec![delegated.anchor_seal.clone()],
    )?;
    let mut full_root = root_icp.inception_frame.as_bytes().to_vec();
    full_root.extend_from_slice(anchor.interaction_frame.as_bytes());
    let verified_root = verifier.verify_kel_stream(&full_root)?;
    let agent_kel = verifier
        .verify_delegated_kel_stream(delegated.inception_frame.as_bytes(), &verified_root)?;

    let recipient = incept_controller(KeyAlgorithm::Ed25519, 43)?;
    let relay_keyring = XWingEncryptionKeyring::new(XWingKeyPair::generate(
        XWingKeyPurpose::RelayEnvelope,
        &mut rng,
    )?);

    let ctx = make_context(
        delegated.aid.as_identifier(),
        &recipient.aid,
        b"large-command-64k",
        WakeClass::BackgroundSync,
    )?;
    let large_payload = vec![0x5Au8; 65_536];
    let slot = SenderSigningSlot::from_verified_kel(&agent_custody, &agent_kel)?;
    let sealed = seal_relay(
        &ctx,
        relay_keyring.active_public_key(),
        &slot,
        &large_payload,
        &mut rng,
    )?;
    let opened = open_relay(
        &ctx,
        &relay_keyring,
        SenderAuthority::VerifiedKel(&agent_kel),
        &sealed,
    )?;
    assert_eq!(opened.plaintext(), large_payload.as_slice());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn non_transferable_basic_prefix_round_trip() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"basic-prefix-ok");
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 50)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 51)?);

    for (alg, seed_tag) in [
        (KeyAlgorithm::Ed25519, 52u8),
        (KeyAlgorithm::Secp256r1, 53u8),
    ] {
        let infra_kp = SoftwareKeyPair::from_seed_with_transferability(
            alg,
            KeyTransferability::NonTransferable,
            test_seed(seed_tag)?,
        )?;
        let prefix = infra_kp.basic_prefix();
        let node = InfraNodeAid::parse(&prefix.as_matter().to_qb64())?;
        assert_eq!(node.as_basic_prefix(), &prefix);

        let sender_aid = Identifier::Basic(prefix.clone());
        let ctx = make_context(
            &sender_aid,
            &recipient.aid,
            b"watcher-alert-1",
            WakeClass::UserActionRequired,
        )?;
        let slot = SenderSigningSlot::single_key(&infra_kp);
        let sealed = seal_relay(
            &ctx,
            relay_keyring.active_public_key(),
            &slot,
            b"duplicity-alarm",
            &mut rng,
        )?;
        let opened = open_relay(&ctx, &relay_keyring, SenderAuthority::from(&node), &sealed)?;
        assert_eq!(opened.plaintext(), b"duplicity-alarm");
        assert_eq!(opened.verified_signature_count(), 1);

        let wrong_infra = SoftwareKeyPair::from_seed_with_transferability(
            alg,
            KeyTransferability::NonTransferable,
            test_seed(seed_tag + 100)?,
        )?;
        let wrong_slot = SenderSigningSlot::single_key(&wrong_infra);
        assert!(matches!(
            seal_relay(
                &ctx,
                relay_keyring.active_public_key(),
                &wrong_slot,
                b"spoof",
                &mut rng
            ),
            Err(RelayCryptoError::SenderAidMismatch)
        ));
        let non_zero_slot = SenderSigningSlot::at_index(&infra_kp, 1);
        assert!(matches!(
            seal_relay(
                &ctx,
                relay_keyring.active_public_key(),
                &non_zero_slot,
                b"wrong-index",
                &mut rng
            ),
            Err(RelayCryptoError::SenderKeyNotActive)
        ));
        let wrong_node = InfraNodeAid::new(wrong_infra.basic_prefix())?;
        assert!(matches!(
            open_relay(
                &ctx,
                &relay_keyring,
                SenderAuthority::InfraNode(&wrong_node),
                &sealed,
            ),
            Err(RelayCryptoError::SenderAidMismatch)
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn transferable_basic_prefix_refused_without_kel() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"basic-prefix-deny");
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 54)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 55)?);

    for (alg, seed_tag) in [
        (KeyAlgorithm::Ed25519, 56u8),
        (KeyAlgorithm::Secp256r1, 57u8),
    ] {
        let transferable_kp = SoftwareKeyPair::from_seed(alg, test_seed(seed_tag)?)?;
        let transferable_prefix: BasicPrefix<'static> = transferable_kp.basic_prefix();
        // A transferable prefix is never an infrastructure node, so no key-only
        // authority can be built for it.
        assert_eq!(
            InfraNodeAid::new(transferable_prefix.clone()),
            Err(RoleIdentifierError::TransferableInfraPrefix)
        );
        assert_eq!(
            InfraNodeAid::parse(&transferable_prefix.as_matter().to_qb64()),
            Err(RoleIdentifierError::TransferableInfraPrefix)
        );

        let transferable_aid = Identifier::Basic(transferable_prefix.clone());
        let ctx = make_context(
            &transferable_aid,
            &recipient.aid,
            b"bypass-attempt",
            WakeClass::UserActionRequired,
        )?;
        let slot = SenderSigningSlot::single_key(&transferable_kp);
        let sealed = seal_relay(
            &ctx,
            relay_keyring.active_public_key(),
            &slot,
            b"forged-after-rotation",
            &mut rng,
        )?;
        // The same public key under its non-transferable code is a different
        // identifier: it does not prove the transferable sender the context names.
        let same_key_node = SoftwareKeyPair::from_seed_with_transferability(
            alg,
            KeyTransferability::NonTransferable,
            test_seed(seed_tag)?,
        )?;
        let same_key_prefix = same_key_node.basic_prefix();
        assert_eq!(
            same_key_prefix.as_matter().raw(),
            transferable_prefix.as_matter().raw()
        );
        let same_key_authority = InfraNodeAid::new(same_key_prefix)?;
        assert!(matches!(
            open_relay(
                &ctx,
                &relay_keyring,
                SenderAuthority::InfraNode(&same_key_authority),
                &sealed,
            ),
            Err(RelayCryptoError::SenderAidMismatch)
        ));
    }

    assert_eq!(
        InfraNodeAid::parse("not-qb64"),
        Err(RoleIdentifierError::Malformed)
    );
    // Regression vectors discovered by Bolero libFuzzer: embedded `=` padding must fail closed without panicking.
    for fuzz_vector in ["", "RA----0=", "RJfRJJ0=JJ1"] {
        assert_eq!(
            InfraNodeAid::parse(fuzz_vector),
            Err(RoleIdentifierError::Malformed)
        );
        assert_eq!(
            CommandSaid::parse(fuzz_vector),
            Err(RoleIdentifierError::Malformed)
        );
    }
    let said_qb64 = CommandSaid::derive(
        &sender_of(&recipient.aid),
        &device_of(&recipient.aid)?,
        b"x",
    )?
    .to_qb64();
    assert_eq!(
        InfraNodeAid::parse(&said_qb64),
        Err(RoleIdentifierError::Malformed)
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multisig_relay_and_push_teaser_threshold_enforcement() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"multisig-threshold");
    let kp0 = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, test_seed(60)?)?;
    let kp1 = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, test_seed(61)?)?;
    let kp2 = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, test_seed(62)?)?;

    let multisig = incept_multisig_kel(&[&kp0, &kp1, &kp2], SigningThreshold::Simple(2))?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 63)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 64)?);
    let push_keyring = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, 65)?);

    let ctx = make_context(
        &multisig.aid,
        &recipient.aid,
        b"multisig-cmd-1",
        WakeClass::UserActionRequired,
    )?;

    let single_slot = SenderSigningSlot::at_index(&kp0, 0);
    let single_sealed = seal_relay(
        &ctx,
        relay_keyring.active_public_key(),
        &single_slot,
        b"needs-two",
        &mut rng,
    )?;
    assert!(matches!(
        open_relay(
            &ctx,
            &relay_keyring,
            SenderAuthority::VerifiedKel(&multisig.kel),
            &single_sealed,
        ),
        Err(RelayCryptoError::SenderAuthenticationFailed {
            source: Rejection::MissingSignatures { verified: 1, .. }
        })
    ));

    let relay_tx =
        envelope_signing_transcript(&ctx, relay_keyring.active_public_key(), b"approved-by-two")?;
    let s0 = kp0.sign_indexed(relay_tx.as_slice(), 0, None)?;
    let s2 = kp2.sign_indexed(relay_tx.as_slice(), 2, None)?;
    let ms_relay = seal_relay_with_signatures(
        &ctx,
        relay_keyring.active_public_key(),
        &[s0.clone(), s2],
        b"approved-by-two",
        &mut rng,
    )?;
    let opened_ms = open_relay(
        &ctx,
        &relay_keyring,
        SenderAuthority::VerifiedKel(&multisig.kel),
        &ms_relay,
    )?;
    assert_eq!(opened_ms.plaintext(), b"approved-by-two");
    assert_eq!(opened_ms.verified_signature_count(), 2);

    let push_tx = push_teaser_signing_transcript(
        &teaser_context(&ctx)?,
        push_keyring.active_public_key(),
        b"approve co-sign?",
    )?;
    let ps0 = kp0.sign_indexed(push_tx.as_slice(), 0, None)?;
    let ps1 = kp1.sign_indexed(push_tx.as_slice(), 1, None)?;
    let ms_teaser = seal_push_teaser_with_signatures(
        &teaser_context(&ctx)?,
        push_keyring.active_public_key(),
        &[ps0, ps1],
        b"approve co-sign?",
        &mut rng,
    )?;
    assert!(ms_teaser.as_bytes().len() <= MAX_PUSH_TEASER_WIRE_BYTES);
    let opened_teaser = open_push_teaser(
        &teaser_context(&ctx)?,
        &push_keyring,
        SenderAuthority::VerifiedKel(&multisig.kel),
        &ms_teaser,
    )?;
    assert_eq!(opened_teaser.plaintext(), b"approve co-sign?");
    assert_eq!(opened_teaser.verified_signature_count(), 2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pre_signed_signature_count_boundaries() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"sig-count-bounds");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 64)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 65)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 66)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"sig-bounds",
        WakeClass::BackgroundSync,
    )?;
    let tx = envelope_signing_transcript(&ctx, relay_keyring.active_public_key(), b"x")?;
    let s0 = sender.custody.sign_indexed(tx.as_slice(), 0, None)?;

    assert!(matches!(
        seal_relay_with_signatures(&ctx, relay_keyring.active_public_key(), &[], b"x", &mut rng),
        Err(RelayCryptoError::InvalidSignatureCount { actual: 0, .. })
    ));
    let exact_max_sigs = vec![s0.clone(); MAX_INNER_SIGNATURES];
    let sealed_16 = seal_relay_with_signatures(
        &ctx,
        relay_keyring.active_public_key(),
        &exact_max_sigs,
        b"x",
        &mut rng,
    )?;
    assert_eq!(sealed_16.recipient_key_id(), relay_keyring.active_key_id());
    let too_many = vec![s0; MAX_INNER_SIGNATURES + 1];
    assert!(matches!(
        seal_relay_with_signatures(
            &ctx,
            relay_keyring.active_public_key(),
            &too_many,
            b"x",
            &mut rng
        ),
        Err(RelayCryptoError::InvalidSignatureCount { actual: 17, .. })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn p256_malleable_twin_deduplicates_by_key_index() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"p256-malleable");
    let kp0 = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, test_seed(66)?)?;
    let kp1 = SoftwareKeyPair::from_seed(KeyAlgorithm::Secp256r1, test_seed(67)?)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 68)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 69)?);

    // 2-of-2 KEL: low-S + high-S twin of index 0 MUST fail with verified: 1!
    let two_of_two = incept_multisig_kel(&[&kp0, &kp1], SigningThreshold::Simple(2))?;
    let ctx2 = make_context(
        &two_of_two.aid,
        &recipient.aid,
        b"malleable-2-of-2",
        WakeClass::UserActionRequired,
    )?;
    let tx2 =
        envelope_signing_transcript(&ctx2, relay_keyring.active_public_key(), b"twin-attack")?;
    let low2 = kp0.sign_indexed(tx2.as_slice(), 0, None)?;
    let high2 = high_s_twin(&low2, 0)?;
    let twin_sealed = seal_relay_with_signatures(
        &ctx2,
        relay_keyring.active_public_key(),
        &[low2, high2],
        b"twin-attack",
        &mut rng,
    )?;
    assert!(matches!(
        open_relay(
            &ctx2,
            &relay_keyring,
            SenderAuthority::VerifiedKel(&two_of_two.kel),
            &twin_sealed,
        ),
        Err(RelayCryptoError::SenderAuthenticationFailed {
            source: Rejection::MissingSignatures { verified: 1, .. }
        })
    ));

    // 1-of-1 KEL: low-S + high-S twin of index 0 MUST report verified_signature_count() == 1!
    let one_of_one = incept_multisig_kel(&[&kp0], SigningThreshold::Simple(1))?;
    let ctx1 = make_context(
        &one_of_one.aid,
        &recipient.aid,
        b"malleable-1-of-1",
        WakeClass::BackgroundSync,
    )?;
    let tx1 = envelope_signing_transcript(&ctx1, relay_keyring.active_public_key(), b"twin-check")?;
    let low1 = kp0.sign_indexed(tx1.as_slice(), 0, None)?;
    let high1 = high_s_twin(&low1, 0)?;
    let sealed_1 = seal_relay_with_signatures(
        &ctx1,
        relay_keyring.active_public_key(),
        &[low1, high1],
        b"twin-check",
        &mut rng,
    )?;
    let opened_1 = open_relay(
        &ctx1,
        &relay_keyring,
        SenderAuthority::VerifiedKel(&one_of_one.kel),
        &sealed_1,
    )?;
    assert_eq!(opened_1.verified_signature_count(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn bit_flip_tamper_across_all_wire_segments() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"bit-flip");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 70)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 71)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 72)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"tamper-cmd",
        WakeClass::UserActionRequired,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let sealed = seal_relay(
        &ctx,
        relay_keyring.active_public_key(),
        &slot,
        b"secret-payload-for-tamper-check",
        &mut rng,
    )?;
    let orig = sealed.as_bytes();

    let mut bad_ver = orig.to_vec();
    bad_ver[0] ^= 0x01;
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(Bytes::from(bad_ver)),
        Err(RelayCryptoError::UnsupportedWireVersion { version: 0x00 })
    ));

    let mut bad_purpose = orig.to_vec();
    bad_purpose[1] = 0x02;
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(Bytes::from(bad_purpose)),
        Err(RelayCryptoError::WirePurposeMismatch {
            expected: XWingKeyPurpose::RelayEnvelope,
            actual: 0x02
        })
    ));

    let mut bad_kid = orig.to_vec();
    bad_kid[2] ^= 0x80;
    let parsed_kid = SealedRelayEnvelope::from_bytes(Bytes::from(bad_kid))?;
    assert!(matches!(
        open_relay(
            &ctx,
            &relay_keyring,
            SenderAuthority::VerifiedKel(&sender.kel),
            &parsed_kid
        ),
        Err(RelayCryptoError::UnknownRecipientKey { .. })
    ));

    let tamper_offsets = [
        2 + XWING_KEY_ID_BYTES,
        2 + XWING_KEY_ID_BYTES + 1088,
        orig.len() - 32,
        orig.len() - 1,
    ];
    for offset in tamper_offsets {
        let mut flipped = orig.to_vec();
        flipped[offset] ^= 0x01;
        let parsed = SealedRelayEnvelope::from_bytes(Bytes::from(flipped))?;
        assert!(matches!(
            open_relay(
                &ctx,
                &relay_keyring,
                SenderAuthority::VerifiedKel(&sender.kel),
                &parsed,
            ),
            Err(RelayCryptoError::HpkeOpen { .. })
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn non_contributory_x25519_rejected_on_both_sender_and_receiver() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"non-contrib");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 75)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 76)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 77)?);

    let valid_pk = relay_keyring.active_public_key().as_bytes();
    for low_order in X25519_LOW_ORDER_POINTS {
        let mut poisoned_pk = *valid_pk;
        poisoned_pk[1184..1216].copy_from_slice(&low_order);
        assert!(matches!(
            XWingPublicKey::from_bytes(XWingKeyPurpose::RelayEnvelope, &poisoned_pk),
            Err(RelayCryptoError::NonContributoryPublicKey)
        ));
    }
    assert!(matches!(
        XWingPublicKey::from_bytes(XWingKeyPurpose::RelayEnvelope, &[0u8; 10]),
        Err(RelayCryptoError::InvalidPublicKeyLength { actual: 10 })
    ));
    let invalid_mlkem = [0xFFu8; XWING_PUBLIC_KEY_BYTES];
    assert!(matches!(
        XWingPublicKey::from_bytes(XWingKeyPurpose::RelayEnvelope, &invalid_mlkem),
        Err(RelayCryptoError::InvalidPublicKey { .. })
    ));

    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"non-contrib-decap",
        WakeClass::BackgroundSync,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let sealed = seal_relay(
        &ctx,
        relay_keyring.active_public_key(),
        &slot,
        b"payload",
        &mut rng,
    )?;
    for low_order in X25519_LOW_ORDER_POINTS {
        let mut bad_wire = sealed.as_bytes().to_vec();
        bad_wire[18 + 1088..18 + 1120].copy_from_slice(&low_order);
        let parsed = SealedRelayEnvelope::from_bytes(Bytes::from(bad_wire))?;
        assert!(matches!(
            open_relay(
                &ctx,
                &relay_keyring,
                SenderAuthority::VerifiedKel(&sender.kel),
                &parsed,
            ),
            Err(RelayCryptoError::HpkeOpen {
                source: selo_core::HpkeError::DecapError
            })
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn wrong_aad_mutations_fail_closed() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"wrong-aad");
    let alice = incept_controller(KeyAlgorithm::Ed25519, 80)?;
    let bob = incept_controller(KeyAlgorithm::Ed25519, 81)?;
    let charlie = incept_controller(KeyAlgorithm::Ed25519, 82)?;
    let bob_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 83)?);

    let ctx = make_context(
        &alice.aid,
        &bob.aid,
        b"cmd-original",
        WakeClass::UserActionRequired,
    )?;
    let alice_slot = SenderSigningSlot::from_verified_kel(&alice.custody, &alice.kel)?;
    let sealed = seal_relay(
        &ctx,
        bob_keyring.active_public_key(),
        &alice_slot,
        b"approve transfer $100",
        &mut rng,
    )?;

    let wrong_sender_ctx = EnvelopeContext::new(
        sender_of(&bob.aid),
        device_of(&bob.aid)?,
        ctx.command_said().clone(),
        WakeClass::UserActionRequired,
    );
    assert!(matches!(
        open_relay(
            &wrong_sender_ctx,
            &bob_keyring,
            SenderAuthority::VerifiedKel(&bob.kel),
            &sealed,
        ),
        Err(RelayCryptoError::HpkeOpen { .. })
    ));

    let wrong_contexts = [
        EnvelopeContext::new(
            sender_of(&alice.aid),
            device_of(&charlie.aid)?,
            ctx.command_said().clone(),
            WakeClass::UserActionRequired,
        ),
        EnvelopeContext::new(
            sender_of(&alice.aid),
            device_of(&bob.aid)?,
            CommandSaid::derive(
                &sender_of(&alice.aid),
                &device_of(&bob.aid)?,
                b"cmd-swapped",
            )?,
            WakeClass::UserActionRequired,
        ),
        EnvelopeContext::new(
            sender_of(&alice.aid),
            device_of(&bob.aid)?,
            ctx.command_said().clone(),
            WakeClass::BackgroundSync,
        ),
    ];
    for wrong_ctx in wrong_contexts {
        assert!(matches!(
            open_relay(
                &wrong_ctx,
                &bob_keyring,
                SenderAuthority::VerifiedKel(&alice.kel),
                &sealed,
            ),
            Err(RelayCryptoError::HpkeOpen { .. })
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn spoofed_sender_wrong_key_and_aid_mismatches() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"spoof-wrong-key");
    let alice = incept_controller(KeyAlgorithm::Ed25519, 80)?;
    let bob = incept_controller(KeyAlgorithm::Ed25519, 81)?;
    let bob_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 83)?);
    let charlie_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 84)?);

    let ctx = make_context(
        &alice.aid,
        &bob.aid,
        b"cmd-original",
        WakeClass::UserActionRequired,
    )?;
    let alice_slot = SenderSigningSlot::from_verified_kel(&alice.custody, &alice.kel)?;
    let sealed = seal_relay(
        &ctx,
        bob_keyring.active_public_key(),
        &alice_slot,
        b"approve transfer $100",
        &mut rng,
    )?;

    assert!(matches!(
        open_relay(
            &ctx,
            &charlie_keyring,
            SenderAuthority::VerifiedKel(&alice.kel),
            &sealed,
        ),
        Err(RelayCryptoError::UnknownRecipientKey { .. })
    ));

    let bob_spoof_slot = SenderSigningSlot::single_key(&bob.custody);
    let spoofed = seal_relay(
        &ctx,
        bob_keyring.active_public_key(),
        &bob_spoof_slot,
        b"spoofed from bob",
        &mut rng,
    )?;
    assert!(matches!(
        open_relay(
            &ctx,
            &bob_keyring,
            SenderAuthority::VerifiedKel(&alice.kel),
            &spoofed,
        ),
        Err(RelayCryptoError::SenderAuthenticationFailed { .. })
    ));

    assert!(matches!(
        SenderSigningSlot::from_verified_kel(&bob.custody, &alice.kel),
        Err(RelayCryptoError::SenderKeyNotActive)
    ));
    let bob_sender_ctx = make_context(&bob.aid, &bob.aid, b"mismatch", WakeClass::BackgroundSync)?;
    assert!(matches!(
        seal_relay(
            &bob_sender_ctx,
            bob_keyring.active_public_key(),
            &alice_slot,
            b"mismatch",
            &mut rng,
        ),
        Err(RelayCryptoError::SenderAidMismatch)
    ));
    assert!(matches!(
        open_relay(
            &ctx,
            &bob_keyring,
            SenderAuthority::VerifiedKel(&bob.kel),
            &sealed,
        ),
        Err(RelayCryptoError::SenderAidMismatch)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn davis_surreptitious_forwarding_rejected() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"davis-forward");
    let alice = incept_controller(KeyAlgorithm::Ed25519, 80)?;
    let bob = incept_controller(KeyAlgorithm::Ed25519, 81)?;
    let charlie = incept_controller(KeyAlgorithm::Ed25519, 82)?;
    let bob_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 83)?);
    let charlie_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 84)?);

    let ctx = make_context(
        &alice.aid,
        &bob.aid,
        b"cmd-original",
        WakeClass::UserActionRequired,
    )?;
    let alice_to_bob_tx =
        envelope_signing_transcript(&ctx, bob_keyring.active_public_key(), b"i love you")?;
    let alice_sig = alice
        .custody
        .sign_indexed(alice_to_bob_tx.as_slice(), 0, None)?;
    let forwarded_ctx = make_context(
        &alice.aid,
        &charlie.aid,
        b"cmd-original",
        WakeClass::UserActionRequired,
    )?;
    let forwarded = seal_relay_with_signatures(
        &forwarded_ctx,
        charlie_keyring.active_public_key(),
        &[alice_sig],
        b"i love you",
        &mut rng,
    )?;
    assert!(matches!(
        open_relay(
            &forwarded_ctx,
            &charlie_keyring,
            SenderAuthority::VerifiedKel(&alice.kel),
            &forwarded,
        ),
        Err(RelayCryptoError::SenderAuthenticationFailed { .. })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn cross_purpose_refusal_across_keys_keyrings_and_wire_frames() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"cross-purpose");
    let alice = incept_controller(KeyAlgorithm::Ed25519, 86)?;
    let bob = incept_controller(KeyAlgorithm::Ed25519, 87)?;
    let bob_relay = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 88)?);
    let bob_push = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, 89)?);

    let ctx = make_context(
        &alice.aid,
        &bob.aid,
        b"purpose-cmd",
        WakeClass::BackgroundSync,
    )?;
    let slot = SenderSigningSlot::single_key(&alice.custody);
    let valid_relay = seal_relay(&ctx, bob_relay.active_public_key(), &slot, b"hi", &mut rng)?;
    let valid_teaser = seal_push_teaser(
        &teaser_context(&ctx)?,
        bob_push.active_public_key(),
        &slot,
        b"hi",
        &mut rng,
    )?;

    assert!(matches!(
        seal_relay(&ctx, bob_push.active_public_key(), &slot, b"x", &mut rng),
        Err(RelayCryptoError::KeyPurposeMismatch {
            expected: XWingKeyPurpose::RelayEnvelope,
            actual: XWingKeyPurpose::PushTeaser
        })
    ));
    assert!(matches!(
        seal_push_teaser(
            &teaser_context(&ctx)?,
            bob_relay.active_public_key(),
            &slot,
            b"x",
            &mut rng
        ),
        Err(RelayCryptoError::KeyPurposeMismatch {
            expected: XWingKeyPurpose::PushTeaser,
            actual: XWingKeyPurpose::RelayEnvelope
        })
    ));
    assert!(matches!(
        open_relay(
            &ctx,
            &bob_push,
            SenderAuthority::VerifiedKel(&alice.kel),
            &valid_relay
        ),
        Err(RelayCryptoError::KeyPurposeMismatch {
            expected: XWingKeyPurpose::RelayEnvelope,
            actual: XWingKeyPurpose::PushTeaser
        })
    ));
    assert!(matches!(
        open_push_teaser(
            &teaser_context(&ctx)?,
            &bob_relay,
            SenderAuthority::VerifiedKel(&alice.kel),
            &valid_teaser
        ),
        Err(RelayCryptoError::KeyPurposeMismatch {
            expected: XWingKeyPurpose::PushTeaser,
            actual: XWingKeyPurpose::RelayEnvelope
        })
    ));
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(valid_teaser.shared().clone()),
        Err(RelayCryptoError::WirePurposeMismatch { .. })
    ));
    assert!(matches!(
        SealedPushTeaser::from_bytes(valid_relay.shared().clone()),
        Err(RelayCryptoError::WirePurposeMismatch { .. })
    ));
    assert!(matches!(
        push_teaser_signing_transcript(&teaser_context(&ctx)?, bob_relay.active_public_key(), b"x"),
        Err(RelayCryptoError::KeyPurposeMismatch { .. })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keyring_rotation_and_previous_key_decryption() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"keyring-rotation");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 90)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 91)?;

    let k1 = make_keypair(XWingKeyPurpose::RelayEnvelope, 92)?;
    let k1_push = make_keypair(XWingKeyPurpose::PushTeaser, 92)?;
    assert_ne!(k1.public_key().as_bytes(), k1_push.public_key().as_bytes());
    assert_ne!(k1.key_id(), k1_push.key_id());

    let mut keyring = XWingEncryptionKeyring::new(k1);
    assert_eq!(keyring.active_version(), 1);
    assert_eq!(keyring.previous_version(), None);
    assert_eq!(keyring.previous_key_id(), None);
    assert!(keyring.previous_public_key().is_none());
    assert!(keyring.previous_slot().is_none());
    assert_eq!(
        keyring.retire_previous(),
        RetirePreviousOutcome::AlreadyEmpty
    );

    let slot = SenderSigningSlot::single_key(&sender.custody);
    let ctx1 = make_context(
        &sender.aid,
        &recipient.aid,
        b"v1",
        WakeClass::BackgroundSync,
    )?;
    let sealed_v1 = seal_relay(
        &ctx1,
        keyring.active_public_key(),
        &slot,
        b"in-flight-v1",
        &mut rng,
    )?;

    let v1_id = keyring.active_key_id();
    assert_eq!(
        keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 93)?)?,
        2
    );
    assert_eq!(keyring.previous_version(), Some(1));
    assert_eq!(keyring.previous_key_id(), Some(v1_id));
    assert!(keyring.previous_public_key().is_some());

    let opened_v1 = open_relay(
        &ctx1,
        &keyring,
        SenderAuthority::VerifiedKel(&sender.kel),
        &sealed_v1,
    )?;
    assert_eq!(opened_v1.plaintext(), b"in-flight-v1");
    assert_eq!(
        opened_v1.decrypted_with(),
        DecryptionKeySlot::Previous {
            version: 1,
            key_id: v1_id,
        }
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keyring_third_rotation_drops_grandparent_and_retire_previous_zeroes_slot() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"keyring-retire");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 90)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 91)?;
    let slot = SenderSigningSlot::single_key(&sender.custody);

    let mut keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 92)?);
    let ctx1 = make_context(
        &sender.aid,
        &recipient.aid,
        b"v1",
        WakeClass::BackgroundSync,
    )?;
    let sealed_v1 = seal_relay(&ctx1, keyring.active_public_key(), &slot, b"v1", &mut rng)?;
    let v1_id = keyring.active_key_id();

    keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 93)?)?;
    let ctx2 = make_context(
        &sender.aid,
        &recipient.aid,
        b"v2",
        WakeClass::BackgroundSync,
    )?;
    let sealed_v2 = seal_relay(&ctx2, keyring.active_public_key(), &slot, b"v2", &mut rng)?;
    let v2_id = keyring.active_key_id();

    assert_eq!(
        keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 94)?)?,
        3
    );
    assert!(matches!(
        open_relay(
            &ctx1,
            &keyring,
            SenderAuthority::VerifiedKel(&sender.kel),
            &sealed_v1,
        ),
        Err(RelayCryptoError::UnknownRecipientKey { key_id }) if key_id == v1_id
    ));
    assert_eq!(
        open_relay(
            &ctx2,
            &keyring,
            SenderAuthority::VerifiedKel(&sender.kel),
            &sealed_v2,
        )?
        .decrypted_with(),
        DecryptionKeySlot::Previous {
            version: 2,
            key_id: v2_id,
        }
    );

    assert_eq!(
        keyring.retire_previous(),
        RetirePreviousOutcome::Retired {
            version: 2,
            key_id: v2_id,
        }
    );
    assert!(matches!(
        open_relay(
            &ctx2,
            &keyring,
            SenderAuthority::VerifiedKel(&sender.kel),
            &sealed_v2,
        ),
        Err(RelayCryptoError::UnknownRecipientKey { key_id }) if key_id == v2_id
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keyring_persistence_round_trip_via_secret_box() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"keyring-persist");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 95)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 96)?;
    let slot = SenderSigningSlot::single_key(&sender.custody);

    let mut keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 97)?);
    let ctx1 = make_context(
        &sender.aid,
        &recipient.aid,
        b"p1",
        WakeClass::BackgroundSync,
    )?;
    let sealed_v1 = seal_relay(&ctx1, keyring.active_public_key(), &slot, b"one", &mut rng)?;

    keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 98)?)?;
    let ctx2 = make_context(
        &sender.aid,
        &recipient.aid,
        b"p2",
        WakeClass::BackgroundSync,
    )?;
    let sealed_v2 = seal_relay(&ctx2, keyring.active_public_key(), &slot, b"two", &mut rng)?;

    let active_seed =
        SecretSeed::from_secret_box(keyring.active_slot().key_pair().export_xwing_seed())?;
    let prev_slot = keyring
        .previous_slot()
        .ok_or("previous slot must exist after rotation")?;
    let prev_seed = SecretSeed::from_secret_box(prev_slot.key_pair().export_xwing_seed())?;
    let reloaded = XWingEncryptionKeyring::from_slots(
        XWingKeySlot::new(
            keyring.active_version(),
            XWingKeyPair::from_xwing_seed(XWingKeyPurpose::RelayEnvelope, active_seed)?,
        )?,
        Some(XWingKeySlot::new(
            prev_slot.version(),
            XWingKeyPair::from_xwing_seed(XWingKeyPurpose::RelayEnvelope, prev_seed)?,
        )?),
    )?;
    assert_eq!(
        open_relay(
            &ctx1,
            &reloaded,
            SenderAuthority::VerifiedKel(&sender.kel),
            &sealed_v1
        )?
        .plaintext(),
        b"one"
    );
    assert_eq!(
        open_relay(
            &ctx2,
            &reloaded,
            SenderAuthority::VerifiedKel(&sender.kel),
            &sealed_v2
        )?
        .plaintext(),
        b"two"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keyring_rotate_guards_reject_duplicates_rollback_and_overflow() -> TestOutcome {
    let mut keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 97)?);
    assert!(matches!(
        keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 97)?),
        Err(RelayCryptoError::DuplicateKeyInRotation)
    ));
    assert!(matches!(
        keyring.rotate(make_keypair(XWingKeyPurpose::PushTeaser, 98)?),
        Err(RelayCryptoError::KeyPurposeMismatch { .. })
    ));

    keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 98)?)?;
    assert!(matches!(
        keyring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 97)?),
        Err(RelayCryptoError::DuplicateKeyInRotation)
    ));

    let mut max_ring = XWingEncryptionKeyring::from_slots(
        XWingKeySlot::new(u64::MAX, make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?)?,
        None,
    )?;
    assert!(matches!(
        max_ring.rotate(make_keypair(XWingKeyPurpose::RelayEnvelope, 100)?),
        Err(RelayCryptoError::VersionOverflow)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keyring_from_slots_guards_reject_zero_non_monotonic_purpose_and_duplicate() -> TestOutcome {
    assert!(matches!(
        XWingKeySlot::new(0, make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?),
        Err(RelayCryptoError::InvalidKeyVersion)
    ));
    assert!(matches!(
        XWingEncryptionKeyring::from_slots(
            XWingKeySlot::new(2, make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?)?,
            Some(XWingKeySlot::new(
                2,
                make_keypair(XWingKeyPurpose::RelayEnvelope, 100)?
            )?),
        ),
        Err(RelayCryptoError::InvalidKeyVersion)
    ));
    assert!(matches!(
        XWingEncryptionKeyring::from_slots(
            XWingKeySlot::new(2, make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?)?,
            Some(XWingKeySlot::new(
                1,
                make_keypair(XWingKeyPurpose::PushTeaser, 100)?
            )?),
        ),
        Err(RelayCryptoError::KeyPurposeMismatch { .. })
    ));
    assert!(matches!(
        XWingEncryptionKeyring::from_slots(
            XWingKeySlot::new(2, make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?)?,
            Some(XWingKeySlot::new(
                1,
                make_keypair(XWingKeyPurpose::RelayEnvelope, 99)?
            )?),
        ),
        Err(RelayCryptoError::DuplicateKeyInRotation)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn push_teaser_exact_2048_byte_bound_and_oversized_refusal() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"teaser-bound");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 100)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 101)?;
    let push_keyring = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, 102)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"bound-check",
        WakeClass::UserActionRequired,
    )?;

    let counting = CountingSigner::new(&sender.custody);
    let slot = SenderSigningSlot::single_key(&counting);

    let exact_max_pt = vec![b'A'; MAX_PUSH_TEASER_WIRE_BYTES - MIN_SEALED_WIRE_BYTES];
    let sealed_exact = seal_push_teaser(
        &teaser_context(&ctx)?,
        push_keyring.active_public_key(),
        &slot,
        &exact_max_pt,
        &mut rng,
    )?;
    assert_eq!(sealed_exact.as_bytes().len(), MAX_PUSH_TEASER_WIRE_BYTES);
    assert_eq!(counting.calls(), 1);
    let opened = open_push_teaser(
        &teaser_context(&ctx)?,
        &push_keyring,
        SenderAuthority::VerifiedKel(&sender.kel),
        &sealed_exact,
    )?;
    assert_eq!(opened.plaintext(), exact_max_pt.as_slice());

    let over_by_one_pt = vec![b'B'; exact_max_pt.len() + 1];
    assert!(matches!(
        seal_push_teaser(
            &teaser_context(&ctx)?,
            push_keyring.active_public_key(),
            &slot,
            &over_by_one_pt,
            &mut rng,
        ),
        Err(RelayCryptoError::PushTeaserTooLarge {
            wire_bytes: 2_049,
            max_bytes: MAX_PUSH_TEASER_WIRE_BYTES
        })
    ));
    assert_eq!(counting.calls(), 1);

    let pre_tx = push_teaser_signing_transcript(
        &teaser_context(&ctx)?,
        push_keyring.active_public_key(),
        &over_by_one_pt,
    )?;
    let pre_sig = sender.custody.sign_indexed(pre_tx.as_slice(), 0, None)?;
    assert!(matches!(
        seal_push_teaser_with_signatures(
            &teaser_context(&ctx)?,
            push_keyring.active_public_key(),
            &[pre_sig],
            &over_by_one_pt,
            &mut rng,
        ),
        Err(RelayCryptoError::PushTeaserTooLarge {
            wire_bytes: 2_049,
            max_bytes: MAX_PUSH_TEASER_WIRE_BYTES
        })
    ));

    let mut over_wire = sealed_exact.as_bytes().to_vec();
    over_wire.push(0x00);
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::from(over_wire)),
        Err(RelayCryptoError::PushTeaserTooLarge {
            wire_bytes: 2_049,
            max_bytes: MAX_PUSH_TEASER_WIRE_BYTES
        })
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_presigned_teaser_one_byte_over_its_bound_is_refused_before_randomness_is_drawn() -> TestOutcome
{
    let mut rng = DeterministicTestRng::from_tag(b"presigned-teaser-bound");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 152)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 153)?;
    let keyring = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, 154)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"presigned-teaser-bound",
        WakeClass::UserActionRequired,
    )?;
    let over_by_one = vec![b'B'; MAX_PUSH_TEASER_WIRE_BYTES - MIN_SEALED_WIRE_BYTES + 1];
    let transcript = push_teaser_signing_transcript(
        &teaser_context(&ctx)?,
        keyring.active_public_key(),
        &over_by_one,
    )?;
    let signature = sender
        .custody
        .sign_indexed(transcript.as_slice(), 0, None)?;

    let refused = seal_push_teaser_with_signatures(
        &teaser_context(&ctx)?,
        keyring.active_public_key(),
        &[signature],
        &over_by_one,
        &mut rng,
    );

    assert!(matches!(
        refused,
        Err(RelayCryptoError::PushTeaserTooLarge {
            wire_bytes: 2_049,
            max_bytes: MAX_PUSH_TEASER_WIRE_BYTES
        })
    ));
    assert_eq!(rng.counter, 0);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_presigned_envelope_one_byte_over_its_bound_is_refused_before_randomness_is_drawn()
-> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"presigned-relay-bound");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 155)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 156)?;
    let keyring = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 157)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"presigned-relay-bound",
        WakeClass::BackgroundSync,
    )?;
    let over_by_one = vec![b'B'; HIGH_ASSURANCE_MAX_FRAME_BYTES - MIN_SEALED_WIRE_BYTES + 1];
    let transcript = envelope_signing_transcript(&ctx, keyring.active_public_key(), &over_by_one)?;
    let signature = sender
        .custody
        .sign_indexed(transcript.as_slice(), 0, None)?;

    let refused = seal_relay_with_signatures(
        &ctx,
        keyring.active_public_key(),
        &[signature],
        &over_by_one,
        &mut rng,
    );

    assert!(matches!(
        refused,
        Err(RelayCryptoError::RelayEnvelopeTooLarge {
            wire_bytes: 131_073,
            max_bytes: 131_072
        })
    ));
    assert_eq!(rng.counter, 0);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_wire_from_bytes_min_and_max_bounds() {
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::from(vec![0u8; MIN_SEALED_WIRE_BYTES - 1])),
        Err(RelayCryptoError::WireFrameTooShort {
            actual: 1_249,
            min: MIN_SEALED_WIRE_BYTES
        })
    ));
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(Bytes::from(vec![0u8; MIN_SEALED_WIRE_BYTES - 1])),
        Err(RelayCryptoError::WireFrameTooShort {
            actual: 1_249,
            min: MIN_SEALED_WIRE_BYTES
        })
    ));
    assert!(matches!(
        SealedPushTeaser::from_bytes(Bytes::new()),
        Err(RelayCryptoError::WireFrameTooShort {
            actual: 0,
            min: MIN_SEALED_WIRE_BYTES
        })
    ));
    // A frame of exactly the bound passes the size check and is refused only
    // for its header; one byte more is refused for its size.
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(Bytes::from(vec![0u8; HIGH_ASSURANCE_MAX_FRAME_BYTES])),
        Err(RelayCryptoError::UnsupportedWireVersion { version: 0x00 })
    ));
    assert!(matches!(
        SealedRelayEnvelope::from_bytes(Bytes::from(vec![0u8; HIGH_ASSURANCE_MAX_FRAME_BYTES + 1])),
        Err(RelayCryptoError::RelayEnvelopeTooLarge {
            wire_bytes: 131_073,
            max_bytes: 131_072
        })
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn relay_envelope_exact_128_kib_bound_and_oversized_refusal() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"relay-bound");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 103)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 104)?;
    let relay_keyring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 105)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"relay-bound-check",
        WakeClass::BackgroundSync,
    )?;
    let counting = CountingSigner::new(&sender.custody);
    let slot = SenderSigningSlot::single_key(&counting);

    let exact_max_pt = vec![b'A'; HIGH_ASSURANCE_MAX_FRAME_BYTES - MIN_SEALED_WIRE_BYTES];
    let sealed_exact = seal_relay(
        &ctx,
        relay_keyring.active_public_key(),
        &slot,
        &exact_max_pt,
        &mut rng,
    )?;
    assert_eq!(
        sealed_exact.as_bytes().len(),
        HIGH_ASSURANCE_MAX_FRAME_BYTES
    );
    assert_eq!(counting.calls(), 1);
    let opened = open_relay(
        &ctx,
        &relay_keyring,
        SenderAuthority::VerifiedKel(&sender.kel),
        &sealed_exact,
    )?;
    assert_eq!(opened.plaintext(), exact_max_pt.as_slice());

    // One plaintext byte more is refused before the signer is asked to sign.
    let over_by_one_pt = vec![b'B'; exact_max_pt.len() + 1];
    assert!(matches!(
        seal_relay(
            &ctx,
            relay_keyring.active_public_key(),
            &slot,
            &over_by_one_pt,
            &mut rng,
        ),
        Err(RelayCryptoError::RelayEnvelopeTooLarge {
            wire_bytes: 131_073,
            max_bytes: 131_072
        })
    ));
    assert_eq!(counting.calls(), 1);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn secret_debug_redaction_for_keys_keyrings_and_opened_envelopes() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"debug-redact");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 110)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 111)?;
    let kp = make_keypair(XWingKeyPurpose::RelayEnvelope, 112)?;
    let pk = kp.public_key().clone();
    let seed_hex = format!("{:02x?}", kp.export_xwing_seed().expose_secret());
    let keyring = XWingEncryptionKeyring::new(kp);

    let keyring_dbg = format!("{keyring:?}");
    assert!(keyring_dbg.contains("[REDACTED]"));
    assert!(!keyring_dbg.contains(&seed_hex));
    assert!(format!("{pk:?}").contains("XWingPublicKey"));

    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"serde-cmd",
        WakeClass::BackgroundSync,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let secret_msg = b"TOP_SECRET_PLAINTEXT_TOKEN_999";
    let sealed = seal_relay(&ctx, &pk, &slot, secret_msg, &mut rng)?;
    let opened = open_relay(
        &ctx,
        &keyring,
        SenderAuthority::VerifiedKel(&sender.kel),
        &sealed,
    )?;
    let opened_dbg = format!("{opened:?}");
    assert!(opened_dbg.contains("OpenedRelayEnvelope"));
    assert!(!opened_dbg.contains("TOP_SECRET_PLAINTEXT_TOKEN_999"));

    let push_keyring = XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, 113)?);
    let sealed_teaser = seal_push_teaser(
        &teaser_context(&ctx)?,
        push_keyring.active_public_key(),
        &slot,
        secret_msg,
        &mut rng,
    )?;
    let opened_teaser = open_push_teaser(
        &teaser_context(&ctx)?,
        &push_keyring,
        SenderAuthority::VerifiedKel(&sender.kel),
        &sealed_teaser,
    )?;
    let opened_teaser_dbg = format!("{opened_teaser:?}");
    assert!(opened_teaser_dbg.contains("OpenedPushTeaser"));
    assert!(!opened_teaser_dbg.contains("TOP_SECRET_PLAINTEXT_TOKEN_999"));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn key_id_ord_hash_and_partial_cmp_laws() -> TestOutcome {
    let kp = make_keypair(XWingKeyPurpose::RelayEnvelope, 112)?;
    let pk = kp.public_key().clone();
    let kid = kp.key_id();

    let kid_other = XWingKeyId::from_bytes([0xFF; XWING_KEY_ID_BYTES]);
    assert_eq!(kid.partial_cmp(&kid_other), Some(kid.cmp(&kid_other)));
    assert_ne!(kid, kid_other);
    let mut h1 = DefaultHasher::new();
    kid.hash(&mut h1);
    let mut h2 = DefaultHasher::new();
    kid_other.hash(&mut h2);
    assert_ne!(h1.finish(), h2.finish());
    let mut kid_btree = BTreeSet::new();
    kid_btree.insert(kid);
    kid_btree.insert(kid_other);
    assert_eq!(kid_btree.len(), 2);
    let mut kid_hashset = HashSet::new();
    kid_hashset.insert(kid);
    kid_hashset.insert(XWingKeyId::derive(
        XWingKeyPurpose::RelayEnvelope,
        pk.as_bytes(),
    ));
    assert_eq!(kid_hashset.len(), 1);
    assert!(format!("{kid:?}").starts_with("XWingKeyId("));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn command_id_ord_hash_and_partial_cmp_laws() -> TestOutcome {
    let sender = incept_controller(KeyAlgorithm::Ed25519, 110)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 111)?;
    let cmd1 = CommandSaid::derive(
        &sender_of(&sender.aid),
        &device_of(&recipient.aid)?,
        b"cmd-1",
    )?;
    let cmd2 = CommandSaid::derive(
        &sender_of(&sender.aid),
        &device_of(&recipient.aid)?,
        b"cmd-2",
    )?;
    assert_eq!(CommandSaid::new(cmd1.as_said().clone()), cmd1);
    assert_eq!(CommandSaid::parse(&cmd1.to_qb64())?, cmd1);
    assert_ne!(cmd1, cmd2);
    assert_eq!(cmd1.partial_cmp(&cmd2), Some(cmd1.cmp(&cmd2)));
    assert_eq!(cmd1.partial_cmp(&cmd1), Some(Ordering::Equal));
    let mut ch1 = DefaultHasher::new();
    cmd1.hash(&mut ch1);
    let mut ch2 = DefaultHasher::new();
    cmd2.hash(&mut ch2);
    assert_ne!(ch1.finish(), ch2.finish());
    assert_eq!(
        CommandSaid::parse("invalid-said"),
        Err(RoleIdentifierError::Malformed)
    );
    let context = EnvelopeContext::new(
        sender_of(&sender.aid),
        device_of(&recipient.aid)?,
        cmd1.clone(),
        WakeClass::BackgroundSync,
    );
    assert_eq!(context.sender_aid(), &sender_of(&sender.aid));
    assert_eq!(context.recipient_node(), &device_of(&recipient.aid)?);
    assert_eq!(context.command_said(), &cmd1);
    assert_eq!(context.wake_class(), WakeClass::BackgroundSync);
    let mut cmd_btree = BTreeSet::new();
    cmd_btree.insert(cmd1.clone());
    cmd_btree.insert(cmd2.clone());
    cmd_btree.insert(cmd1.clone());
    assert_eq!(cmd_btree.len(), 2);
    let mut cmd_hashset = HashSet::new();
    cmd_hashset.insert(cmd1);
    cmd_hashset.insert(cmd2);
    assert_eq!(cmd_hashset.len(), 2);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn fail_closed_serde_across_all_wire_and_context_dtos() -> TestOutcome {
    let sender = incept_controller(KeyAlgorithm::Ed25519, 114)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 115)?;
    let relay_ring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 116)?);

    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"dto-cmd",
        WakeClass::UserActionRequired,
    )?;
    let pk = relay_ring.active_public_key().clone();
    let kid = pk.key_id();
    let cmd = ctx.command_said().clone();

    // The context is one object of four canonical text fields, each re-validated on decode.
    let ctx_json = serde_json::to_string(&ctx)?;
    assert_eq!(
        ctx_json,
        format!(
            r#"{{"sender_aid":"{}","recipient_node":"{}","command_said":"{}","wake_class":"UserActionRequired"}}"#,
            ctx.sender_aid().to_qb64(),
            ctx.recipient_node().to_qb64(),
            cmd.to_qb64(),
        )
    );
    assert_eq!(serde_json::from_str::<EnvelopeContext>(&ctx_json)?, ctx);
    let basic_qb64 = sender.custody.current_verifying_key()?.to_qb64();
    assert_eq!(
        json_rejection::<EnvelopeContext>(
            &ctx_json.replace(&ctx.recipient_node().to_qb64(), &basic_qb64)
        )?,
        RoleIdentifierError::DeviceNotSelfAddressing.to_string()
    );
    assert_eq!(
        json_rejection::<EnvelopeContext>(&ctx_json.replace(&cmd.to_qb64(), "bad"))?,
        RoleIdentifierError::Malformed.to_string()
    );
    assert_eq!(
        json_rejection::<EnvelopeContext>(&ctx_json.replacen('{', r#"{"extra":1,"#, 1))?,
        "unknown field `extra`, expected one of `sender_aid`, `recipient_node`, `command_said`, `wake_class`"
    );

    assert_eq!(
        serde_json::from_str::<XWingKeyId>(&serde_json::to_string(&kid)?)?,
        kid
    );
    assert_eq!(
        json_rejection::<XWingKeyId>(r#"{"bytes":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"extra":1}"#)?,
        "unknown field `extra`, expected `bytes`"
    );

    assert_eq!(
        serde_json::from_str::<XWingPublicKey>(&serde_json::to_string(&pk)?)?,
        pk
    );
    assert_eq!(
        json_rejection::<XWingPublicKey>(r#"{"purpose":"RelayEnvelope","bytes":[1,2,3]}"#)?,
        RelayCryptoError::<Infallible>::InvalidPublicKeyLength { actual: 3 }.to_string()
    );

    assert_eq!(
        serde_json::to_string(&cmd)?,
        format!("\"{}\"", cmd.to_qb64())
    );
    assert_eq!(
        serde_json::from_str::<CommandSaid>(&serde_json::to_string(&cmd)?)?,
        cmd
    );
    assert_eq!(
        json_rejection::<CommandSaid>(r#""bad""#)?,
        RoleIdentifierError::Malformed.to_string()
    );
    Ok(())
}

/// One relay envelope and one push teaser, each sealing a four-byte plaintext.
fn sealed_pair(
    tag: &[u8],
    first_seed: u8,
) -> Result<(SealedRelayEnvelope, SealedPushTeaser), Box<dyn core::error::Error>> {
    let mut rng = DeterministicTestRng::from_tag(tag);
    let sender = incept_controller(KeyAlgorithm::Ed25519, first_seed)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, first_seed + 1)?;
    let relay_ring = XWingEncryptionKeyring::new(make_keypair(
        XWingKeyPurpose::RelayEnvelope,
        first_seed + 2,
    )?);
    let push_ring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::PushTeaser, first_seed + 3)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"encodings-cmd",
        WakeClass::UserActionRequired,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let sealed = seal_relay(
        &ctx,
        relay_ring.active_public_key(),
        &slot,
        b"body",
        &mut rng,
    )?;
    let teaser = seal_push_teaser(
        &teaser_context(&ctx)?,
        push_ring.active_public_key(),
        &slot,
        b"peek",
        &mut rng,
    )?;
    Ok((sealed, teaser))
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_frames_travel_as_one_cbor_byte_string() -> TestOutcome {
    let (sealed, teaser) = sealed_pair(b"sealed-cbor", 130)?;
    // 1,250 bytes of framing around a four-byte plaintext.
    assert_eq!(sealed.as_bytes().len(), 1_254);
    assert_eq!(teaser.as_bytes().len(), 1_254);

    // CBOR major type 2 with a 16-bit length (0x59 0x04 0xE6), then the frame verbatim.
    let sealed_cbor = cbor(&sealed)?;
    assert_eq!(&sealed_cbor[..3], &[0x59, 0x04, 0xE6]);
    assert_eq!(&sealed_cbor[3..], sealed.as_bytes());
    assert_eq!(
        ciborium::from_reader::<SealedRelayEnvelope, _>(sealed_cbor.as_slice())?,
        sealed
    );
    let teaser_cbor = cbor(&teaser)?;
    assert_eq!(&teaser_cbor[..3], &[0x59, 0x04, 0xE6]);
    assert_eq!(&teaser_cbor[3..], teaser.as_bytes());
    assert_eq!(
        ciborium::from_reader::<SealedPushTeaser, _>(teaser_cbor.as_slice())?,
        teaser
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_decoder_that_lends_the_frame_bytes_yields_the_same_frame() -> TestOutcome {
    let (sealed, teaser) = sealed_pair(b"lent-bytes", 150)?;

    let lent_relay: BytesDeserializer<'_, ValueError> = BytesDeserializer::new(sealed.as_bytes());
    let lent_teaser: BytesDeserializer<'_, ValueError> = BytesDeserializer::new(teaser.as_bytes());

    assert_eq!(SealedRelayEnvelope::deserialize(lent_relay)?, sealed);
    assert_eq!(SealedPushTeaser::deserialize(lent_teaser)?, teaser);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_frames_travel_as_unpadded_base64url_text() -> TestOutcome {
    let (sealed, teaser) = sealed_pair(b"sealed-json", 134)?;

    // 1,672 characters for 1,254 bytes, between two quotes.
    let sealed_json = serde_json::to_string(&sealed)?;
    assert_eq!(
        sealed_json,
        format!("\"{}\"", URL_SAFE_NO_PAD.encode(sealed.as_bytes()))
    );
    assert_eq!(sealed_json.len(), 1_674);
    assert_eq!(
        serde_json::from_str::<SealedRelayEnvelope>(&sealed_json)?,
        sealed
    );
    let teaser_json = serde_json::to_string(&teaser)?;
    assert_eq!(
        teaser_json,
        format!("\"{}\"", URL_SAFE_NO_PAD.encode(teaser.as_bytes()))
    );
    assert_eq!(teaser_json.len(), 1_674);
    assert_eq!(
        serde_json::from_str::<SealedPushTeaser>(&teaser_json)?,
        teaser
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_sealed_frame_decodes_only_as_the_kind_its_outer_header_names() -> TestOutcome {
    let (sealed, teaser) = sealed_pair(b"sealed-kind", 138)?;
    let relay_as_teaser = RelayCryptoError::<Infallible>::WirePurposeMismatch {
        expected: XWingKeyPurpose::PushTeaser,
        actual: 0x01,
    }
    .to_string();
    let teaser_as_relay = RelayCryptoError::<Infallible>::WirePurposeMismatch {
        expected: XWingKeyPurpose::RelayEnvelope,
        actual: 0x02,
    }
    .to_string();

    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&cbor(&sealed)?)?,
        relay_as_teaser
    );
    assert_eq!(
        json_rejection::<SealedPushTeaser>(&serde_json::to_string(&sealed)?)?,
        relay_as_teaser
    );
    assert_eq!(
        cbor_rejection::<SealedRelayEnvelope>(&cbor(&teaser)?)?,
        teaser_as_relay
    );
    assert_eq!(
        json_rejection::<SealedRelayEnvelope>(&serde_json::to_string(&teaser)?)?,
        teaser_as_relay
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn each_encoding_accepts_a_sealed_frame_only_in_its_own_form() -> TestOutcome {
    let (sealed, _teaser) = sealed_pair(b"sealed-form", 142)?;
    let expected_form = "a sealed frame as one byte string or unpadded URL-safe Base64 text";

    assert_eq!(
        json_rejection::<SealedRelayEnvelope>(r#"{"bytes":[1,2,3]}"#)?,
        format!("invalid type: map, expected {expected_form}")
    );
    assert_eq!(
        json_rejection::<SealedPushTeaser>("[1,2,3]")?,
        format!("invalid type: sequence, expected {expected_form}")
    );
    // The text form a human-readable encoding carries is not a CBOR byte string.
    let text = URL_SAFE_NO_PAD.encode(sealed.as_bytes());
    assert_eq!(
        cbor_rejection::<SealedRelayEnvelope>(&cbor(&text)?)?,
        "invalid type: string, expected byte buffer"
    );
    assert_eq!(
        cbor_rejection::<SealedPushTeaser>(&cbor(&vec![1_u8, 2, 3])?)?,
        format!("invalid type: sequence, expected {expected_form}")
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_frame_text_must_be_canonical_unpadded_base64url() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"sealed-text");
    let sender = incept_controller(KeyAlgorithm::Ed25519, 146)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, 147)?;
    let relay_ring =
        XWingEncryptionKeyring::new(make_keypair(XWingKeyPurpose::RelayEnvelope, 148)?);
    let ctx = make_context(
        &sender.aid,
        &recipient.aid,
        b"text-cmd",
        WakeClass::BackgroundSync,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    // 1,255 bytes leave one byte in the final Base64 group: two characters
    // whose last carries four bits that must be zero.
    let sealed = seal_relay(
        &ctx,
        relay_ring.active_public_key(),
        &slot,
        b"body!",
        &mut rng,
    )?;
    assert_eq!(sealed.as_bytes().len(), 1_255);
    let text = URL_SAFE_NO_PAD.encode(sealed.as_bytes());
    assert_eq!(text.len(), 1_674);
    let refusal = |reason: Base64DecodeError| {
        RelayCryptoError::<Infallible>::WireTextEncoding { reason }.to_string()
    };
    let decode = |text: &str| json_rejection::<SealedRelayEnvelope>(&format!("\"{text}\""));

    assert_eq!(
        serde_json::from_str::<SealedRelayEnvelope>(&format!("\"{text}\""))?,
        sealed
    );
    // Padding is refused even though it decodes to the same bytes elsewhere.
    assert_eq!(
        decode(&format!("{text}=="))?,
        refusal(Base64DecodeError::InvalidPadding)
    );
    // Three more characters leave one in the final group: a length no byte string encodes to.
    assert_eq!(
        decode(&format!("{text}AAA"))?,
        refusal(Base64DecodeError::InvalidLength(1_677))
    );
    // Non-zero bits after the last byte would give one frame a second spelling.
    let last = text.as_bytes()[1_673];
    let spare_bits_set = match last {
        b'A' => b'B',
        b'Q' => b'R',
        b'g' => b'h',
        b'w' => b'x',
        other => return Err(format!("final symbol {other} carries non-zero spare bits").into()),
    };
    let mut second_spelling = text.clone().into_bytes();
    second_spelling[1_673] = spare_bits_set;
    assert_eq!(
        decode(std::str::from_utf8(&second_spelling)?)?,
        refusal(Base64DecodeError::InvalidLastSymbol(1_673, spare_bits_set))
    );
    // The standard alphabet's `+` is not in the URL-safe alphabet.
    let mut standard_alphabet = text.into_bytes();
    standard_alphabet[100] = b'+';
    assert_eq!(
        decode(std::str::from_utf8(&standard_alphabet)?)?,
        refusal(Base64DecodeError::InvalidByte(100, b'+'))
    );
    // Size bounds are applied to the decoded length before any byte is decoded.
    assert_eq!(
        decode("AQID")?,
        RelayCryptoError::<Infallible>::WireFrameTooShort {
            actual: 3,
            min: MIN_SEALED_WIRE_BYTES
        }
        .to_string()
    );
    let too_large = RelayCryptoError::<Infallible>::RelayEnvelopeTooLarge {
        wire_bytes: 131_073,
        max_bytes: 131_072,
    }
    .to_string();
    let oversize_text = "A".repeat(174_764);
    assert_eq!(decode(&oversize_text)?, too_large);
    // An over-long text is refused for its size without its symbols being read.
    let oversize_and_malformed = format!("+{}", "A".repeat(174_763));
    assert_eq!(decode(&oversize_and_malformed)?, too_large);
    Ok(())
}

/// Bounded end-to-end smoke test executed directly under Miri (`-Zmiri-many-seeds=0..2`)
/// exercising X-Wing ML-KEM-768 + X25519 + HKDF-SHA256 + AES-256-GCM seal/open, `SecretBox`
/// seed handoff, `ZeroizeOnDrop`, and non-transferable basic prefix auth without exceeding CI budgets.
#[test]
fn miri_exercised_xwing_relay_push_and_secret_box_smoke() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"miri-smoke");
    let infra = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        test_seed(120)?,
    )?;
    let node = InfraNodeAid::new(infra.basic_prefix())?;
    let aid = Identifier::Basic(node.as_basic_prefix().clone());
    let device = Identifier::SelfAddressing(Said::from_matter(digest(
        DigestCode::Blake3_256,
        b"miri-device",
    )?));
    let ctx = make_context(&aid, &device, b"miri-cmd", WakeClass::UserActionRequired)?;
    let slot = SenderSigningSlot::single_key(&infra);

    let push_kp = make_keypair(XWingKeyPurpose::PushTeaser, 121)?;
    let seed = SecretSeed::from_secret_box(push_kp.export_xwing_seed())?;
    let reloaded = XWingEncryptionKeyring::new(XWingKeyPair::from_xwing_seed(
        XWingKeyPurpose::PushTeaser,
        seed,
    )?);
    let sealed = seal_push_teaser(
        &teaser_context(&ctx)?,
        reloaded.active_public_key(),
        &slot,
        b"hi",
        &mut rng,
    )?;
    assert!(sealed.as_bytes().len() <= MAX_PUSH_TEASER_WIRE_BYTES);
    let opened = open_push_teaser(
        &teaser_context(&ctx)?,
        &reloaded,
        SenderAuthority::InfraNode(&node),
        &sealed,
    )?;
    assert_eq!(opened.plaintext(), b"hi");
    assert_eq!(opened.verified_signature_count(), 1);
    Ok(())
}

/// One sender, one recipient with a relay key and a push key, and the context of a command
/// the sender sends twice: two envelopes that differ in nothing but their sealed bytes.
struct TwiceSealedCommand {
    sender: ControllerFixture,
    push_keyring: XWingEncryptionKeyring,
    context: EnvelopeContext,
    announced: SealedRelayEnvelope,
    other: SealedRelayEnvelope,
}

fn twice_sealed_command(
    rng: &mut DeterministicTestRng,
    seed_tag: u8,
) -> Result<TwiceSealedCommand, Box<dyn core::error::Error>> {
    let sender = incept_controller(KeyAlgorithm::Ed25519, seed_tag)?;
    let recipient = incept_controller(KeyAlgorithm::Ed25519, seed_tag.wrapping_add(1))?;
    let relay_keyring = XWingEncryptionKeyring::new(make_keypair(
        XWingKeyPurpose::RelayEnvelope,
        seed_tag.wrapping_add(2),
    )?);
    let push_keyring = XWingEncryptionKeyring::new(make_keypair(
        XWingKeyPurpose::PushTeaser,
        seed_tag.wrapping_add(3),
    )?);
    let context = make_context(
        &sender.aid,
        &recipient.aid,
        b"approve-merge",
        WakeClass::UserActionRequired,
    )?;
    let slot = SenderSigningSlot::single_key(&sender.custody);
    let relay_key = relay_keyring.active_public_key();
    let announced = seal_relay(&context, relay_key, &slot, b"merge PR 7", rng)?;
    let other = seal_relay(&context, relay_key, &slot, b"merge PR 7", rng)?;
    Ok(TwiceSealedCommand {
        sender,
        push_keyring,
        context,
        announced,
        other,
    })
}

/// The SAID a sealed envelope must have: `E`, then the Base64 of its BLAKE3-256 digest
/// under the envelope domain, as the CESR code table lays a 32-byte digest out.
fn expected_envelope_said(sealed: &SealedRelayEnvelope) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"selo.envelope-said.v1\0");
    hasher.update(sealed.as_bytes());
    let lead_padded: Vec<u8> = core::iter::once(0)
        .chain(hasher.finalize().as_bytes().iter().copied())
        .collect();
    let text = URL_SAFE_NO_PAD.encode(lead_padded);
    format!("E{}", &text[1..])
}

#[test]
#[cfg_attr(miri, ignore)]
fn envelope_said_is_the_domain_separated_digest_of_the_sealed_bytes() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"envelope-said");
    let command = twice_sealed_command(&mut rng, 160)?;

    let said = EnvelopeSaid::derive(&command.announced)?;

    assert_eq!(said.to_qb64(), expected_envelope_said(&command.announced));
    assert_eq!(said, EnvelopeSaid::derive(&command.announced.clone())?);
    assert_eq!(said.to_qb64().len(), 44);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn two_sealings_of_one_command_are_two_envelopes() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"envelope-said-distinct");
    let command = twice_sealed_command(&mut rng, 164)?;
    let mut last_byte_flipped = command.announced.as_bytes().to_vec();
    if let Some(last) = last_byte_flipped.last_mut() {
        *last ^= 0x01;
    }
    let flipped = SealedRelayEnvelope::from_bytes(Bytes::from(last_byte_flipped))?;

    let announced = EnvelopeSaid::derive(&command.announced)?;

    assert_ne!(announced, EnvelopeSaid::derive(&command.other)?);
    assert_ne!(announced, EnvelopeSaid::derive(&flipped)?);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn push_teaser_opens_beside_the_envelope_it_announces_and_reports_its_said() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"teaser-envelope-binding");
    let command = twice_sealed_command(&mut rng, 168)?;
    let announced_said = EnvelopeSaid::derive(&command.announced)?;
    let bound = PushTeaserContext::new(command.context.clone(), announced_said.clone());
    let slot = SenderSigningSlot::single_key(&command.sender.custody);

    let teaser = seal_push_teaser(
        &bound,
        command.push_keyring.active_public_key(),
        &slot,
        b"approve PR merge?",
        &mut rng,
    )?;
    let opened = open_push_teaser(
        &bound,
        &command.push_keyring,
        SenderAuthority::from(&command.sender.kel),
        &teaser,
    )?;

    assert_eq!(opened.plaintext(), b"approve PR merge?");
    assert_eq!(opened.bound_envelope_said(), &announced_said);
    assert_eq!(opened.context(), &bound);
    assert_eq!(opened.context().envelope(), &command.context);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn push_teaser_moved_onto_another_envelope_of_the_same_command_fails_closed() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"teaser-swap");
    let command = twice_sealed_command(&mut rng, 172)?;
    let bound = PushTeaserContext::new(
        command.context.clone(),
        EnvelopeSaid::derive(&command.announced)?,
    );
    // Same sender, recipient, command SAID and wake class: only the envelope differs.
    let swapped = PushTeaserContext::new(
        command.context.clone(),
        EnvelopeSaid::derive(&command.other)?,
    );
    let slot = SenderSigningSlot::single_key(&command.sender.custody);
    let teaser = seal_push_teaser(
        &bound,
        command.push_keyring.active_public_key(),
        &slot,
        b"approve PR merge?",
        &mut rng,
    )?;

    let outcome = open_push_teaser(
        &swapped,
        &command.push_keyring,
        SenderAuthority::from(&command.sender.kel),
        &teaser,
    );

    assert!(
        matches!(
            outcome,
            Err(RelayCryptoError::HpkeOpen {
                source: HpkeError::OpenError
            })
        ),
        "a teaser handed the SAID of another envelope must not open, and answered {outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn push_teaser_signature_made_for_another_envelope_is_refused() -> TestOutcome {
    let mut rng = DeterministicTestRng::from_tag(b"teaser-transcript-binding");
    let command = twice_sealed_command(&mut rng, 176)?;
    let bound = PushTeaserContext::new(
        command.context.clone(),
        EnvelopeSaid::derive(&command.announced)?,
    );
    let swapped = PushTeaserContext::new(
        command.context.clone(),
        EnvelopeSaid::derive(&command.other)?,
    );
    let push_key = command.push_keyring.active_public_key();
    let for_bound = push_teaser_signing_transcript(&bound, push_key, b"approve?")?;
    let for_swapped = push_teaser_signing_transcript(&swapped, push_key, b"approve?")?;
    let signed_for_swapped =
        command
            .sender
            .custody
            .sign_indexed(for_swapped.as_slice(), 0, None)?;

    // The seal is made for the announced envelope and the signature for the other one, so
    // only the signed transcript stands between the teaser and its reader.
    let teaser = seal_push_teaser_with_signatures(
        &bound,
        push_key,
        &[signed_for_swapped],
        b"approve?",
        &mut rng,
    )?;
    let outcome = open_push_teaser(
        &bound,
        &command.push_keyring,
        SenderAuthority::from(&command.sender.kel),
        &teaser,
    );

    assert_ne!(for_bound.as_slice(), for_swapped.as_slice());
    assert!(
        matches!(
            outcome,
            Err(RelayCryptoError::SenderAuthenticationFailed {
                source: Rejection::MissingSignatures { verified: 0 }
            })
        ),
        "a signature over another envelope's transcript must not verify, and answered {outcome:?}"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_relay_and_push_teaser_round_trip_and_bound(
        payload in proptest::collection::vec(any::<u8>(), 0..=1_200),
        wake_idx in 0u8..2u8,
        seed_byte in 1u8..=200u8,
    ) {
        let mut rng = DeterministicTestRng::from_tag(&[b'p', seed_byte]);
        let Ok(sender) = incept_controller(KeyAlgorithm::Ed25519, seed_byte) else {
            prop_assert!(false, "sender inception failed");
            return Ok(());
        };
        let Ok(recipient) = incept_controller(KeyAlgorithm::Ed25519, seed_byte.wrapping_add(1).max(1)) else {
            prop_assert!(false, "recipient inception failed");
            return Ok(());
        };
        let wake = if wake_idx == 0 {
            WakeClass::UserActionRequired
        } else {
            WakeClass::BackgroundSync
        };
        let Ok(ctx) = make_context(&sender.aid, &recipient.aid, &payload, wake) else {
            prop_assert!(false, "context construction failed");
            return Ok(());
        };
        let slot = SenderSigningSlot::single_key(&sender.custody);

        let Ok(relay_kp) = make_keypair(XWingKeyPurpose::RelayEnvelope, seed_byte) else {
            prop_assert!(false, "relay keypair failed");
            return Ok(());
        };
        let relay_ring = XWingEncryptionKeyring::new(relay_kp);
        let Ok(sealed) = seal_relay(&ctx, relay_ring.active_public_key(), &slot, &payload, &mut rng) else {
            prop_assert!(false, "relay seal failed");
            return Ok(());
        };
        let Ok(opened) = open_relay(&ctx, &relay_ring, SenderAuthority::VerifiedKel(&sender.kel), &sealed) else {
            prop_assert!(false, "relay open failed");
            return Ok(());
        };
        prop_assert_eq!(opened.plaintext(), payload.as_slice());

        let Ok(push_kp) = make_keypair(XWingKeyPurpose::PushTeaser, seed_byte) else {
            prop_assert!(false, "push keypair failed");
            return Ok(());
        };
        let push_ring = XWingEncryptionKeyring::new(push_kp);
        let max_pt = MAX_PUSH_TEASER_WIRE_BYTES - MIN_SEALED_WIRE_BYTES;
        let Ok(teaser_ctx) = teaser_context(&ctx) else {
            prop_assert!(false, "teaser context failed");
            return Ok(());
        };
        let teaser_res = seal_push_teaser(&teaser_ctx, push_ring.active_public_key(), &slot, &payload, &mut rng);
        if payload.len() <= max_pt {
            let Ok(sealed_t) = teaser_res else {
                prop_assert!(false, "teaser <= 2 KiB must succeed");
                return Ok(());
            };
            prop_assert!(sealed_t.as_bytes().len() <= MAX_PUSH_TEASER_WIRE_BYTES);
            let Ok(opened_t) = open_push_teaser(&teaser_ctx, &push_ring, SenderAuthority::VerifiedKel(&sender.kel), &sealed_t) else {
                prop_assert!(false, "teaser open failed");
                return Ok(());
            };
            prop_assert_eq!(opened_t.plaintext(), payload.as_slice());
        } else {
            let too_large = matches!(teaser_res, Err(RelayCryptoError::PushTeaserTooLarge { .. }));
            prop_assert!(too_large);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_aad_mutation_and_keyring_rotation_invariants(
        payload in proptest::collection::vec(any::<u8>(), 0..=128),
        seed_base in 1u8..=150u8,
        mutate_wake in any::<bool>(),
    ) {
        let mut rng = DeterministicTestRng::from_tag(&[b'r', seed_base]);
        let Ok(sender) = incept_controller(KeyAlgorithm::Ed25519, seed_base) else {
            prop_assert!(false, "sender");
            return Ok(());
        };
        let Ok(recipient) = incept_controller(KeyAlgorithm::Ed25519, seed_base.wrapping_add(1).max(1)) else {
            prop_assert!(false, "recipient");
            return Ok(());
        };
        let Ok(ctx) = make_context(&sender.aid, &recipient.aid, &payload, WakeClass::UserActionRequired) else {
            prop_assert!(false, "ctx");
            return Ok(());
        };
        let slot = SenderSigningSlot::single_key(&sender.custody);

        let Ok(k1) = make_keypair(XWingKeyPurpose::RelayEnvelope, seed_base) else {
            prop_assert!(false, "k1");
            return Ok(());
        };
        let Ok(k2) = make_keypair(XWingKeyPurpose::RelayEnvelope, seed_base.wrapping_add(50)) else {
            prop_assert!(false, "k2");
            return Ok(());
        };
        let mut ring = XWingEncryptionKeyring::new(k1);
        let Ok(sealed_v1) = seal_relay(&ctx, ring.active_public_key(), &slot, &payload, &mut rng) else {
            prop_assert!(false, "seal v1");
            return Ok(());
        };
        let Ok(v2) = ring.rotate(k2) else {
            prop_assert!(false, "rotate");
            return Ok(());
        };
        prop_assert_eq!(v2, 2);

        // In-flight v1 decrypts via Previous after rotation.
        let Ok(opened) = open_relay(&ctx, &ring, SenderAuthority::VerifiedKel(&sender.kel), &sealed_v1) else {
            prop_assert!(false, "open v1");
            return Ok(());
        };
        prop_assert_eq!(opened.plaintext(), payload.as_slice());

        // Mutated AAD (wake_class or command_id) MUST fail closed.
        let mutated_ctx = if mutate_wake {
            EnvelopeContext::new(
                ctx.sender_aid().clone(),
                ctx.recipient_node().clone(),
                ctx.command_said().clone(),
                WakeClass::BackgroundSync,
            )
        } else {
            let mut altered = payload.clone();
            altered.push(0xFF);
            let Ok(alt_cmd) =
                CommandSaid::derive(ctx.sender_aid(), ctx.recipient_node(), &altered)
            else {
                prop_assert!(false, "alt cmd");
                return Ok(());
            };
            EnvelopeContext::new(
                ctx.sender_aid().clone(),
                ctx.recipient_node().clone(),
                alt_cmd,
                WakeClass::UserActionRequired,
            )
        };
        let failed = matches!(
            open_relay(&mutated_ctx, &ring, SenderAuthority::VerifiedKel(&sender.kel), &sealed_v1),
            Err(RelayCryptoError::HpkeOpen { .. })
        );
        prop_assert!(failed);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_push_teaser_opens_under_its_own_envelope_said_and_under_no_other(
        teaser in proptest::collection::vec(any::<u8>(), 0..=256),
        seed_base in 1u8..=150u8,
    ) {
        let mut rng = DeterministicTestRng::from_tag(&[b't', seed_base]);
        let Ok(command) = twice_sealed_command(&mut rng, seed_base) else {
            prop_assert!(false, "the command must seal twice");
            return Ok(());
        };
        let (Ok(announced_said), Ok(other_said)) = (
            EnvelopeSaid::derive(&command.announced),
            EnvelopeSaid::derive(&command.other),
        ) else {
            prop_assert!(false, "a sealed envelope must have a SAID");
            return Ok(());
        };
        let bound = PushTeaserContext::new(command.context.clone(), announced_said.clone());
        let swapped = PushTeaserContext::new(command.context.clone(), other_said);
        let slot = SenderSigningSlot::single_key(&command.sender.custody);
        let Ok(sealed) = seal_push_teaser(
            &bound,
            command.push_keyring.active_public_key(),
            &slot,
            &teaser,
            &mut rng,
        ) else {
            prop_assert!(false, "a teaser of at most 256 bytes must seal");
            return Ok(());
        };
        let sender_kel = SenderAuthority::VerifiedKel(&command.sender.kel);

        let Ok(opened) = open_push_teaser(&bound, &command.push_keyring, sender_kel, &sealed)
        else {
            prop_assert!(false, "the teaser must open beside its own envelope");
            return Ok(());
        };
        prop_assert_eq!(opened.plaintext(), teaser.as_slice());
        prop_assert_eq!(opened.bound_envelope_said(), &announced_said);

        let under_another =
            open_push_teaser(&swapped, &command.push_keyring, sender_kel, &sealed);
        let failed_closed = matches!(
            under_another,
            Err(RelayCryptoError::HpkeOpen {
                source: HpkeError::OpenError
            })
        );
        prop_assert!(failed_closed, "a swapped teaser answered {:?}", under_another);
    }
}
