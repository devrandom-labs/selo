//! Known-answer tests pinning Selo's X-Wing (`ML-KEM-768 + X25519`) KEM to the three test
//! vectors of IETF `draft-connolly-cfrg-xwing-kem-11`, Appendix C.
//!
//! `hpke 0.15.3` reaches X-Wing through the `x-wing` crate, whose manifest names draft 06.
//! These vectors decide whether the key, ciphertext and shared-secret bytes Selo puts on the
//! wire are also the draft-11 bytes.

use core::convert::Infallible;

use bytes::Bytes;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, Kem, Serializable};
use selo_core::{
    CommandSaid, DeviceNodeAid, EnvelopeContext, EnvelopeSaid, ExposeSecret, HpkeError,
    InceptionConfig, KeyAlgorithm, PushTeaserContext, RelayCryptoError, SealedRelayEnvelope,
    SecretSeed, SenderAid, SenderAuthority, SenderSigningSlot, SoftwareCustody, TryCryptoRng,
    TryRng, WakeClass, XWING_KEY_ID_BYTES, XWingEncryptionKeyring, XWingKeyPair, XWingKeyPurpose,
    incept, open_push_teaser, open_relay, seal_push_teaser, seal_relay,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use serde::Deserialize;

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

const DRAFT11_APPENDIX_C: &str = include_str!("corpus/xwing/draft11_appendix_c.json");

/// Shared secrets printed in Appendix C, in order. Held here as well as in the corpus so a
/// corpus regenerated from the implementation cannot pass.
const DRAFT11_SHARED_SECRETS: [&str; 3] = [
    "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
    "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
    "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
];

#[derive(Deserialize)]
struct VectorFile {
    vectors: Vec<HexVector>,
}

#[derive(Deserialize)]
struct HexVector {
    seed: String,
    sk: String,
    pk: String,
    eseed: String,
    ct: String,
    ss: String,
}

struct KnownAnswer {
    seed: [u8; 32],
    decapsulation_key: [u8; 32],
    encapsulation_key: Vec<u8>,
    encapsulation_randomness: [u8; 64],
    ciphertext: Vec<u8>,
    shared_secret: [u8; 32],
}

impl TryFrom<&HexVector> for KnownAnswer {
    type Error = Box<dyn core::error::Error>;

    fn try_from(vector: &HexVector) -> Result<Self, Self::Error> {
        Ok(Self {
            seed: decode_hex(&vector.seed)?.as_slice().try_into()?,
            decapsulation_key: decode_hex(&vector.sk)?.as_slice().try_into()?,
            encapsulation_key: decode_hex(&vector.pk)?,
            encapsulation_randomness: decode_hex(&vector.eseed)?.as_slice().try_into()?,
            ciphertext: decode_hex(&vector.ct)?,
            shared_secret: decode_hex(&vector.ss)?.as_slice().try_into()?,
        })
    }
}

/// A dangling nibble decodes as one extra byte, so the fixed-size conversions reject it.
fn decode_hex(text: &str) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(core::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn known_answers() -> Result<Vec<KnownAnswer>, Box<dyn core::error::Error>> {
    let file: VectorFile = serde_json::from_str(DRAFT11_APPENDIX_C)?;
    let answers = file
        .vectors
        .iter()
        .map(KnownAnswer::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(answers.len(), DRAFT11_SHARED_SECRETS.len());
    Ok(answers)
}

#[derive(Debug, PartialEq, Eq)]
enum Draw {
    WithinTranscript,
    BeyondTranscript,
}

/// Hands out exactly the bytes of one recorded randomness transcript.
struct ReplayedRandomness<'a> {
    unread: &'a [u8],
    draw: Draw,
}

impl<'a> ReplayedRandomness<'a> {
    const fn new(transcript: &'a [u8]) -> Self {
        Self {
            unread: transcript,
            draw: Draw::WithinTranscript,
        }
    }
}

impl TryRng for ReplayedRandomness<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut word = [0u8; 4];
        self.try_fill_bytes(&mut word)?;
        Ok(u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut word = [0u8; 8];
        self.try_fill_bytes(&mut word)?;
        Ok(u64::from_le_bytes(word))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // `CryptoRng` is infallible, so a draw past the transcript is recorded for the
        // test to assert on rather than returned.
        let Some((head, tail)) = self.unread.split_at_checked(dst.len()) else {
            self.draw = Draw::BeyondTranscript;
            dst.fill(0);
            return Ok(());
        };
        dst.copy_from_slice(head);
        self.unread = tail;
        Ok(())
    }
}

impl TryCryptoRng for ReplayedRandomness<'_> {}

struct Sender {
    custody: SoftwareCustody,
    kel: VerifiedKel,
}

fn incept_sender(tag: &[u8]) -> Result<Sender, Box<dyn core::error::Error>> {
    let mut raw = *blake3::hash(tag).as_bytes();
    let custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut raw)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(incepted.inception_frame.as_bytes())?;
    Ok(Sender { custody, kel })
}

fn draft11_key_pair(
    answer: &KnownAnswer,
    purpose: XWingKeyPurpose,
) -> Result<XWingKeyPair, Box<dyn core::error::Error>> {
    let mut seed = answer.seed;
    Ok(XWingKeyPair::from_xwing_seed(
        purpose,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

/// Context in which `sender` seals to the device `recipient` stands in for.
fn kat_context(
    sender: &Sender,
    recipient: &Sender,
) -> Result<EnvelopeContext, Box<dyn core::error::Error>> {
    let sender_aid = SenderAid::new(sender.kel.state().prefix().clone().into_static());
    let recipient_node = DeviceNodeAid::new(recipient.kel.state().prefix().clone().into_static())?;
    let command_said = CommandSaid::derive(&sender_aid, &recipient_node, b"cmd:xwing-kat")?;
    Ok(EnvelopeContext::new(
        sender_aid,
        recipient_node,
        command_said,
        WakeClass::UserActionRequired,
    ))
}

/// Byte offsets inside the 1,120-byte ciphertext `ct_M (1,088) || ct_X (32)`
/// and the bit flipped there: both ends of the ML-KEM part and both ends of
/// the X25519 part. The last flips the bit RFC 7748 masks out of the
/// u-coordinate, which only the combiner's hash over `ct_X` still binds.
const CIPHERTEXT_BIT_FLIPS: [(usize, u8); 4] =
    [(0, 0x01), (1_087, 0x80), (1_088, 0x01), (1_119, 0x80)];

#[test]
fn corpus_holds_the_shared_secrets_printed_in_the_draft() -> TestOutcome {
    let printed = DRAFT11_SHARED_SECRETS
        .iter()
        .map(|secret| decode_hex(secret))
        .collect::<Result<Vec<_>, _>>()?;
    let in_corpus: Vec<Vec<u8>> = known_answers()?
        .iter()
        .map(|answer| answer.shared_secret.to_vec())
        .collect();
    assert_eq!(in_corpus, printed);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn key_pair_from_a_draft11_seed_publishes_the_draft11_encapsulation_key() -> TestOutcome {
    for answer in known_answers()? {
        let key_pair = draft11_key_pair(&answer, XWingKeyPurpose::RelayEnvelope)?;
        assert_eq!(
            key_pair.public_key().as_bytes().as_slice(),
            answer.encapsulation_key.as_slice()
        );
        assert_eq!(
            key_pair.export_xwing_seed().expose_secret(),
            &answer.decapsulation_key
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn encapsulation_reproduces_the_draft11_ciphertext_and_shared_secret() -> TestOutcome {
    for answer in known_answers()? {
        let recipient =
            <XWingRejectNonContrib as Kem>::PublicKey::from_bytes(&answer.encapsulation_key)?;
        let mut randomness = ReplayedRandomness::new(&answer.encapsulation_randomness);
        let (shared_secret, ciphertext) =
            XWingRejectNonContrib::encap_with_rng(&recipient, None, &mut randomness)?;
        assert_eq!(
            ciphertext.to_bytes().as_slice(),
            answer.ciphertext.as_slice()
        );
        assert_eq!(shared_secret.0.as_slice(), answer.shared_secret.as_slice());
        assert_eq!(randomness.unread, b"");
        assert_eq!(randomness.draw, Draw::WithinTranscript);
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn decapsulation_recovers_the_draft11_shared_secret() -> TestOutcome {
    for answer in known_answers()? {
        let decapsulation_key =
            <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&answer.decapsulation_key)?;
        let ciphertext =
            <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&answer.ciphertext)?;
        let shared_secret = XWingRejectNonContrib::decap(&decapsulation_key, None, &ciphertext)?;
        assert_eq!(shared_secret.0.as_slice(), answer.shared_secret.as_slice());
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn one_flipped_ciphertext_bit_never_decapsulates_to_the_draft11_shared_secret() -> TestOutcome {
    for answer in known_answers()? {
        let decapsulation_key =
            <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&answer.decapsulation_key)?;
        for (offset, bit) in CIPHERTEXT_BIT_FLIPS {
            let mut flipped = answer.ciphertext.clone();
            flipped[offset] ^= bit;
            let ciphertext = <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&flipped)?;

            // ML-KEM rejects implicitly: decapsulation succeeds with an unrelated secret.
            let shared_secret =
                XWingRejectNonContrib::decap(&decapsulation_key, None, &ciphertext)?;

            assert_ne!(
                shared_secret.0.as_slice(),
                answer.shared_secret.as_slice(),
                "bit {bit:#04x} of ciphertext byte {offset}"
            );
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_relay_envelope_carries_the_draft11_ciphertext_and_opens() -> TestOutcome {
    let sender = incept_sender(b"xwing-kat-sender")?;
    let recipient = incept_sender(b"xwing-kat-recipient")?;
    let context = kat_context(&sender, &recipient)?;
    let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;

    for answer in known_answers()? {
        let keyring =
            XWingEncryptionKeyring::new(draft11_key_pair(&answer, XWingKeyPurpose::RelayEnvelope)?);
        let mut randomness = ReplayedRandomness::new(&answer.encapsulation_randomness);
        let sealed = seal_relay(
            &context,
            keyring.active_public_key(),
            &slot,
            b"draft-11 payload",
            &mut randomness,
        )?;
        assert_eq!(sealed.encapped_key_bytes(), answer.ciphertext.as_slice());
        assert_eq!(randomness.unread, b"");
        assert_eq!(randomness.draw, Draw::WithinTranscript);

        let opened = open_relay(
            &context,
            &keyring,
            SenderAuthority::from(&sender.kel),
            &sealed,
        )?;
        assert_eq!(opened.plaintext(), b"draft-11 payload");
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_relay_envelope_with_one_flipped_ciphertext_bit_does_not_open() -> TestOutcome {
    let sender = incept_sender(b"xwing-kat-sender")?;
    let recipient = incept_sender(b"xwing-kat-recipient")?;
    let context = kat_context(&sender, &recipient)?;
    let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;
    // The encapsulated key follows the version, purpose, and key identifier bytes.
    let encapsulated_key_start = 2 + XWING_KEY_ID_BYTES;

    for answer in known_answers()? {
        let keyring =
            XWingEncryptionKeyring::new(draft11_key_pair(&answer, XWingKeyPurpose::RelayEnvelope)?);
        let mut randomness = ReplayedRandomness::new(&answer.encapsulation_randomness);
        let sealed = seal_relay(
            &context,
            keyring.active_public_key(),
            &slot,
            b"draft-11 payload",
            &mut randomness,
        )?;

        for (offset, bit) in CIPHERTEXT_BIT_FLIPS {
            let mut wire = sealed.as_bytes().to_vec();
            wire[encapsulated_key_start + offset] ^= bit;
            let tampered = SealedRelayEnvelope::from_bytes(Bytes::from(wire))?;
            assert_ne!(tampered.encapped_key_bytes(), answer.ciphertext.as_slice());

            let outcome = open_relay(
                &context,
                &keyring,
                SenderAuthority::from(&sender.kel),
                &tampered,
            );

            assert!(
                matches!(
                    outcome,
                    Err(RelayCryptoError::HpkeOpen {
                        source: HpkeError::OpenError
                    })
                ),
                "bit {bit:#04x} of ciphertext byte {offset}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn sealed_push_teaser_carries_the_draft11_ciphertext_and_opens() -> TestOutcome {
    let sender = incept_sender(b"xwing-kat-sender")?;
    let recipient = incept_sender(b"xwing-kat-recipient")?;
    let teaser_context = PushTeaserContext::new(
        kat_context(&sender, &recipient)?,
        EnvelopeSaid::parse("EAnnouncedAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?,
    );
    let slot = SenderSigningSlot::from_verified_kel(&sender.custody, &sender.kel)?;

    for answer in known_answers()? {
        let push_keyring =
            XWingEncryptionKeyring::new(draft11_key_pair(&answer, XWingKeyPurpose::PushTeaser)?);
        assert_eq!(
            push_keyring.active_public_key().as_bytes().as_slice(),
            answer.encapsulation_key.as_slice()
        );
        let mut randomness = ReplayedRandomness::new(&answer.encapsulation_randomness);
        let teaser = seal_push_teaser(
            &teaser_context,
            push_keyring.active_public_key(),
            &slot,
            b"draft-11 teaser",
            &mut randomness,
        )?;
        assert_eq!(teaser.encapped_key_bytes(), answer.ciphertext.as_slice());
        assert_eq!(randomness.unread, b"");
        assert_eq!(randomness.draw, Draw::WithinTranscript);

        let opened = open_push_teaser(
            &teaser_context,
            &push_keyring,
            SenderAuthority::from(&sender.kel),
            &teaser,
        )?;
        assert_eq!(opened.plaintext(), b"draft-11 teaser");

        // The same draft-11 key bound to the relay purpose refuses the teaser.
        let relay_keyring =
            XWingEncryptionKeyring::new(draft11_key_pair(&answer, XWingKeyPurpose::RelayEnvelope)?);
        let cross_purpose = open_push_teaser(
            &teaser_context,
            &relay_keyring,
            SenderAuthority::from(&sender.kel),
            &teaser,
        );
        assert!(
            matches!(
                cross_purpose,
                Err(RelayCryptoError::KeyPurposeMismatch {
                    expected: XWingKeyPurpose::PushTeaser,
                    actual: XWingKeyPurpose::RelayEnvelope
                })
            ),
            "{cross_purpose:?}"
        );
    }
    Ok(())
}
