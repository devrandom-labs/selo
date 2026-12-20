//! Integration, boundary, golden-vector, and property tests for Tier 2 2-Secret Encrypted
//! Recovery Kits and Tier 1 BIP-350 Bech32m Offline Recovery Cards (`selo-core`).

use std::convert::Infallible;
use std::error::Error;
use std::sync::OnceLock;

use bech32::primitives::checksum::Checksum;
use bech32::{Bech32, Bech32m, ByteIterExt, Fe32, Fe32IterExt, Hrp};
use cesr::core::matter::code::DigestCode;
use cesr::crypto::digest;
use keri_events::{Digest, Identifier};
use proptest::prelude::*;
use selo_core::{
    Argon2Params, CommitmentMatch, CustodyError, ExposeSecret, InceptionConfig, KeyAlgorithm,
    KeyTransferability, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PARALLELISM,
    MAX_CARD_INPUT_BYTES, MAX_RECOVERY_KIT_WIRE_BYTES, MAX_RECOVERY_PASSPHRASE_BYTES,
    MIN_ARGON2_ITERATIONS, MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_PARALLELISM,
    MIN_RECOVERY_PASSPHRASE_BYTES, OpenedRecoveryKit, RECOVERY_CARD_HRP, RECOVERY_CIPHERTEXT_BYTES,
    RECOVERY_KIT_VERSION_V1, RECOVERY_NONCE_BYTES, RECOVERY_SALT_BYTES, RECOVERY_SECRET_KEY_BYTES,
    RECOVERY_SECRET_KEY_HRP, RecoveryCard, RecoveryError, RecoveryKit, RecoveryPassphrase,
    RecoverySecretKey, RotationCommandId, RotationPlan, SecretBox, SecretSeed, SoftwareCustody,
    SoftwareKeyPair, TryCryptoRng, TryRng, finalize_rotation, incept, open_recovery_kit,
    prepare_rotation, seal_recovery_kit,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn Error>>;

struct DeterministicRng {
    state: [u8; 32],
    counter: u64,
}

impl DeterministicRng {
    fn from_tag(tag: &[u8]) -> Self {
        Self {
            state: *blake3::hash(tag).as_bytes(),
            counter: 0,
        }
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut hasher = blake3::Hasher::new_keyed(&self.state);
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let mut xof = hasher.finalize_xof();
        xof.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

struct SharedConstrainedFixture {
    aid: Identifier<'static>,
    other_aid: Identifier<'static>,
    card_bech32m: String,
    secret_key_bech32m: String,
    passphrase_str: &'static str,
    kit: RecoveryKit,
}

static CONSTRAINED_FIXTURE: OnceLock<SharedConstrainedFixture> = OnceLock::new();

fn shared_fixture() -> &'static SharedConstrainedFixture {
    CONSTRAINED_FIXTURE.get_or_init(|| {
        let mut rng = DeterministicRng::from_tag(b"shared-constrained-fixture");
        let aid = make_transferable_aid(b"shared-fixture-aid").unwrap_or_else(|err| {
            unreachable!("deterministic aid creation failed: {err}");
        });
        let other_aid = make_transferable_aid(b"shared-fixture-other-aid").unwrap_or_else(|err| {
            unreachable!("deterministic other aid creation failed: {err}");
        });
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng).unwrap_or_else(|err| {
            unreachable!("deterministic card generation failed: {err}");
        });
        let secret_key = RecoverySecretKey::generate(&mut rng).unwrap_or_else(|err| {
            unreachable!("deterministic secret key generation failed: {err}");
        });
        let passphrase_str = "selo-tier2-shared-fixture-passphrase";
        let passphrase = make_passphrase(passphrase_str).unwrap_or_else(|err| {
            unreachable!("fixture passphrase must validate: {err}");
        });
        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::constrained(),
            &mut rng,
        )
        .unwrap_or_else(|err| {
            unreachable!("fixture seal must succeed: {err}");
        });
        SharedConstrainedFixture {
            aid,
            other_aid,
            card_bech32m: card.to_bech32m().to_string(),
            secret_key_bech32m: secret_key.to_bech32m().to_string(),
            passphrase_str,
            kit,
        }
    })
}

fn make_transferable_aid(tag: &[u8]) -> Result<Identifier<'static>, Box<dyn Error>> {
    let mut raw = *blake3::hash(tag).as_bytes();
    let seed = SecretSeed::from_bytes(&mut raw)?;
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed)?;
    let cfg = InceptionConfig::from_custody(&custody)?;
    let incepted = incept(&custody, &cfg)?;
    Ok(incepted.aid)
}

fn make_non_transferable_aid(tag: &[u8]) -> Result<Identifier<'static>, Box<dyn Error>> {
    let mut raw = *blake3::hash(tag).as_bytes();
    let seed = SecretSeed::from_bytes(&mut raw)?;
    let kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        seed,
    )?;
    Ok(Identifier::Basic(kp.basic_prefix()))
}

fn make_passphrase(text: &str) -> Result<RecoveryPassphrase, RecoveryError> {
    let mut buf = text.as_bytes().to_vec();
    let res = RecoveryPassphrase::from_utf8_bytes(&mut buf);
    assert!(
        buf.iter().all(|&b| b == 0),
        "from_utf8_bytes must always zeroize caller buffer"
    );
    res
}

fn make_seed_from_tag(tag: &[u8]) -> Result<SecretSeed, CustodyError> {
    let mut raw = *blake3::hash(tag).as_bytes();
    SecretSeed::from_bytes(&mut raw)
}

fn encode_custom_bech32<Ck: Checksum>(hrp_str: &str, fes: &[Fe32]) -> String {
    let hrp = Hrp::parse_unchecked(hrp_str);
    fes.iter()
        .copied()
        .with_checksum::<Ck>(&hrp)
        .chars()
        .collect()
}

fn encode_custom_bytes<Ck: Checksum>(hrp_str: &str, payload: &[u8]) -> String {
    let hrp = Hrp::parse_unchecked(hrp_str);
    payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Ck>(&hrp)
        .chars()
        .collect()
}

fn alternate_bech32_char(ch: char, upper: bool) -> char {
    if upper {
        if ch == 'Q' { 'P' } else { 'Q' }
    } else if ch == 'q' {
        'p'
    } else {
        'q'
    }
}

fn mutate_char_at(input: &str, char_idx: usize, replacement: char) -> String {
    let mut chars: Vec<char> = input.chars().collect();
    chars[char_idx] = replacement;
    chars.into_iter().collect()
}

fn run_full_recovery_rotation_for_algorithm(
    algorithm: KeyAlgorithm,
    use_tier2_kit: bool,
) -> TestOutcome {
    let tag = match (algorithm, use_tier2_kit) {
        (KeyAlgorithm::Ed25519, true) => b"tier2-ed25519".as_slice(),
        (KeyAlgorithm::Secp256r1, true) => b"tier2-p256".as_slice(),
        (KeyAlgorithm::Ed25519, false) => b"tier1-ed25519".as_slice(),
        (KeyAlgorithm::Secp256r1, false) => b"tier1-p256".as_slice(),
        _ => b"other".as_slice(),
    };
    let mut rng = DeterministicRng::from_tag(tag);
    let verifier = Verifier::new(VerificationPolicy::standard());

    let primary_custody = SoftwareCustody::from_seed(algorithm, make_seed_from_tag(tag)?)?;
    let recovery_card = RecoveryCard::generate(algorithm, &mut rng)?;
    let cfg = InceptionConfig::from_custody(&primary_custody)?
        .with_reserve_next_keys(vec![recovery_card.pre_rotation_commitment().clone()], None);
    let incepted = incept(&primary_custody, &cfg)?;
    let icp_bytes = incepted.inception_frame.as_bytes().to_vec();
    let verified_icp = verifier.verify_kel_stream(&icp_bytes)?;
    assert_eq!(
        recovery_card.matches_kel_next_commitments(&verified_icp),
        CommitmentMatch::Matched
    );

    let (recovered_keypair, backed_up_seed) = if use_tier2_kit {
        let passphrase = make_passphrase("lost-phone-recovery-passphrase")?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let kit = seal_recovery_kit(
            incepted.aid.clone(),
            &recovery_card,
            &passphrase,
            &secret_key,
            Argon2Params::constrained(),
            &mut rng,
        )?;
        let decoded_wire = RecoveryKit::from_wire_bytes(&kit.to_wire_bytes())?;
        assert_eq!(decoded_wire, kit);
        let decoded_json: RecoveryKit = serde_json::from_str(&serde_json::to_string(&kit)?)?;
        assert_eq!(decoded_json, kit);

        let opened: OpenedRecoveryKit =
            open_recovery_kit(&decoded_json, &incepted.aid, &passphrase, &secret_key)?;
        assert_eq!(
            opened.matches_kel_next_commitments(&verified_icp)?,
            CommitmentMatch::Matched
        );
        let exported = opened.export_seed();
        (opened.into_keypair(), exported)
    } else {
        let printable = recovery_card.to_printable_groups();
        let decoded = RecoveryCard::from_bech32m(&printable)?;
        assert_eq!(
            decoded.matches_kel_next_commitments(&verified_icp),
            CommitmentMatch::Matched
        );
        let exported = decoded.export_seed();
        (decoded.into_keypair(), exported)
    };

    let mut recovery_custody = SoftwareCustody::for_recovery(
        0,
        recovered_keypair,
        make_seed_from_tag(b"new-device-derivation")?,
    )?;
    let mut controller = incepted.controller;
    let cmd_id = RotationCommandId::new([0x42; 16])?;
    let plan = RotationPlan::new(cmd_id, algorithm);
    let prepared = prepare_rotation(&mut controller, &mut recovery_custody, &verified_icp, &plan)?;

    let checkpoint = recovery_custody.checkpoint();
    let restored_external =
        SoftwareKeyPair::from_seed(algorithm, SecretSeed::from_secret_box(backed_up_seed)?)?;
    let mut resumed_custody = SoftwareCustody::resume_with_external_key(
        make_seed_from_tag(b"new-device-derivation")?,
        restored_external,
        &checkpoint,
    )?;

    let mut kel_stream = icp_bytes;
    kel_stream.extend_from_slice(prepared.rotation_frame().as_bytes());
    let verified_rot = verifier.verify_kel_stream(&kel_stream)?;
    let finalized =
        finalize_rotation(&mut controller, &mut resumed_custody, &verified_rot, cmd_id)?;
    assert_eq!(finalized.active_generation, 1);
    assert_eq!(verified_rot.state().sn().value(), 1);
    assert_eq!(
        recovery_card.matches_kel_next_commitments(&verified_rot),
        CommitmentMatch::Mismatched
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn tier2_full_recovery_lifecycle_ed25519_and_p256() -> TestOutcome {
    run_full_recovery_rotation_for_algorithm(KeyAlgorithm::Ed25519, true)?;
    run_full_recovery_rotation_for_algorithm(KeyAlgorithm::Secp256r1, true)?;
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn tier1_offline_card_recovery_lifecycle_ed25519_and_p256() -> TestOutcome {
    run_full_recovery_rotation_for_algorithm(KeyAlgorithm::Ed25519, false)?;
    run_full_recovery_rotation_for_algorithm(KeyAlgorithm::Secp256r1, false)?;
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn tier2_rfc9106_standard_64mib_seal_and_open_round_trip() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"rfc9106-standard-64mib");
    let aid = make_transferable_aid(b"rfc9106-standard-aid")?;
    let card = RecoveryCard::generate(KeyAlgorithm::Secp256r1, &mut rng)?;
    let secret_key = RecoverySecretKey::generate(&mut rng)?;
    let passphrase = make_passphrase("standard-64mib-rfc9106-passphrase")?;

    let params = Argon2Params::standard();
    assert_eq!(
        (
            params.memory_kib(),
            params.iterations(),
            params.parallelism()
        ),
        (65_536, 3, 4)
    );

    let kit = seal_recovery_kit(
        aid.clone(),
        &card,
        &passphrase,
        &secret_key,
        params,
        &mut rng,
    )?;
    assert_eq!(
        (kit.version(), kit.key_algorithm(), kit.argon2_params()),
        (RECOVERY_KIT_VERSION_V1, KeyAlgorithm::Secp256r1, params)
    );
    assert_eq!(
        (kit.salt().len(), kit.nonce().len(), kit.ciphertext().len()),
        (
            RECOVERY_SALT_BYTES,
            RECOVERY_NONCE_BYTES,
            RECOVERY_CIPHERTEXT_BYTES
        )
    );
    assert_eq!(kit.aid(), &aid);
    assert_eq!(
        kit.pre_rotation_commitment(),
        card.pre_rotation_commitment()
    );

    let opened = open_recovery_kit(&kit, &aid, &passphrase, &secret_key)?;
    assert_eq!(opened.aid(), &aid);
    assert_eq!(opened.key_algorithm(), KeyAlgorithm::Secp256r1);
    assert_eq!(opened.verifying_key(), card.verifying_key());
    assert_eq!(
        opened.pre_rotation_commitment(),
        card.pre_rotation_commitment()
    );
    assert_eq!(
        opened.into_card().pre_rotation_commitment(),
        card.pre_rotation_commitment()
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn pinned_deterministic_golden_vectors_are_stable() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"selo-recovery-golden-v1");
    let aid = make_transferable_aid(b"selo-recovery-golden-aid-v1")?;
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let secret_key = RecoverySecretKey::generate(&mut rng)?;
    let passphrase = make_passphrase("selo-golden-passphrase-v1")?;

    let card_bech32m = card.to_bech32m();
    let card_grouped = card.to_printable_groups();
    let sk_bech32m = secret_key.to_bech32m();
    let sk_grouped = secret_key.to_printable_groups();

    assert_eq!(
        (card_bech32m.len(), card_grouped.split('-').count()),
        (69, 17)
    );
    assert_eq!((sk_bech32m.len(), sk_grouped.split('-').count()), (67, 16));
    assert!(card_bech32m.starts_with("selorec1") && card_grouped.starts_with("SELOREC1-"));
    assert!(sk_bech32m.starts_with("selokey1") && sk_grouped.starts_with("SELOKEY1-"));

    let kit = seal_recovery_kit(
        aid.clone(),
        &card,
        &passphrase,
        &secret_key,
        Argon2Params::constrained(),
        &mut rng,
    )?;
    let wire_a = kit.to_wire_bytes();
    assert_eq!(wire_a.len(), 282);
    assert_eq!(&wire_a[..4], b"SRK1");

    let mut rng_b = DeterministicRng::from_tag(b"selo-recovery-golden-v1");
    let card_b = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng_b)?;
    let sk_b = RecoverySecretKey::generate(&mut rng_b)?;
    let kit_b = seal_recovery_kit(
        aid,
        &card_b,
        &passphrase,
        &sk_b,
        Argon2Params::constrained(),
        &mut rng_b,
    )?;
    assert_eq!(
        (&*card_b.to_bech32m(), &*sk_b.to_bech32m()),
        (&*card_bech32m, &*sk_bech32m)
    );
    assert_eq!(
        (kit_b.to_wire_bytes(), kit_b.key_commitment()),
        (wire_a, kit.key_commitment())
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn tier2_wrong_passphrase_wrong_secret_key_wrong_aid_and_tamper_fail_closed() -> TestOutcome {
    let fx = shared_fixture();
    let good_pass = make_passphrase(fx.passphrase_str)?;
    let good_sk = RecoverySecretKey::from_bech32m(&fx.secret_key_bech32m)?;

    assert!(matches!(
        open_recovery_kit(&fx.kit, &fx.other_aid, &good_pass, &good_sk),
        Err(RecoveryError::AidMismatch)
    ));

    let bad_pass = make_passphrase("selo-tier2-wrong-passphrase-value")?;
    assert!(matches!(
        open_recovery_kit(&fx.kit, &fx.aid, &bad_pass, &good_sk),
        Err(RecoveryError::DecryptionFailed)
    ));

    let mut rng = DeterministicRng::from_tag(b"wrong-secret-key");
    let bad_sk = RecoverySecretKey::generate(&mut rng)?;
    assert!(matches!(
        open_recovery_kit(&fx.kit, &fx.aid, &good_pass, &bad_sk),
        Err(RecoveryError::DecryptionFailed)
    ));

    let mut tampered_wire = fx.kit.to_wire_bytes();
    let last = tampered_wire.len() - 1;
    tampered_wire[last] ^= 0x01;
    let tampered_kit = RecoveryKit::from_wire_bytes(&tampered_wire)?;
    assert!(matches!(
        open_recovery_kit(&tampered_kit, &fx.aid, &good_pass, &good_sk),
        Err(RecoveryError::DecryptionFailed)
    ));

    let opened = open_recovery_kit(&fx.kit, &fx.aid, &good_pass, &good_sk)?;
    assert_eq!(
        opened.card().to_bech32m().as_str(),
        fx.card_bech32m.as_str()
    );
    let mut other_raw = *blake3::hash(b"mismatched-kel").as_bytes();
    let other_custody = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut other_raw)?,
    )?;
    let other_icp = incept(
        &other_custody,
        &InceptionConfig::from_custody(&other_custody)?,
    )?;
    let other_kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(other_icp.inception_frame.as_bytes())?;
    assert!(matches!(
        opened.matches_kel_next_commitments(&other_kel),
        Err(RecoveryError::AidMismatch)
    ));
    let _seed = opened.into_seed();
    Ok(())
}

#[test]
fn passphrase_length_and_utf8_boundaries_fail_closed() {
    for bad_len in [
        String::new(),
        "1234567".to_owned(),
        "c".repeat(MAX_RECOVERY_PASSPHRASE_BYTES + 1),
    ] {
        assert!(matches!(
            make_passphrase(&bad_len),
            Err(RecoveryError::InvalidPassphraseLength)
        ));
    }
    for ok_pass in [
        "a".repeat(MIN_RECOVERY_PASSPHRASE_BYTES),
        "b".repeat(MAX_RECOVERY_PASSPHRASE_BYTES),
        "correct horse".to_owned(),
    ] {
        assert!(make_passphrase(&ok_pass).is_ok());
    }
    for ws in ["        ", "\t\n\r \u{00A0}   "] {
        assert!(matches!(
            make_passphrase(ws),
            Err(RecoveryError::InvalidPassphraseUtf8)
        ));
    }
}

#[test]
fn passphrase_invalid_utf8_zeroizes_and_secret_bytes_match_rules() {
    let mut invalid_utf8 = vec![0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8];
    assert!(matches!(
        RecoveryPassphrase::from_utf8_bytes(&mut invalid_utf8),
        Err(RecoveryError::InvalidPassphraseUtf8)
    ));
    assert!(invalid_utf8.iter().all(|&b| b == 0));

    assert!(
        RecoveryPassphrase::from_secret_bytes(SecretBox::new(
            b"secret-box-passphrase".to_vec().into_boxed_slice()
        ))
        .is_ok()
    );
    assert!(matches!(
        RecoveryPassphrase::from_secret_bytes(SecretBox::new(b"short".to_vec().into_boxed_slice())),
        Err(RecoveryError::InvalidPassphraseLength)
    ));
    assert!(matches!(
        RecoveryPassphrase::from_secret_bytes(SecretBox::new(
            b"        ".to_vec().into_boxed_slice()
        )),
        Err(RecoveryError::InvalidPassphraseUtf8)
    ));
}

#[test]
fn secret_key_entropy_boundaries_and_constant_time_equality() -> TestOutcome {
    let mut seven_distinct = [0u8; RECOVERY_SECRET_KEY_BYTES];
    let mut ascending = [0u8; RECOVERY_SECRET_KEY_BYTES];
    let mut descending = [0u8; RECOVERY_SECRET_KEY_BYTES];
    for i in 0..RECOVERY_SECRET_KEY_BYTES {
        let off = u8::try_from(i)?;
        seven_distinct[i] = u8::try_from(i % 7)?;
        ascending[i] = 240u8.wrapping_add(off);
        descending[i] = 10u8.wrapping_sub(off);
    }

    for mut weak in [
        [0u8; RECOVERY_SECRET_KEY_BYTES],
        [0xAA; RECOVERY_SECRET_KEY_BYTES],
        seven_distinct,
        ascending,
        descending,
    ] {
        assert!(matches!(
            RecoverySecretKey::from_bytes(&mut weak),
            Err(RecoveryError::WeakSecretKey)
        ));
        assert_eq!(weak, [0u8; RECOVERY_SECRET_KEY_BYTES]);
    }

    let mut eight_a = [0u8; RECOVERY_SECRET_KEY_BYTES];
    for (idx, byte) in eight_a.iter_mut().enumerate() {
        *byte = u8::try_from((idx % 8) * 17)?;
    }
    let mut eight_b = eight_a;
    let sk_a = RecoverySecretKey::from_bytes(&mut eight_a)?;
    let sk_b = RecoverySecretKey::from_bytes(&mut eight_b)?;
    assert_eq!(eight_a, [0u8; RECOVERY_SECRET_KEY_BYTES]);
    assert_eq!(sk_a, sk_b);

    let mut rng = DeterministicRng::from_tag(b"distinct-sk");
    let sk_c = RecoverySecretKey::generate(&mut rng)?;
    assert_ne!(sk_a, sk_c);
    Ok(())
}

#[test]
fn argon2_params_boundaries_and_serde_fail_closed() -> TestOutcome {
    assert!(
        Argon2Params::new(
            MIN_ARGON2_MEMORY_KIB,
            MIN_ARGON2_ITERATIONS,
            MIN_ARGON2_PARALLELISM
        )
        .is_ok()
    );
    assert!(Argon2Params::new(MAX_ARGON2_MEMORY_KIB, 4, MAX_ARGON2_PARALLELISM).is_ok());

    for (mem, iters, par) in [
        (MIN_ARGON2_MEMORY_KIB - 1, MIN_ARGON2_ITERATIONS, 1),
        (MAX_ARGON2_MEMORY_KIB + 1, MIN_ARGON2_ITERATIONS, 1),
        (MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_ITERATIONS - 1, 1),
        (MIN_ARGON2_MEMORY_KIB, MAX_ARGON2_ITERATIONS + 1, 1),
        (MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_ITERATIONS, 0),
        (
            MIN_ARGON2_MEMORY_KIB,
            MIN_ARGON2_ITERATIONS,
            MAX_ARGON2_PARALLELISM + 1,
        ),
        (MAX_ARGON2_MEMORY_KIB, 5, 1),
    ] {
        assert!(matches!(
            Argon2Params::new(mem, iters, par),
            Err(RecoveryError::InvalidArgon2Params)
        ));
    }

    let json = serde_json::to_string(&Argon2Params::standard())?;
    let parsed: Argon2Params = serde_json::from_str(&json)?;
    assert_eq!(parsed, Argon2Params::standard());
    for bad_json in [
        r#"{"memory_kib":64,"iterations":1,"parallelism":1}"#,
        r#"{"memory_kib":65536,"iterations":3,"parallelism":4,"extra":1}"#,
    ] {
        assert!(serde_json::from_str::<Argon2Params>(bad_json).is_err());
    }
    Ok(())
}

#[test]
fn non_transferable_keypair_and_aid_are_rejected() -> TestOutcome {
    let non_xfr_kp = SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        make_seed_from_tag(b"non-xfr-card")?,
    )?;
    assert!(matches!(
        RecoveryCard::from_keypair(non_xfr_kp),
        Err(RecoveryError::NonTransferableKey)
    ));

    let mut rng = DeterministicRng::from_tag(b"non-xfr-seal");
    let non_xfr_aid = make_non_transferable_aid(b"non-xfr-aid")?;
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let sk = RecoverySecretKey::generate(&mut rng)?;
    let pass = make_passphrase("non-transferable-aid-check")?;
    assert!(matches!(
        seal_recovery_kit(
            non_xfr_aid,
            &card,
            &pass,
            &sk,
            Argon2Params::constrained(),
            &mut rng
        ),
        Err(RecoveryError::NonTransferableAid)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn recovery_kit_wire_header_bounds_and_version_guards() {
    let valid_wire = shared_fixture().kit.to_wire_bytes();

    assert!(matches!(
        RecoveryKit::from_wire_bytes(&[]),
        Err(RecoveryError::KitWireBound)
    ));
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&vec![0u8; MAX_RECOVERY_KIT_WIRE_BYTES]),
        Err(RecoveryError::MalformedKitWire)
    ));
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&vec![0u8; MAX_RECOVERY_KIT_WIRE_BYTES + 1]),
        Err(RecoveryError::KitWireBound)
    ));

    let mut bad_magic = valid_wire.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&bad_magic),
        Err(RecoveryError::MalformedKitWire)
    ));

    let mut bad_ver = valid_wire.clone();
    bad_ver[4] = 0x02;
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&bad_ver),
        Err(RecoveryError::UnsupportedVersion { version: 0x02 })
    ));

    let mut bad_alg = valid_wire;
    bad_alg[5] = 0x99;
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&bad_alg),
        Err(RecoveryError::UnsupportedKeyAlgorithm { tag: 0x99 })
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn recovery_kit_wire_argon2_and_zero_random_field_guards() {
    let valid_wire = shared_fixture().kit.to_wire_bytes();

    let mut bad_mem = valid_wire.clone();
    bad_mem[6..10].copy_from_slice(&64u32.to_be_bytes());
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&bad_mem),
        Err(RecoveryError::InvalidArgon2Params)
    ));

    for range in [18..50, 50..62, 62..94] {
        let mut zeroed = valid_wire.clone();
        zeroed[range].fill(0);
        assert!(matches!(
            RecoveryKit::from_wire_bytes(&zeroed),
            Err(RecoveryError::InvalidSaltOrNonce)
        ));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn recovery_kit_wire_aid_commitment_truncation_and_serde_guards() -> TestOutcome {
    let valid_wire = shared_fixture().kit.to_wire_bytes();
    let orig_aid_len = usize::from(u16::from_be_bytes([valid_wire[94], valid_wire[95]]));

    let non_xfr_aid = make_non_transferable_aid(b"wire-non-xfr")?;
    let non_xfr_qb64 = match &non_xfr_aid {
        Identifier::Basic(prefix) => prefix.as_matter().to_qb64(),
        Identifier::SelfAddressing(said) => said.as_matter().to_qb64(),
    };
    let mut non_xfr_wire = valid_wire[..94].to_vec();
    non_xfr_wire.extend_from_slice(&u16::try_from(non_xfr_qb64.len())?.to_be_bytes());
    non_xfr_wire.extend_from_slice(non_xfr_qb64.as_bytes());
    non_xfr_wire.extend_from_slice(&valid_wire[96 + orig_aid_len..]);
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&non_xfr_wire),
        Err(RecoveryError::NonTransferableAid)
    ));

    let weak_qb64 = Digest::from_matter(digest(DigestCode::Blake3_256, b"weak")?).to_qb64();
    let commit_offset = 96 + orig_aid_len;
    let orig_commit_len = usize::from(u16::from_be_bytes([
        valid_wire[commit_offset],
        valid_wire[commit_offset + 1],
    ]));
    let mut weak_wire = valid_wire[..commit_offset].to_vec();
    weak_wire.extend_from_slice(&u16::try_from(weak_qb64.len())?.to_be_bytes());
    weak_wire.extend_from_slice(weak_qb64.as_bytes());
    weak_wire.extend_from_slice(&valid_wire[commit_offset + 2 + orig_commit_len..]);
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&weak_wire),
        Err(RecoveryError::WeakPreRotationDigest)
    ));

    let mut with_trailing = valid_wire.clone();
    with_trailing.push(0x00);
    assert!(matches!(
        RecoveryKit::from_wire_bytes(&with_trailing),
        Err(RecoveryError::MalformedKitWire)
    ));
    for cut in [1usize, 4, 18, 94, valid_wire.len() - 1] {
        assert!(matches!(
            RecoveryKit::from_wire_bytes(&valid_wire[..cut]),
            Err(RecoveryError::MalformedKitWire)
        ));
    }
    assert!(serde_json::from_str::<RecoveryKit>(r#"{"bytes":[],"extra":1}"#).is_err());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn bech32m_exhaustive_single_char_typo_location() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-typo-single");
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let sk = RecoverySecretKey::generate(&mut rng)?;

    let card_canon = card.to_bech32m();
    for pos in 8..card_canon.len() {
        let orig = card_canon.as_bytes()[pos] as char;
        let mutated = mutate_char_at(&card_canon, pos, alternate_bech32_char(orig, false));
        assert!(matches!(
            RecoveryCard::from_bech32m(&mutated),
            Err(RecoveryError::InvalidCardChecksum { suspected_position: Some(found) }) if found == pos
        ));
    }

    let card_grouped = card.to_printable_groups();
    for (pos, ch) in card_grouped.chars().enumerate() {
        if pos <= 8 || ch == '-' {
            continue;
        }
        let mutated = mutate_char_at(&card_grouped, pos, alternate_bech32_char(ch, true));
        assert!(matches!(
            RecoveryCard::from_bech32m(&mutated),
            Err(RecoveryError::InvalidCardChecksum { suspected_position: Some(found) }) if found == pos
        ));
    }

    let sk_canon = sk.to_bech32m();
    for pos in 8..sk_canon.len() {
        let orig = sk_canon.as_bytes()[pos] as char;
        let mutated = mutate_char_at(&sk_canon, pos, alternate_bech32_char(orig, false));
        assert!(matches!(
            RecoverySecretKey::from_bech32m(&mutated),
            Err(RecoveryError::InvalidCardChecksum { suspected_position: Some(found) }) if found == pos
        ));
    }
    Ok(())
}

#[test]
fn bech32m_multi_char_2_to_4_typos_always_reject() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-typo-multi");
    let card_canon = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?.to_bech32m();

    for positions in [
        vec![10, 40],
        vec![8, 68],
        vec![9, 25, 55],
        vec![12, 24, 36, 65],
        vec![8, 9, 10, 11],
    ] {
        let mut mutated = card_canon.to_string();
        for &pos in &positions {
            let orig = mutated.as_bytes()[pos] as char;
            mutated = mutate_char_at(&mutated, pos, alternate_bech32_char(orig, false));
        }
        let err = RecoveryCard::from_bech32m(&mutated);
        if positions.len() <= 3 {
            assert!(matches!(
                err,
                Err(RecoveryError::InvalidCardChecksum {
                    suspected_position: None
                })
            ));
        } else {
            assert!(matches!(
                err,
                Err(RecoveryError::InvalidCardChecksum { .. })
            ));
        }
    }
    Ok(())
}

#[test]
fn bech32m_hrp_cross_paste_and_secret_redaction_guards() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-format-guards");
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let sk = RecoverySecretKey::generate(&mut rng)?;
    let card_str = card.to_bech32m();
    let sk_str = sk.to_bech32m();

    assert!(matches!(
        RecoveryCard::from_bech32m(&sk_str),
        Err(RecoveryError::WrongCardHrp {
            expected: RECOVERY_CARD_HRP
        })
    ));
    assert!(matches!(
        RecoverySecretKey::from_bech32m(&card_str),
        Err(RecoveryError::WrongCardHrp {
            expected: RECOVERY_SECRET_KEY_HRP
        })
    ));

    let leaked_pass_err = RecoveryCard::from_bech32m("mytopsecretpassphrase1abcdef");
    assert!(matches!(
        leaked_pass_err,
        Err(RecoveryError::WrongCardHrp { .. })
    ));
    if let Err(err) = leaked_pass_err {
        assert!(!err.to_string().contains("mytopsecretpassphrase"));
        assert!(!format!("{err:?}").contains("mytopsecretpassphrase"));
    }
    Ok(())
}

#[test]
fn bech32m_invalid_char_exact_position_guards() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-bad-char-guards");
    let card_str = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?.to_bech32m();

    for (bad_char, pos) in [
        ('1', 15),
        ('o', 20),
        ('i', 30),
        ('b', 40),
        ('é', 12),
        ('\x07', 10),
    ] {
        let mutated = mutate_char_at(&card_str, pos, bad_char);
        let err = RecoveryCard::from_bech32m(&mutated);
        assert!(matches!(
            err,
            Err(RecoveryError::InvalidCardCharacter { position }) if position == pos
        ));
        if let Err(e) = err {
            assert_eq!(
                e.to_string(),
                format!("invalid recovery card character at index {pos}")
            );
        }
    }
    Ok(())
}

#[test]
fn bech32m_case_separator_bounds_and_normalization_guards() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-case-guards");
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
    let card_str = card.to_bech32m();

    let mixed = mutate_char_at(
        &card_str,
        10,
        card_str.as_bytes()[10].to_ascii_uppercase() as char,
    );
    assert!(matches!(
        RecoveryCard::from_bech32m(&mixed),
        Err(RecoveryError::MixedCaseCard)
    ));
    assert!(matches!(
        RecoveryCard::from_bech32m("selorecwithoutseparator"),
        Err(RecoveryError::InvalidCardFormat)
    ));
    assert!(matches!(
        RecoveryCard::from_bech32m("   ---  \n\t "),
        Err(RecoveryError::InvalidCardFormat)
    ));
    assert!(matches!(
        RecoveryCard::from_bech32m(&"a".repeat(MAX_CARD_INPUT_BYTES)),
        Err(RecoveryError::InvalidCardFormat)
    ));
    assert!(matches!(
        RecoveryCard::from_bech32m(&"a".repeat(MAX_CARD_INPUT_BYTES + 1)),
        Err(RecoveryError::CardInputTooLong)
    ));
    assert!(RecoveryCard::from_bech32m(&card_str.to_ascii_uppercase()).is_ok());
    let spaced = format!("  {} \n\t ", card.to_printable_groups().replace('-', " "));
    assert!(RecoveryCard::from_bech32m(&spaced).is_ok());
    Ok(())
}

#[test]
fn bech32m_padding_malleability_v0_and_payload_guards() -> TestOutcome {
    let mut rng = DeterministicRng::from_tag(b"bech32m-padding-guards");
    let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;

    let mut card_payload = [0u8; 34];
    card_payload[0] = 0x01;
    card_payload[1] = 0x01;
    card_payload[2..].copy_from_slice(card.export_seed().expose_secret());
    assert!(matches!(
        RecoveryCard::from_bech32m(&encode_custom_bytes::<Bech32>(
            RECOVERY_CARD_HRP,
            &card_payload
        )),
        Err(RecoveryError::InvalidCardChecksum {
            suspected_position: None
        })
    ));

    let mut card_fes: Vec<Fe32> = card_payload.iter().copied().bytes_to_fes().collect();
    card_fes[54] =
        Fe32::try_from(card_fes[54].to_u8() | 0b0000_0001).map_err(|e| format!("fe32: {e}"))?;
    assert!(matches!(
        RecoveryCard::from_bech32m(&encode_custom_bech32::<Bech32m>(
            RECOVERY_CARD_HRP,
            &card_fes
        )),
        Err(RecoveryError::InvalidCardPadding)
    ));

    let mut sk_payload = [0u8; 33];
    sk_payload[0] = 0x01;
    for i in 0..32 {
        sk_payload[1 + i] = u8::try_from((i * 13 + 5) & 0xFF)?;
    }
    let mut sk_fes: Vec<Fe32> = sk_payload.iter().copied().bytes_to_fes().collect();
    sk_fes[52] =
        Fe32::try_from(sk_fes[52].to_u8() | 0b0000_0001).map_err(|e| format!("fe32: {e}"))?;
    assert!(matches!(
        RecoverySecretKey::from_bech32m(&encode_custom_bech32::<Bech32m>(
            RECOVERY_SECRET_KEY_HRP,
            &sk_fes
        )),
        Err(RecoveryError::InvalidCardPadding)
    ));

    let mut sk_fes_54: Vec<Fe32> = sk_payload.iter().copied().bytes_to_fes().collect();
    sk_fes_54.push(Fe32::Q);
    assert!(matches!(
        RecoverySecretKey::from_bech32m(&encode_custom_bech32::<Bech32m>(
            RECOVERY_SECRET_KEY_HRP,
            &sk_fes_54
        )),
        Err(RecoveryError::InvalidCardPayload)
    ));
    Ok(())
}

#[test]
fn bech32m_inner_version_algorithm_and_weak_key_guards() {
    let mut bad_ver_card = [0x17u8; 34];
    bad_ver_card[0] = 0x09;
    bad_ver_card[1] = 0x01;
    assert!(matches!(
        RecoveryCard::from_bech32m(&encode_custom_bytes::<Bech32m>(
            RECOVERY_CARD_HRP,
            &bad_ver_card
        )),
        Err(RecoveryError::UnsupportedVersion { version: 0x09 })
    ));

    let mut bad_alg_card = [0x17u8; 34];
    bad_alg_card[0] = 0x01;
    bad_alg_card[1] = 0x77;
    assert!(matches!(
        RecoveryCard::from_bech32m(&encode_custom_bytes::<Bech32m>(
            RECOVERY_CARD_HRP,
            &bad_alg_card
        )),
        Err(RecoveryError::UnsupportedKeyAlgorithm { tag: 0x77 })
    ));

    let mut zero_seed_card = [0u8; 34];
    zero_seed_card[0] = 0x01;
    zero_seed_card[1] = 0x01;
    assert!(matches!(
        RecoveryCard::from_bech32m(&encode_custom_bytes::<Bech32m>(
            RECOVERY_CARD_HRP,
            &zero_seed_card
        )),
        Err(RecoveryError::Custody {
            source: CustodyError::InvalidSeed
        })
    ));

    let mut bad_ver_sk = [0x11u8; 33];
    bad_ver_sk[0] = 0x05;
    assert!(matches!(
        RecoverySecretKey::from_bech32m(&encode_custom_bytes::<Bech32m>(
            RECOVERY_SECRET_KEY_HRP,
            &bad_ver_sk
        )),
        Err(RecoveryError::UnsupportedVersion { version: 0x05 })
    ));

    let mut weak_sk = [0x11u8; 33];
    weak_sk[0] = 0x01;
    assert!(matches!(
        RecoverySecretKey::from_bech32m(&encode_custom_bytes::<Bech32m>(
            RECOVERY_SECRET_KEY_HRP,
            &weak_sk
        )),
        Err(RecoveryError::WeakSecretKey)
    ));
}

proptest! {
    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_recovery_card_bech32m_roundtrip_and_single_typo_location(
        seed_bytes in any::<[u8; 32]>().prop_filter("non-zero seed", |b| b.iter().any(|&x| x != 0)),
        use_p256 in any::<bool>(),
        typo_pos in 8usize..69usize,
    ) {
        let alg = if use_p256 { KeyAlgorithm::Secp256r1 } else { KeyAlgorithm::Ed25519 };
        let mut copy = seed_bytes;
        let Ok(seed) = SecretSeed::from_bytes(&mut copy) else {
            return Ok(());
        };
        let Ok(card) = RecoveryCard::from_seed(alg, seed) else {
            return Ok(());
        };

        let canon = card.to_bech32m();
        let grouped = card.to_printable_groups();
        let decoded_a = RecoveryCard::from_bech32m(&canon).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let decoded_b = RecoveryCard::from_bech32m(&grouped).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(decoded_a.pre_rotation_commitment(), card.pre_rotation_commitment());
        prop_assert_eq!(decoded_b.pre_rotation_commitment(), card.pre_rotation_commitment());
        prop_assert_eq!(decoded_a.key_algorithm(), alg);

        let orig = canon.as_bytes()[typo_pos] as char;
        let mutated = mutate_char_at(&canon, typo_pos, alternate_bech32_char(orig, false));
        let err = RecoveryCard::from_bech32m(&mutated);
        let located = matches!(
            err,
            Err(RecoveryError::InvalidCardChecksum { suspected_position: Some(found) }) if found == typo_pos
        );
        prop_assert!(located);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_recovery_card_rejects_2_to_4_arbitrary_typos(
        seed_bytes in any::<[u8; 32]>().prop_filter("non-zero seed", |b| b.iter().any(|&x| x != 0)),
        positions in proptest::collection::btree_set(8usize..69usize, 2..=4),
    ) {
        let mut copy = seed_bytes;
        let Ok(seed) = SecretSeed::from_bytes(&mut copy) else {
            return Ok(());
        };
        let Ok(card) = RecoveryCard::from_seed(KeyAlgorithm::Ed25519, seed) else {
            return Ok(());
        };
        let mut mutated = card.to_bech32m().to_string();
        for pos in positions {
            let orig = mutated.as_bytes()[pos] as char;
            mutated = mutate_char_at(&mutated, pos, alternate_bech32_char(orig, false));
        }
        let err = RecoveryCard::from_bech32m(&mutated);
        let rejected = matches!(err, Err(RecoveryError::InvalidCardChecksum { .. }));
        prop_assert!(rejected);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_recovery_secret_key_roundtrip(
        raw in any::<[u8; 32]>(),
    ) {
        let mut copy = raw;
        let Ok(sk) = RecoverySecretKey::from_bytes(&mut copy) else {
            return Ok(());
        };
        let canon = sk.to_bech32m();
        let grouped = sk.to_printable_groups();
        let decoded_a = RecoverySecretKey::from_bech32m(&canon).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let decoded_b = RecoverySecretKey::from_bech32m(&grouped).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(&decoded_a, &sk);
        prop_assert_eq!(&decoded_b, &sk);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    #[test]
    #[cfg_attr(miri, ignore)]
    fn prop_recovery_kit_constrained_roundtrip(
        tag in any::<[u8; 16]>(),
        pass_suffix in "[a-zA-Z0-9 _-]{8,32}",
    ) {
        let mut rng = DeterministicRng::from_tag(&tag);
        let aid = make_transferable_aid(&tag).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let sk = RecoverySecretKey::generate(&mut rng)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let full_pass = format!("pass-{pass_suffix}");
        let passphrase = make_passphrase(&full_pass)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &sk,
            Argon2Params::constrained(),
            &mut rng,
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let wire = kit.to_wire_bytes();
        let reparsed = RecoveryKit::from_wire_bytes(&wire)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let opened = open_recovery_kit(&reparsed, &aid, &passphrase, &sk)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(opened.pre_rotation_commitment(), card.pre_rotation_commitment());
        let opened_seed = opened.export_seed();
        let card_seed = card.export_seed();
        prop_assert_eq!(opened_seed.expose_secret(), card_seed.expose_secret());
    }
}
