//! Tier 2 2-Secret Encrypted Recovery Kit (`Argon2id` + `HKDF-SHA512` + CMT-4 `AES-256-GCM`,
//! RFC 9106 / RFC 5869) and Tier 1 Opt-In Offline Checksummed Recovery Card (BIP-350 `Bech32m`,
//! minimum distance `d = 5` catching up to 4 typos with panic-free exact single-character error
//! location) (`docs/high-level-design.md` §4.3).
//!
//! Protects the 256-bit pre-rotated next-key seed committed in a Root AID's `BLAKE3-512` (`0D`)
//! `n` digest without ever encrypting with a bare user password. Every `selo-core`-owned secret
//! buffer is heap-allocated inside [`SecretBox`](secrecy::SecretBox) or
//! [`Zeroizing`](zeroize::Zeroizing) with [`ZeroizeOnDrop`] hygiene
//! and redacted `Debug` output (note: upstream `argon2 0.5.3`, `hmac 0.13.0`, and `hkdf 0.13.0`
//! retain transient stack working blocks internally while `argon2/zeroize`, `hmac/zeroize`, and
//! `sha2/zeroize` zeroize inner hash cores, block buffers, and the Argon2 memory matrix).

mod argon2_params;
mod bech32m_text;
mod card;
mod kit;
mod kit_cipher;
mod opened_kit;
mod passphrase;
mod prf;
mod secret_key;

use aes_gcm::Aes256Gcm;
use sha2::Sha512;
use zeroize::ZeroizeOnDrop;

use crate::software_key_pair::SoftwareKeyPair;

pub use argon2_params::Argon2Params;
pub use card::RecoveryCard;
pub use kit::RecoveryKit;
pub use kit_cipher::{open_recovery_kit, seal_recovery_kit};
pub use opened_kit::OpenedRecoveryKit;
pub use passphrase::RecoveryPassphrase;
pub use prf::{
    BrowserRecoveryRoute, NonPrfFallbackPreference, PRF_RECOVERY_KIT_VERSION_V1, PrfAvailability,
    PrfOutput, PrfRecoveryKit, open_prf_recovery_kit, passkey_prf_input, seal_prf_recovery_kit,
    select_browser_recovery_route,
};
pub use secret_key::RecoverySecretKey;

/// Wire format version for Tier 2 [`RecoveryKit`] artifacts.
pub const RECOVERY_KIT_VERSION_V1: u8 = 0x01;

/// Wire payload version for Tier 1 [`RecoveryCard`] Bech32m cards.
pub const RECOVERY_CARD_VERSION_V1: u8 = 0x01;

/// Wire payload version for Tier 2 printable [`RecoverySecretKey`] Bech32m strings.
pub const RECOVERY_SECRET_KEY_VERSION_V1: u8 = 0x01;

/// Canonical BIP-350 Bech32m human-readable part for Tier 1 offline recovery cards.
pub const RECOVERY_CARD_HRP: &str = "selorec";

/// Canonical BIP-350 Bech32m human-readable part for Tier 2 printable/QR secret keys.
pub const RECOVERY_SECRET_KEY_HRP: &str = "selokey";

/// Byte length of the per-kit random Argon2id / HKDF-SHA512 salt (`256` bits).
pub const RECOVERY_SALT_BYTES: usize = 32;

/// Byte length of the per-kit random `AES-256-GCM` nonce (`96` bits).
pub const RECOVERY_NONCE_BYTES: usize = 12;

/// Byte length of the CMT-4 key commitment derived from `HKDF-SHA512` (`256` bits).
pub const RECOVERY_KEY_COMMITMENT_BYTES: usize = 32;

/// Byte length of the `AES-256-GCM` authentication tag (`128` bits).
pub const RECOVERY_TAG_BYTES: usize = 16;

/// Byte length of the pre-rotated recovery signing key seed (`256` bits).
pub const RECOVERY_SEED_BYTES: usize = 32;

/// Byte length of the Tier 2 independent printable/QR secret key (`256` bits).
pub const RECOVERY_SECRET_KEY_BYTES: usize = 32;

/// Byte length of the `AES-256-GCM` ciphertext (`34`-byte inner payload + `16`-byte GCM tag).
pub const RECOVERY_CIPHERTEXT_BYTES: usize = 50;

/// Maximum accepted untrusted binary wire length for a [`RecoveryKit`].
pub const MAX_RECOVERY_KIT_WIRE_BYTES: usize = 1_024;

/// Maximum accepted raw UTF-8 byte length for a Bech32m card or secret key input string.
pub const MAX_CARD_INPUT_BYTES: usize = 256;

/// Minimum accepted UTF-8 byte length for a [`RecoveryPassphrase`].
pub const MIN_RECOVERY_PASSPHRASE_BYTES: usize = 8;

/// Maximum accepted UTF-8 byte length for a [`RecoveryPassphrase`].
pub const MAX_RECOVERY_PASSPHRASE_BYTES: usize = 1_024;

/// Minimum allowed Argon2id memory parameter in KiB (`19 MiB` OWASP interactive floor).
pub const MIN_ARGON2_MEMORY_KIB: u32 = 19_456;

/// Maximum allowed Argon2id memory parameter in KiB (`256 MiB` mobile/WASM memory cap).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 262_144;

/// Minimum allowed Argon2id time cost (`2` iterations).
pub const MIN_ARGON2_ITERATIONS: u32 = 2;

/// Maximum allowed Argon2id time cost (`16` iterations).
pub const MAX_ARGON2_ITERATIONS: u32 = 16;

/// Minimum allowed Argon2id lane parallelism (`1`).
pub const MIN_ARGON2_PARALLELISM: u32 = 1;

/// Maximum allowed Argon2id lane parallelism (`8`).
pub const MAX_ARGON2_PARALLELISM: u32 = 8;

/// Combined Argon2id work-factor ceiling (`memory_kib * iterations <= 1 GiB`-pass)
/// preventing single-threaded mobile/WASM CPU stalls on untrusted kits.
pub const MAX_ARGON2_WORK_FACTOR_KIB_ITERS: u64 = 1_048_576;

/// Default RFC 9106 §4 Argon2id memory parameter (`64 MiB`).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536;

/// Default RFC 9106 §4 Argon2id iteration count (`3`).
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;

/// Default RFC 9106 §4 Argon2id parallelism (`4` lanes).
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

const RECOVERY_KIT_MAGIC: [u8; 4] = *b"SRK1";
const RECOVERY_PLAINTEXT_BYTES: usize = 34;
const RECOVERY_SECRET_KEY_PAYLOAD_BYTES: usize = 33;
const RECOVERY_HKDF_OKM_BYTES: usize = 64;
const ARGON2_OUTPUT_BYTES: usize = 32;
const MIN_SECRET_KEY_DISTINCT_BYTES: u32 = 8;
const MAX_GENERATION_ATTEMPTS: u32 = 256;

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
const _: () = assert_zeroize_on_drop::<Aes256Gcm>();
const _: () = assert_zeroize_on_drop::<Sha512>();
const _: () = assert_zeroize_on_drop::<SoftwareKeyPair>();
const _: () = assert_zeroize_on_drop::<RecoveryPassphrase>();
const _: () = assert_zeroize_on_drop::<RecoverySecretKey>();
const _: () = assert_zeroize_on_drop::<RecoveryCard>();
const _: () = assert_zeroize_on_drop::<OpenedRecoveryKit>();

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::convert::Infallible;

    use aes_gcm::KeyInit;
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::aead::inout::InOutBuf;
    use argon2::{Algorithm, Argon2, Block, Params, Version};
    use hkdf::InvalidLength;
    use hpke::rand_core::{TryCryptoRng, TryRng};
    use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};

    use super::bech32m_text::{
        CARD_CANONICAL_LEN, CARD_GROUPED_LEN, SECRET_KEY_CANONICAL_LEN, SECRET_KEY_GROUPED_LEN,
    };
    use super::kit_cipher::{
        AEAD_AAD_DOMAIN, build_aead_aad, decrypt_recovery_payload, derive_recovery_keys,
        encrypt_recovery_payload,
    };
    use super::*;
    use crate::error::RecoveryError;
    use crate::identifiers::ControllerAid;
    use crate::key_algorithm::KeyAlgorithm;
    use crate::secret_seed::SecretSeed;
    use crate::software_custody::SoftwareCustody;
    use crate::{InceptionConfig, incept};

    struct DeterministicRng {
        state: [u8; 32],
        counter: u64,
    }

    impl DeterministicRng {
        fn new(seed: &[u8]) -> Self {
            Self {
                state: *blake3::hash(seed).as_bytes(),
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

    struct ConstantRng(u8);

    impl TryRng for ConstantRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_le_bytes([self.0; 4]))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_le_bytes([self.0; 8]))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(self.0);
            Ok(())
        }
    }

    impl TryCryptoRng for ConstantRng {}

    fn sample_transferable_aid(tag: &[u8]) -> Result<ControllerAid, Box<dyn core::error::Error>> {
        let mut raw = *blake3::hash(tag).as_bytes();
        let seed = SecretSeed::from_bytes(&mut raw)?;
        let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed)?;
        let cfg = InceptionConfig::from_custody(&custody)?;
        let incepted = incept(&custody, &cfg)?;
        Ok(incepted.aid)
    }

    fn make_passphrase(text: &str) -> Result<RecoveryPassphrase, RecoveryError> {
        let mut buf = text.as_bytes().to_vec();
        RecoveryPassphrase::from_utf8_bytes(&mut buf)
    }

    impl Argon2Params {
        const fn fast_test() -> Self {
            Self {
                memory_kib: 8,
                iterations: 1,
                parallelism: 1,
            }
        }
    }

    /// End-to-end Miri-safe smoke test exercising Argon2id (`Zeroizing<Vec<Block>>`),
    /// HKDF-SHA512, CMT-4 key commitment, AES-256-GCM, `SecretBox`, and `ZeroizeOnDrop`.
    #[test]
    fn miri_end_to_end_recovery_kit_smoke() -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"miri-recovery-smoke");
        let aid = sample_transferable_aid(b"miri-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("correct-horse-battery-staple")?;

        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;
        let opened = open_recovery_kit(&kit, &aid, &passphrase, &secret_key)?;
        assert_eq!(opened.aid(), &aid);
        assert_eq!(opened.key_algorithm(), KeyAlgorithm::Ed25519);
        assert_eq!(
            opened.pre_rotation_commitment(),
            card.pre_rotation_commitment()
        );
        assert_eq!(
            opened.export_seed().expose_secret(),
            card.export_seed().expose_secret()
        );

        let wrong_pass = make_passphrase("wrong-horse-battery-staple")?;
        assert!(matches!(
            open_recovery_kit(&kit, &aid, &wrong_pass, &secret_key),
            Err(RecoveryError::DecryptionFailed)
        ));
        let wrong_sk = RecoverySecretKey::generate(&mut rng)?;
        assert!(matches!(
            open_recovery_kit(&kit, &aid, &passphrase, &wrong_sk),
            Err(RecoveryError::DecryptionFailed)
        ));

        let debug_opened = format!("{opened:?}");
        assert!(debug_opened.contains("OpenedRecoveryKit"));
        assert!(debug_opened.contains(&opened.pre_rotation_commitment().to_qb64()));
        assert!(!debug_opened.contains(&opened.verifying_key().to_qb64()));
        assert!(format!("{passphrase:?}").contains("REDACTED"));
        assert!(format!("{secret_key:?}").contains("REDACTED"));
        Ok(())
    }

    /// Miri-safe smoke test exercising Bech32m streaming encode/decode, grouped card
    /// round-trips, exact single-character error location, and `Debug` redaction.
    #[test]
    fn miri_bech32m_card_smoke() -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"miri-bech32m-smoke");
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;

        let card_str = card.to_bech32m();
        assert_eq!(
            (card_str.len(), card_str.capacity()),
            (CARD_CANONICAL_LEN, CARD_CANONICAL_LEN)
        );
        let decoded_card = RecoveryCard::from_bech32m(&card_str)?;
        assert_eq!(
            decoded_card.pre_rotation_commitment(),
            card.pre_rotation_commitment()
        );

        let grouped = card.to_printable_groups();
        assert_eq!(
            (grouped.len(), grouped.capacity()),
            (CARD_GROUPED_LEN, CARD_GROUPED_LEN)
        );
        assert_eq!(
            RecoveryCard::from_bech32m(&grouped)?.pre_rotation_commitment(),
            card.pre_rotation_commitment()
        );

        let mut chars: Vec<char> = grouped.chars().collect();
        let typo_idx = 11;
        chars[typo_idx] = if chars[typo_idx] == 'Q' { 'P' } else { 'Q' };
        let mutated: String = chars.into_iter().collect();
        assert!(matches!(
            RecoveryCard::from_bech32m(&mutated),
            Err(RecoveryError::InvalidCardChecksum {
                suspected_position: Some(pos)
            }) if pos == typo_idx
        ));

        let debug_card = format!("{card:?}");
        assert!(debug_card.contains("RecoveryCard"));
        assert!(debug_card.contains(&card.pre_rotation_commitment().to_qb64()));
        assert!(!debug_card.contains(&card.verifying_key().to_qb64()));
        Ok(())
    }

    /// Miri-safe smoke test for `RecoverySecretKey` Bech32m encoding, zero-reallocation
    /// capacities, and round-trip equality.
    #[test]
    fn miri_bech32m_secret_key_smoke() -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"miri-bech32m-sk-smoke");
        let secret_key = RecoverySecretKey::generate(&mut rng)?;

        let sk_str = secret_key.to_bech32m();
        assert_eq!(
            (sk_str.len(), sk_str.capacity()),
            (SECRET_KEY_CANONICAL_LEN, SECRET_KEY_CANONICAL_LEN)
        );
        let sk_grouped = secret_key.to_printable_groups();
        assert_eq!(
            (sk_grouped.len(), sk_grouped.capacity()),
            (SECRET_KEY_GROUPED_LEN, SECRET_KEY_GROUPED_LEN)
        );
        assert_eq!(RecoverySecretKey::from_bech32m(&sk_str)?, secret_key);
        assert_eq!(RecoverySecretKey::from_bech32m(&sk_grouped)?, secret_key);
        Ok(())
    }

    /// Pinned regression vector from R3 Design Council (`B1` / `A1`): previously panicked
    /// inside `bech32 0.12.0::Corrector::bch_errors()` with `unreachable!()`.
    #[test]
    fn pinned_bech32m_bch_crash_vector_fails_closed_without_panicking() {
        let crash_poc = "selorec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqg0p2ra";
        assert_eq!(crash_poc.len(), 69);
        assert!(matches!(
            RecoveryCard::from_bech32m(crash_poc),
            Err(RecoveryError::InvalidCardChecksum { .. })
        ));
    }

    /// White-box test proving the CMT-4 pre-AEAD `key_commitment` guard rejects a kit whose
    /// `key_commitment` was modified AND re-authenticated with a valid AEAD tag over the
    /// modified AAD (R3 Design Council note A9).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_cmt4_key_commitment_guard_rejects_resealed_commitment()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"whitebox-cmt4");
        let aid = sample_transferable_aid(b"whitebox-cmt4-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("whitebox-cmt4-passphrase")?;

        let mut kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;
        let derived = {
            let header = kit.header();
            derive_recovery_keys(&header, &passphrase, &secret_key)?
        };
        kit.key_commitment[0] ^= 0x01;
        let forged_aad = build_aead_aad(&kit.header(), &kit.key_commitment);
        kit.ciphertext = encrypt_recovery_payload(
            &derived.kek,
            &kit.nonce,
            &forged_aad,
            card.key_algorithm(),
            card.seed(),
        )?;

        assert!(matches!(
            open_recovery_kit(&kit, &aid, &passphrase, &secret_key),
            Err(RecoveryError::DecryptionFailed)
        ));
        Ok(())
    }

    /// White-box test proving `verify_decrypted_recovery_card` rejects a validly encrypted
    /// kit whose decrypted seed does not open the header's `pre_rotation_commitment` (R3 A9).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_open_rejects_seed_not_matching_header_pre_rotation_commitment()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"whitebox-commit-mismatch");
        let aid = sample_transferable_aid(b"whitebox-commit-aid")?;
        let card_a = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let card_b = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("whitebox-commit-passphrase")?;

        let mut kit = seal_recovery_kit(
            aid.clone(),
            &card_a,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;
        let header = kit.header();
        let derived = derive_recovery_keys(&header, &passphrase, &secret_key)?;
        let aad = build_aead_aad(&header, &derived.key_commitment);
        // Encrypt card_b's seed under card_a's authenticated header/KEK/AAD.
        kit.ciphertext = encrypt_recovery_payload(
            &derived.kek,
            &kit.nonce,
            &aad,
            card_b.key_algorithm(),
            card_b.seed(),
        )?;

        assert!(matches!(
            open_recovery_kit(&kit, &aid, &passphrase, &secret_key),
            Err(RecoveryError::DecryptionFailed)
        ));
        Ok(())
    }

    /// White-box test proving `build_aead_aad` binds the full header into the AEAD tag and
    /// `to_argon2_params` propagates cost parameters rather than falling back to defaults.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_aead_aad_and_argon2_params_propagation() -> Result<(), Box<dyn core::error::Error>>
    {
        let mut rng = DeterministicRng::new(b"whitebox-aad-inner");
        let aid = sample_transferable_aid(b"whitebox-aad-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("whitebox-aad-passphrase")?;

        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;
        let derived = derive_recovery_keys(&kit.header(), &passphrase, &secret_key)?;
        let aad = build_aead_aad(&kit.header(), kit.key_commitment());
        assert!(aad.starts_with(AEAD_AAD_DOMAIN));
        assert!(aad.len() > AEAD_AAD_DOMAIN.len() + 64);

        for bad_aad in [b"".as_slice(), b"\x00".as_slice(), b"\x01".as_slice()] {
            let mut forged = kit.clone();
            forged.ciphertext = encrypt_recovery_payload(
                &derived.kek,
                &kit.nonce,
                bad_aad,
                card.key_algorithm(),
                card.seed(),
            )?;
            assert!(matches!(
                open_recovery_kit(&forged, &aid, &passphrase, &secret_key),
                Err(RecoveryError::DecryptionFailed)
            ));
        }

        let p_fast = Argon2Params::fast_test().to_argon2_params()?;
        assert_eq!(
            (p_fast.m_cost(), p_fast.t_cost(), p_fast.p_cost()),
            (8, 1, 1)
        );
        let p_std = Argon2Params::standard().to_argon2_params()?;
        assert_eq!(
            (p_std.m_cost(), p_std.t_cost(), p_std.p_cost()),
            (65_536, 3, 4)
        );
        Ok(())
    }

    /// White-box test proving inner version and algorithm tags are each independently enforced.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_inner_version_and_algorithm_tags_validated_independently()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"whitebox-inner-tags");
        let aid = sample_transferable_aid(b"whitebox-inner-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("whitebox-inner-passphrase")?;

        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;
        let derived = derive_recovery_keys(&kit.header(), &passphrase, &secret_key)?;
        let aad = build_aead_aad(&kit.header(), kit.key_commitment());

        for (bad_ver, bad_alg) in [(0x02u8, 0x01u8), (0x01u8, 0x02u8)] {
            let cipher = Aes256Gcm::new(derived.kek.expose_secret().into());
            let mut raw = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
            raw.expose_secret_mut()[0] = bad_ver;
            raw.expose_secret_mut()[1] = bad_alg;
            raw.expose_secret_mut()[2..].copy_from_slice(card.seed().expose());
            let Ok(tag) = cipher.encrypt_inout_detached(
                (&kit.nonce).into(),
                &aad,
                InOutBuf::from(raw.expose_secret_mut().as_mut_slice()),
            ) else {
                return Err("aead encrypt failed".into());
            };
            let mut forged = kit.clone();
            forged.ciphertext[..RECOVERY_PLAINTEXT_BYTES].copy_from_slice(raw.expose_secret());
            forged.ciphertext[RECOVERY_PLAINTEXT_BYTES..].copy_from_slice(tag.as_slice());
            assert!(matches!(
                open_recovery_kit(&forged, &aid, &passphrase, &secret_key),
                Err(RecoveryError::DecryptionFailed)
            ));
        }
        Ok(())
    }

    struct SecondCallZeroRng {
        calls: u8,
    }

    impl TryRng for SecondCallZeroRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            if self.calls == 0 {
                dst.fill(0x5A);
                self.calls = 1;
            } else {
                dst.fill(0x00);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for SecondCallZeroRng {}

    /// Independent primitive KAT verifying `derive_recovery_keys` + `seal_recovery_kit`
    /// directly against raw `Argon2id` + `HKDF-SHA512` + `AES-256-GCM` over the normative
    /// Design Revision 2 §2.2 transcripts for both `Ed25519` and `Secp256r1`.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_independent_primitive_kat_matches_normative_spec()
    -> Result<(), Box<dyn core::error::Error>> {
        for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::Secp256r1] {
            let mut rng = DeterministicRng::new(b"independent-primitive-kat");
            let aid = sample_transferable_aid(b"kat-aid")?;
            let card = RecoveryCard::generate(alg, &mut rng)?;
            let secret_key = RecoverySecretKey::generate(&mut rng)?;
            let passphrase = make_passphrase("independent-kat-passphrase")?;
            let params = Argon2Params::fast_test();
            let kit = seal_recovery_kit(aid, &card, &passphrase, &secret_key, params, &mut rng)?;

            let a2 = Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                Params::new(8, 1, 1, Some(32)).map_err(|e| format!("a2: {e}"))?,
            );
            let mut blocks = vec![Block::default(); 8];
            let mut a2_out = [0u8; 32];
            a2.hash_password_into_with_memory(
                passphrase.expose(),
                kit.salt(),
                &mut a2_out,
                &mut blocks,
            )
            .map_err(|e| format!("a2 hash: {e}"))?;

            let mut ikm = Vec::with_capacity(64);
            ikm.extend_from_slice(&a2_out);
            ikm.extend_from_slice(secret_key.expose());
            let (_, hkdf) = hkdf::Hkdf::<Sha512>::extract(Some(kit.salt()), &ikm);

            let aid_qb64 = kit.aid().to_qb64();
            let commit_qb64 = kit.pre_rotation_commitment().to_qb64();
            let mut info = Vec::new();
            info.extend_from_slice(b"selo.recovery-kit.kek.v1\0");
            info.push(0x01);
            info.push(alg.domain_tag());
            info.extend_from_slice(&8u32.to_be_bytes());
            info.extend_from_slice(&1u32.to_be_bytes());
            info.extend_from_slice(&1u32.to_be_bytes());
            info.extend_from_slice(&u16::try_from(aid_qb64.len())?.to_be_bytes());
            info.extend_from_slice(aid_qb64.as_bytes());
            info.extend_from_slice(&u16::try_from(commit_qb64.len())?.to_be_bytes());
            info.extend_from_slice(commit_qb64.as_bytes());

            let mut okm = [0u8; 64];
            hkdf.expand(&info, &mut okm)
                .map_err(|InvalidLength| "hkdf expand failed")?;
            assert_eq!(kit.key_commitment(), &okm[32..64]);

            let mut aad = Vec::new();
            aad.extend_from_slice(b"selo.recovery-kit.aad.v1\0");
            aad.push(0x01);
            aad.push(alg.domain_tag());
            aad.extend_from_slice(&8u32.to_be_bytes());
            aad.extend_from_slice(&1u32.to_be_bytes());
            aad.extend_from_slice(&1u32.to_be_bytes());
            aad.extend_from_slice(kit.salt());
            aad.extend_from_slice(kit.nonce());
            aad.extend_from_slice(&okm[32..64]);
            aad.extend_from_slice(&u16::try_from(aid_qb64.len())?.to_be_bytes());
            aad.extend_from_slice(aid_qb64.as_bytes());
            aad.extend_from_slice(&u16::try_from(commit_qb64.len())?.to_be_bytes());
            aad.extend_from_slice(commit_qb64.as_bytes());

            let mut pt = [0u8; 34];
            pt[0] = 0x01;
            pt[1] = alg.domain_tag();
            pt[2..].copy_from_slice(card.seed().expose());
            let mut key = [0u8; 32];
            key.copy_from_slice(&okm[..32]);
            let cipher = Aes256Gcm::new((&key).into());
            let Ok(tag) = cipher.encrypt_inout_detached(
                kit.nonce().into(),
                &aad,
                InOutBuf::from(&mut pt[..]),
            ) else {
                return Err("aead failed".into());
            };
            let mut expected_ct = [0u8; 50];
            expected_ct[..34].copy_from_slice(&pt);
            expected_ct[34..].copy_from_slice(tag.as_slice());
            assert_eq!(kit.ciphertext(), &expected_ct);
        }
        Ok(())
    }

    /// White-box test proving `build_aead_aad` binds every single one of the 10 header fields
    /// independently into the AEAD authentication tag.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn whitebox_aead_aad_binds_every_header_field_independently()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"whitebox-aad-10fields");
        let aid = sample_transferable_aid(b"whitebox-aad-10-aid")?;
        let other_aid = sample_transferable_aid(b"whitebox-aad-10-other-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let other_card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("whitebox-aad-10-passphrase")?;
        let kit = seal_recovery_kit(
            aid,
            &card,
            &passphrase,
            &secret_key,
            Argon2Params {
                memory_kib: 16,
                iterations: 1,
                parallelism: 1,
            },
            &mut rng,
        )?;
        let derived = derive_recovery_keys(&kit.header(), &passphrase, &secret_key)?;
        let base_aad = build_aead_aad(&kit.header(), kit.key_commitment());

        let mut variants: Vec<RecoveryKit> = vec![kit.clone(); 10];
        variants[0].version = 0x02;
        variants[1].key_algorithm = KeyAlgorithm::Secp256r1;
        variants[2].argon2_params.memory_kib = 32;
        variants[3].argon2_params.iterations = 2;
        variants[4].argon2_params.parallelism = 2;
        variants[5].salt[0] ^= 0x01;
        variants[6].nonce[0] ^= 0x01;
        variants[7].key_commitment[0] ^= 0x01;
        variants[8].aid = other_aid;
        variants[9].pre_rotation_commitment = other_card.pre_rotation_commitment().clone();

        for (field_idx, mutated) in variants.iter().enumerate() {
            let perturbed_aad = build_aead_aad(&mutated.header(), mutated.key_commitment());
            assert_ne!(
                perturbed_aad, base_aad,
                "field {field_idx} must change build_aead_aad"
            );
            let forged_ct = encrypt_recovery_payload(
                &derived.kek,
                &kit.nonce,
                &perturbed_aad,
                card.key_algorithm(),
                card.seed(),
            )?;
            let dec = decrypt_recovery_payload(&derived.kek, &kit.nonce, &base_aad, &forged_ct);
            assert!(
                matches!(dec, Err(RecoveryError::DecryptionFailed)),
                "field {field_idx} AAD mismatch must reject AEAD decryption"
            );
        }
        Ok(())
    }

    /// Fast header-field tamper sweep across salt, nonce, `key_commitment`, algorithm,
    /// `aid` swap, `pre_rotation_commitment` swap, and isolated `Argon2Params` flips.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn header_field_flips_in_recovery_kit_fail_closed() -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"header-tamper");
        let aid = sample_transferable_aid(b"header-tamper-aid")?;
        let other_aid = sample_transferable_aid(b"header-tamper-other-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let other_card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("header-tamper-passphrase")?;
        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params {
                memory_kib: 16,
                iterations: 1,
                parallelism: 1,
            },
            &mut rng,
        )?;

        let mut salt_flipped = kit.clone();
        salt_flipped.salt[15] ^= 0x80;
        let mut nonce_flipped = kit.clone();
        nonce_flipped.nonce[6] ^= 0x01;
        let mut commit_flipped = kit.clone();
        commit_flipped.key_commitment[31] ^= 0x40;
        let mut alg_flipped = kit.clone();
        alg_flipped.key_algorithm = KeyAlgorithm::Secp256r1;
        let mut mem_flipped = kit.clone();
        mem_flipped.argon2_params.memory_kib = 32;
        let mut iter_flipped = kit.clone();
        iter_flipped.argon2_params.iterations = 2;
        let mut par_flipped = kit.clone();
        par_flipped.argon2_params.parallelism = 2;
        let mut pre_rot_flipped = kit.clone();
        pre_rot_flipped.pre_rotation_commitment = other_card.pre_rotation_commitment().clone();

        for tampered in [
            salt_flipped,
            nonce_flipped,
            commit_flipped,
            alg_flipped,
            mem_flipped,
            iter_flipped,
            par_flipped,
            pre_rot_flipped,
        ] {
            let res = open_recovery_kit(&tampered, &aid, &passphrase, &secret_key);
            assert!(matches!(res, Err(RecoveryError::DecryptionFailed)));
        }

        // Swapping kit.aid AND passing the swapped aid as expected_aid bypasses the pre-KDF
        // AidMismatch check and must still fail authentication cryptographically.
        let mut aid_swapped = kit;
        aid_swapped.aid = other_aid.clone();
        let swapped_res = open_recovery_kit(&aid_swapped, &other_aid, &passphrase, &secret_key);
        assert!(matches!(swapped_res, Err(RecoveryError::DecryptionFailed)));
        Ok(())
    }

    /// Proves all-zero `salt` and all-zero `nonce` fail immediately pre-KDF even under
    /// 64 MiB `Argon2Params::standard()` without executing Argon2id.
    #[test]
    fn seal_rejects_zero_salt_and_zero_nonce_before_kdf() -> Result<(), Box<dyn core::error::Error>>
    {
        let mut rng = DeterministicRng::new(b"pre-kdf-zero-rng");
        let aid = sample_transferable_aid(b"pre-kdf-zero-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("pre-kdf-zero-passphrase")?;

        let mut zero_salt_rng = ConstantRng(0);
        let res_salt = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::standard(),
            &mut zero_salt_rng,
        );
        assert!(matches!(res_salt, Err(RecoveryError::InvalidSaltOrNonce)));

        let mut zero_nonce_rng = SecondCallZeroRng { calls: 0 };
        let res_nonce = seal_recovery_kit(
            aid,
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::standard(),
            &mut zero_nonce_rng,
        );
        assert!(matches!(res_nonce, Err(RecoveryError::InvalidSaltOrNonce)));
        Ok(())
    }

    /// Fast per-byte tamper sweep across all 50 ciphertext+tag bytes of a sealed `RecoveryKit`.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn every_ciphertext_byte_flip_in_recovery_kit_fails_closed()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut rng = DeterministicRng::new(b"ct-byte-tamper");
        let aid = sample_transferable_aid(b"ct-byte-tamper-aid")?;
        let card = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut rng)?;
        let secret_key = RecoverySecretKey::generate(&mut rng)?;
        let passphrase = make_passphrase("ct-byte-tamper-passphrase")?;
        let kit = seal_recovery_kit(
            aid.clone(),
            &card,
            &passphrase,
            &secret_key,
            Argon2Params::fast_test(),
            &mut rng,
        )?;

        for byte_idx in 0..RECOVERY_CIPHERTEXT_BYTES {
            let mut ct_flipped = kit.clone();
            ct_flipped.ciphertext[byte_idx] ^= 0x01;
            let res = open_recovery_kit(&ct_flipped, &aid, &passphrase, &secret_key);
            assert!(
                matches!(res, Err(RecoveryError::DecryptionFailed)),
                "ciphertext flip at byte {byte_idx} must fail decryption"
            );
        }
        Ok(())
    }

    #[test]
    fn broken_rng_fails_closed_for_key_and_card_generation() {
        let mut zero_rng = ConstantRng(0);
        let sk_res = RecoverySecretKey::generate(&mut zero_rng);
        assert!(matches!(sk_res, Err(RecoveryError::RandomGenerationFailed)));
        let ed_res = RecoveryCard::generate(KeyAlgorithm::Ed25519, &mut zero_rng);
        assert!(matches!(ed_res, Err(RecoveryError::RandomGenerationFailed)));
        let mut ff_rng = ConstantRng(0xFF);
        let p256_res = RecoveryCard::generate(KeyAlgorithm::Secp256r1, &mut ff_rng);
        assert!(matches!(
            p256_res,
            Err(RecoveryError::RandomGenerationFailed)
        ));
    }
}
