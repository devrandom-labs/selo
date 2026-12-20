//! Tier 2 2-Secret Encrypted Recovery Kit (`Argon2id` + `HKDF-SHA512` + CMT-4 `AES-256-GCM`,
//! RFC 9106 / RFC 5869) and Tier 1 Opt-In Offline Checksummed Recovery Card (BIP-350 `Bech32m`,
//! minimum distance `d = 5` catching up to 4 typos with panic-free exact single-character error
//! location) (`docs/high-level-design.md` §4.3).
//!
//! Protects the 256-bit pre-rotated next-key seed committed in a Root AID's `BLAKE3-512` (`0D`)
//! `n` digest without ever encrypting with a bare user password. Every `selo-core`-owned secret
//! buffer is heap-allocated inside [`SecretBox`] or [`Zeroizing`] with [`ZeroizeOnDrop`] hygiene
//! and redacted `Debug` output (note: upstream `argon2 0.5.3`, `hmac 0.13.0`, and `hkdf 0.13.0`
//! retain transient stack working blocks internally while `argon2/zeroize`, `hmac/zeroize`, and
//! `sha2/zeroize` zeroize inner hash cores, block buffers, and the Argon2 memory matrix).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use bech32::primitives::checksum::{Checksum, Engine};
use bech32::{Bech32, Bech32m, ByteIterExt, Fe32, Fe32IterExt, Hrp};
use cesr::core::matter::code::DigestCode;
use hkdf::{HkdfExtract, InvalidLength};
use hpke::rand_core::CryptoRng;
use keri_events::{Digest, Identifier, VerifyingKey};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use selo_verify::VerifiedKel;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::Sha512;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::custody::{KeyAlgorithm, KeyTransferability, SecretSeed, SoftwareKeyPair};
use crate::error::RecoveryError;
use crate::{
    CommitmentMatch, parse_blake3_512_digest_qb64, parse_identifier_qb64,
    verify_pre_rotation_commitment,
};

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

const CARD_DATA_FE_LEN: usize = 55;
const CARD_CHECKSUM_FE_LEN: usize = 6;
const CARD_TOTAL_FE_LEN: usize = CARD_DATA_FE_LEN + CARD_CHECKSUM_FE_LEN;
const CARD_CANONICAL_LEN: usize = RECOVERY_CARD_HRP.len() + 1 + CARD_TOTAL_FE_LEN;
const CARD_GROUPED_LEN: usize =
    CARD_CANONICAL_LEN + CARD_TOTAL_FE_LEN.div_ceil(PRINTABLE_GROUP_LEN);
const CARD_TRAILING_PAD_MASK: u8 = 0b0000_0111;

const SECRET_KEY_DATA_FE_LEN: usize = 53;
const SECRET_KEY_TOTAL_FE_LEN: usize = SECRET_KEY_DATA_FE_LEN + CARD_CHECKSUM_FE_LEN;
const SECRET_KEY_CANONICAL_LEN: usize = RECOVERY_SECRET_KEY_HRP.len() + 1 + SECRET_KEY_TOTAL_FE_LEN;
const SECRET_KEY_GROUPED_LEN: usize =
    SECRET_KEY_CANONICAL_LEN + SECRET_KEY_TOTAL_FE_LEN.div_ceil(PRINTABLE_GROUP_LEN);
const SECRET_KEY_TRAILING_PAD_MASK: u8 = 0b0000_0001;

const PRINTABLE_GROUP_LEN: usize = 4;

const HKDF_INFO_DOMAIN: &[u8] = b"selo.recovery-kit.kek.v1\0";
const AEAD_AAD_DOMAIN: &[u8] = b"selo.recovery-kit.aad.v1\0";

const CARD_HRP: Hrp = Hrp::parse_unchecked(RECOVERY_CARD_HRP);
const SECRET_KEY_HRP: Hrp = Hrp::parse_unchecked(RECOVERY_SECRET_KEY_HRP);

const ALL_FE32: [Fe32; 32] = [
    Fe32::Q,
    Fe32::P,
    Fe32::Z,
    Fe32::R,
    Fe32::Y,
    Fe32::_9,
    Fe32::X,
    Fe32::_8,
    Fe32::G,
    Fe32::F,
    Fe32::_2,
    Fe32::T,
    Fe32::V,
    Fe32::D,
    Fe32::W,
    Fe32::_0,
    Fe32::S,
    Fe32::_3,
    Fe32::J,
    Fe32::N,
    Fe32::_5,
    Fe32::_4,
    Fe32::K,
    Fe32::H,
    Fe32::C,
    Fe32::E,
    Fe32::_6,
    Fe32::M,
    Fe32::U,
    Fe32::A,
    Fe32::_7,
    Fe32::L,
];

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
const _: () = assert_zeroize_on_drop::<Aes256Gcm>();
const _: () = assert_zeroize_on_drop::<Sha512>();
const _: () = assert_zeroize_on_drop::<SoftwareKeyPair>();
const _: () = assert_zeroize_on_drop::<RecoveryPassphrase>();
const _: () = assert_zeroize_on_drop::<RecoverySecretKey>();
const _: () = assert_zeroize_on_drop::<RecoveryCard>();
const _: () = assert_zeroize_on_drop::<OpenedRecoveryKit>();

/// Validated RFC 9106 Argon2id cost parameters with strict minimum security floors
/// and mobile/WASM denial-of-service ceilings.
///
/// Deserialization fails closed through [`Argon2Params::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Argon2Params {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Argon2ParamsWire {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl<'de> Deserialize<'de> for Argon2Params {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = Argon2ParamsWire::deserialize(deserializer)?;
        Self::new(wire.memory_kib, wire.iterations, wire.parallelism).map_err(de::Error::custom)
    }
}

impl Argon2Params {
    /// RFC 9106 §4 second recommended Argon2id profile (`64 MiB`, `t = 3`, `p = 4`).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }

    /// OWASP interactive floor for memory-constrained mobile or WASM environments
    /// (`19 MiB`, `t = 2`, `p = 1`).
    #[must_use]
    pub const fn constrained() -> Self {
        Self {
            memory_kib: MIN_ARGON2_MEMORY_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: MIN_ARGON2_PARALLELISM,
        }
    }

    /// Construct validated Argon2id parameters enforcing RFC 9106 / OWASP floors,
    /// mobile/WASM ceilings, and combined work-factor limits.
    ///
    /// # Errors
    /// Returns [`RecoveryError::InvalidArgon2Params`] if any parameter or combined
    /// work factor falls outside safe bounds.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, RecoveryError> {
        let mem_ok = (MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&memory_kib);
        let iter_ok = (MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&iterations);
        let par_ok = (MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&parallelism);
        let lanes_ok = memory_kib >= parallelism.saturating_mul(8);
        let work_ok = u64::from(memory_kib).saturating_mul(u64::from(iterations))
            <= MAX_ARGON2_WORK_FACTOR_KIB_ITERS;

        if !mem_ok || !iter_ok || !par_ok || !lanes_ok || !work_ok {
            return Err(RecoveryError::InvalidArgon2Params);
        }

        let candidate = Self {
            memory_kib,
            iterations,
            parallelism,
        };
        let _ = candidate.to_argon2_params()?;
        Ok(candidate)
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Time cost (number of Argon2id passes).
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Degree of lane parallelism.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }

    fn to_argon2_params(self) -> Result<Params, RecoveryError> {
        Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(ARGON2_OUTPUT_BYTES),
        )
        .map_err(|reason| RecoveryError::Argon2 { reason })
    }

    #[cfg(test)]
    const fn fast_test() -> Self {
        Self {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Validated non-empty, non-whitespace UTF-8 recovery passphrase stored in a single exact-sized
/// heap [`SecretBox<[u8]>`] with [`ZeroizeOnDrop`] hygiene and redacted `Debug`.
///
/// Cross-platform UI/FFI/WASM callers should apply Unicode NFC normalization consistently
/// before sealing and opening so macOS/iOS NFD and Web/Android/Linux NFC inputs match.
pub struct RecoveryPassphrase {
    inner: SecretBox<[u8]>,
}

impl ZeroizeOnDrop for RecoveryPassphrase {}

impl fmt::Debug for RecoveryPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPassphrase([REDACTED])")
    }
}

impl RecoveryPassphrase {
    /// Validate `bytes` as a recovery passphrase, copy directly onto the heap inside a
    /// [`SecretBox<[u8]>`], and unconditionally zeroize `bytes` on both `Ok` and `Err`.
    ///
    /// Enforces `8..=1_024` UTF-8 bytes and rejects invalid UTF-8 or whitespace-only inputs
    /// without silently trimming caller input.
    ///
    /// # Errors
    /// Returns [`RecoveryError::InvalidPassphraseLength`] or [`RecoveryError::InvalidPassphraseUtf8`].
    pub fn from_utf8_bytes(bytes: &mut [u8]) -> Result<Self, RecoveryError> {
        let validation = validate_passphrase_slice(bytes);
        if let Err(err) = validation {
            bytes.zeroize();
            return Err(err);
        }
        let mut boxed: Box<[u8]> = vec![0u8; bytes.len()].into_boxed_slice();
        boxed.copy_from_slice(bytes);
        bytes.zeroize();
        Ok(Self {
            inner: SecretBox::new(boxed),
        })
    }

    /// Validate an already heap-allocated [`SecretBox<[u8]>`] without copying bytes onto the stack.
    ///
    /// Enforces the exact same UTF-8, length (`8..=1_024` bytes), and non-whitespace rules as
    /// [`RecoveryPassphrase::from_utf8_bytes`].
    ///
    /// # Errors
    /// Returns [`RecoveryError::InvalidPassphraseLength`] or [`RecoveryError::InvalidPassphraseUtf8`].
    pub fn from_secret_bytes(bytes: SecretBox<[u8]>) -> Result<Self, RecoveryError> {
        if let Err(err) = validate_passphrase_slice(bytes.expose_secret()) {
            drop(bytes);
            return Err(err);
        }
        Ok(Self { inner: bytes })
    }

    fn expose(&self) -> &[u8] {
        self.inner.expose_secret()
    }
}

fn validate_passphrase_slice(bytes: &[u8]) -> Result<(), RecoveryError> {
    if bytes.len() < MIN_RECOVERY_PASSPHRASE_BYTES || bytes.len() > MAX_RECOVERY_PASSPHRASE_BYTES {
        return Err(RecoveryError::InvalidPassphraseLength);
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Err(RecoveryError::InvalidPassphraseUtf8);
    };
    if text.chars().all(char::is_whitespace) {
        return Err(RecoveryError::InvalidPassphraseUtf8);
    }
    Ok(())
}

/// Independent 256-bit printable/QR Secret Key for Tier 2 2-Secret Recovery Kits (HLD §4.3).
///
/// Stored exclusively on the heap inside [`SecretBox<[u8; 32]>`] with [`ZeroizeOnDrop`],
/// constant-time equality ([`ConstantTimeEq`]), redacted `Debug`, and BIP-350 `Bech32m`
/// encoding under the `"selokey"` HRP. Never stored alongside cloud [`RecoveryKit`] blobs.
pub struct RecoverySecretKey {
    inner: SecretBox<[u8; RECOVERY_SECRET_KEY_BYTES]>,
}

impl ZeroizeOnDrop for RecoverySecretKey {}

impl ConstantTimeEq for RecoverySecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner
            .expose_secret()
            .ct_eq(other.inner.expose_secret())
    }
}

impl PartialEq for RecoverySecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RecoverySecretKey {}

impl fmt::Debug for RecoverySecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoverySecretKey([REDACTED])")
    }
}

impl RecoverySecretKey {
    /// Generate a fresh high-entropy 256-bit [`RecoverySecretKey`] using bounded rejection
    /// sampling (`<= 256` attempts) directly into heap [`SecretBox`] storage.
    ///
    /// # Errors
    /// Returns [`RecoveryError::RandomGenerationFailed`] if `rng` repeatedly emits weak bytes.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self, RecoveryError> {
        for _ in 0..MAX_GENERATION_ATTEMPTS {
            let boxed = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SECRET_KEY_BYTES]| {
                rng.fill_bytes(dst);
            });
            if let Ok(key) = Self::from_secret_box(boxed) {
                return Ok(key);
            }
        }
        Err(RecoveryError::RandomGenerationFailed)
    }

    /// Validate `bytes` in constant time, copy directly into heap [`SecretBox`] storage,
    /// and unconditionally zeroize `bytes` on both `Ok` and `Err`.
    ///
    /// Rejects all-zero, all-equal, repeating/low-entropy (`< 8` distinct bytes), and
    /// monotonic ascending/descending byte patterns without secret-dependent branches.
    ///
    /// # Errors
    /// Returns [`RecoveryError::WeakSecretKey`] if entropy checks fail.
    pub fn from_bytes(bytes: &mut [u8; RECOVERY_SECRET_KEY_BYTES]) -> Result<Self, RecoveryError> {
        if is_weak_secret_key(bytes) {
            bytes.zeroize();
            return Err(RecoveryError::WeakSecretKey);
        }
        let boxed = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SECRET_KEY_BYTES]| {
            dst.copy_from_slice(bytes);
        });
        bytes.zeroize();
        Ok(Self { inner: boxed })
    }

    /// Validate an already heap-allocated [`SecretBox<[u8; 32]>`] in constant time.
    ///
    /// # Errors
    /// Returns [`RecoveryError::WeakSecretKey`] if entropy checks fail.
    pub fn from_secret_box(
        boxed: SecretBox<[u8; RECOVERY_SECRET_KEY_BYTES]>,
    ) -> Result<Self, RecoveryError> {
        if is_weak_secret_key(boxed.expose_secret()) {
            drop(boxed);
            return Err(RecoveryError::WeakSecretKey);
        }
        Ok(Self { inner: boxed })
    }

    /// Encode this secret key into canonical 67-character lowercase BIP-350 `Bech32m`
    /// (`selokey1...`) inside a [`Zeroizing<String>`] without staging secret bytes on the stack.
    #[must_use]
    pub fn to_bech32m(&self) -> Zeroizing<String> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_SECRET_KEY_PAYLOAD_BYTES]));
        let buf = payload.expose_secret_mut();
        buf[0] = RECOVERY_SECRET_KEY_VERSION_V1;
        buf[1..].copy_from_slice(self.inner.expose_secret());
        encode_bech32m_lower(
            SECRET_KEY_HRP,
            payload.expose_secret(),
            SECRET_KEY_CANONICAL_LEN,
        )
    }

    /// Encode this secret key into uppercase 4-character hyphen-grouped printable card text
    /// (`SELOKEY1-XXXX-...-XXXX-XXX`) inside a [`Zeroizing<String>`].
    #[must_use]
    pub fn to_printable_groups(&self) -> Zeroizing<String> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_SECRET_KEY_PAYLOAD_BYTES]));
        let buf = payload.expose_secret_mut();
        buf[0] = RECOVERY_SECRET_KEY_VERSION_V1;
        buf[1..].copy_from_slice(self.inner.expose_secret());
        encode_bech32m_grouped_upper(
            SECRET_KEY_HRP,
            payload.expose_secret(),
            SECRET_KEY_GROUPED_LEN,
        )
    }

    /// Decode and validate a canonical or grouped BIP-350 `Bech32m` `"selokey"` secret key.
    ///
    /// Never auto-corrects invalid checksums and never exposes secret characters in errors.
    ///
    /// # Errors
    /// Returns [`RecoveryError`] with exact 0-based Unicode scalar error position on invalid
    /// characters or uniquely locatable single-character substitution typos.
    pub fn from_bech32m(encoded: &str) -> Result<Self, RecoveryError> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_SECRET_KEY_PAYLOAD_BYTES]));
        decode_bech32m_payload(
            encoded,
            CardProfile {
                expected_hrp: SECRET_KEY_HRP,
                expected_hrp_str: RECOVERY_SECRET_KEY_HRP,
                data_fe_len: SECRET_KEY_DATA_FE_LEN,
                total_fe_len: SECRET_KEY_TOTAL_FE_LEN,
                trailing_pad_mask: SECRET_KEY_TRAILING_PAD_MASK,
            },
            payload.expose_secret_mut(),
        )?;
        let version = payload.expose_secret()[0];
        if version != RECOVERY_SECRET_KEY_VERSION_V1 {
            return Err(RecoveryError::UnsupportedVersion { version });
        }
        let key_box = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SECRET_KEY_BYTES]| {
            dst.copy_from_slice(&payload.expose_secret()[1..]);
        });
        drop(payload);
        Self::from_secret_box(key_box)
    }

    fn expose(&self) -> &[u8; RECOVERY_SECRET_KEY_BYTES] {
        self.inner.expose_secret()
    }
}

fn is_weak_secret_key(bytes: &[u8; RECOVERY_SECRET_KEY_BYTES]) -> bool {
    let mut distinct: u32 = 0;
    for (i, byte_i) in bytes.iter().enumerate() {
        let mut seen_before = Choice::from(0u8);
        for byte_j in &bytes[..i] {
            seen_before |= byte_i.ct_eq(byte_j);
        }
        distinct += u32::from((!seen_before).unwrap_u8());
    }

    let mut all_ascending = Choice::from(1u8);
    let mut all_descending = Choice::from(1u8);
    for pair in bytes.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        all_ascending &= curr.ct_eq(&prev.wrapping_add(1));
        all_descending &= curr.ct_eq(&prev.wrapping_sub(1));
    }

    distinct < MIN_SECRET_KEY_DISTINCT_BYTES
        || bool::from(all_ascending)
        || bool::from(all_descending)
}

/// Tier 1 opt-in offline recovery card holding a validated transferable pre-rotated keypair
/// and its `BLAKE3-512` (`0D`) pre-rotation commitment (HLD §4.3).
///
/// Redacts both private key material and the unexposed pre-rotated verifying key in `Debug`
/// output so logs never reveal the raw public key behind the `BLAKE3-512` `n` commitment.
pub struct RecoveryCard {
    keypair: SoftwareKeyPair,
    pre_rotation_commitment: Digest<'static>,
}

impl ZeroizeOnDrop for RecoveryCard {}

impl fmt::Debug for RecoveryCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCard")
            .field("key_algorithm", &self.keypair.algorithm())
            .field(
                "pre_rotation_commitment",
                &self.pre_rotation_commitment.to_qb64(),
            )
            .finish_non_exhaustive()
    }
}

impl RecoveryCard {
    /// Generate a fresh transferable pre-rotated [`RecoveryCard`] for `algorithm` using
    /// bounded rejection sampling (`<= 256` attempts) directly into heap [`SecretBox`] storage.
    ///
    /// # Errors
    /// Returns [`RecoveryError::RandomGenerationFailed`] if `rng` repeatedly emits invalid seeds,
    /// or [`RecoveryError::Custody`] on CESR/digest failure.
    pub fn generate<R: CryptoRng + ?Sized>(
        algorithm: KeyAlgorithm,
        rng: &mut R,
    ) -> Result<Self, RecoveryError> {
        for _ in 0..MAX_GENERATION_ATTEMPTS {
            let raw = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
                rng.fill_bytes(dst);
            });
            let Ok(seed) = SecretSeed::from_secret_box(raw) else {
                continue;
            };
            match SoftwareKeyPair::from_seed(algorithm, seed) {
                Ok(keypair) => return Self::from_keypair(keypair),
                Err(crate::CustodyError::InvalidP256Scalar) => {}
                Err(source) => return Err(RecoveryError::Custody { source }),
            }
        }
        Err(RecoveryError::RandomGenerationFailed)
    }

    /// Construct a transferable [`RecoveryCard`] from an existing [`SecretSeed`] and [`KeyAlgorithm`].
    ///
    /// # Errors
    /// Returns [`RecoveryError::Custody`] if `seed` is invalid for `algorithm` (e.g., invalid P-256 scalar).
    pub fn from_seed(algorithm: KeyAlgorithm, seed: SecretSeed) -> Result<Self, RecoveryError> {
        let keypair = SoftwareKeyPair::from_seed(algorithm, seed)
            .map_err(|source| RecoveryError::Custody { source })?;
        Self::from_keypair(keypair)
    }

    /// Wrap an existing transferable [`SoftwareKeyPair`] as a [`RecoveryCard`].
    ///
    /// Rejects non-transferable (`B...` / `1AAI...`) keypairs to guarantee round-trip identity
    /// across Bech32m encoding and Tier 2 Recovery Kit opening.
    ///
    /// # Errors
    /// Returns [`RecoveryError::NonTransferableKey`] or [`RecoveryError::Custody`].
    pub fn from_keypair(keypair: SoftwareKeyPair) -> Result<Self, RecoveryError> {
        if keypair.transferability() != KeyTransferability::Transferable {
            return Err(RecoveryError::NonTransferableKey);
        }
        let pre_rotation_commitment = keypair
            .pre_rotation_commitment()
            .map_err(|source| RecoveryError::Custody { source })?;
        Ok(Self {
            keypair,
            pre_rotation_commitment,
        })
    }

    /// Decode and validate a canonical or grouped BIP-350 `Bech32m` `"selorec"` offline recovery card.
    ///
    /// Guarantees detection of any 1..=4 character substitution typos, reports exact 0-based
    /// Unicode scalar index for invalid characters and uniquely locatable single-character typos,
    /// never auto-corrects, and never exposes secret characters in errors.
    ///
    /// # Errors
    /// Returns [`RecoveryError`] on invalid formatting, wrong HRP, invalid character, checksum
    /// mismatch, non-zero padding, unsupported version/algorithm, or invalid key material.
    pub fn from_bech32m(encoded: &str) -> Result<Self, RecoveryError> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
        decode_bech32m_payload(
            encoded,
            CardProfile {
                expected_hrp: CARD_HRP,
                expected_hrp_str: RECOVERY_CARD_HRP,
                data_fe_len: CARD_DATA_FE_LEN,
                total_fe_len: CARD_TOTAL_FE_LEN,
                trailing_pad_mask: CARD_TRAILING_PAD_MASK,
            },
            payload.expose_secret_mut(),
        )?;
        let version = payload.expose_secret()[0];
        if version != RECOVERY_CARD_VERSION_V1 {
            return Err(RecoveryError::UnsupportedVersion { version });
        }
        let alg_tag = payload.expose_secret()[1];
        let algorithm = KeyAlgorithm::from_domain_tag(alg_tag)
            .ok_or(RecoveryError::UnsupportedKeyAlgorithm { tag: alg_tag })?;
        let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
            dst.copy_from_slice(&payload.expose_secret()[2..]);
        });
        drop(payload);
        let seed = SecretSeed::from_secret_box(seed_box)
            .map_err(|source| RecoveryError::Custody { source })?;
        Self::from_seed(algorithm, seed)
    }

    /// Encode this offline card into canonical 69-character lowercase BIP-350 `Bech32m`
    /// (`selorec1...`) inside a [`Zeroizing<String>`] without staging secret bytes on the stack.
    #[must_use]
    pub fn to_bech32m(&self) -> Zeroizing<String> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
        fill_card_payload(
            payload.expose_secret_mut(),
            self.keypair.algorithm(),
            self.keypair.seed(),
        );
        encode_bech32m_lower(CARD_HRP, payload.expose_secret(), CARD_CANONICAL_LEN)
    }

    /// Encode this offline card into uppercase 4-character hyphen-grouped printable card text
    /// (`SELOREC1-XXXX-...-XXXX-X`) inside a [`Zeroizing<String>`].
    #[must_use]
    pub fn to_printable_groups(&self) -> Zeroizing<String> {
        let mut payload = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
        fill_card_payload(
            payload.expose_secret_mut(),
            self.keypair.algorithm(),
            self.keypair.seed(),
        );
        encode_bech32m_grouped_upper(CARD_HRP, payload.expose_secret(), CARD_GROUPED_LEN)
    }

    /// Signing algorithm of the pre-rotated recovery key.
    #[must_use]
    pub const fn key_algorithm(&self) -> KeyAlgorithm {
        self.keypair.algorithm()
    }

    /// Public verifying key corresponding to the pre-rotated recovery seed.
    ///
    /// Callers should avoid exposing or logging this key before performing a recovery rotation
    /// so the `BLAKE3-512` pre-rotation commitment retains post-quantum hiding.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<'static> {
        self.keypair.verifying_key()
    }

    /// Day-1 `BLAKE3-512` (`0D`) pre-rotation commitment digest for inclusion in a Root AID's
    /// `n` digest field.
    #[must_use]
    pub const fn pre_rotation_commitment(&self) -> &Digest<'static> {
        &self.pre_rotation_commitment
    }

    /// Verify in constant time across all `BLAKE3-512` commitments in `verified_kel`'s `n`
    /// field whether this card's commitment is currently pre-rotated.
    #[must_use]
    pub fn matches_kel_next_commitments(&self, verified_kel: &VerifiedKel) -> CommitmentMatch {
        let target_raw = self.pre_rotation_commitment.as_matter().raw();
        let mut matched = Choice::from(0u8);
        for digest in verified_kel.state().next_keys() {
            if *digest.as_matter().code() == DigestCode::Blake3_512 {
                matched |= digest.as_matter().raw().ct_eq(target_raw);
            }
        }
        if bool::from(matched) {
            CommitmentMatch::Matched
        } else {
            CommitmentMatch::Mismatched
        }
    }

    /// Export a heap-allocated copy of the 32-byte recovery seed for durable OS Keychain backup
    /// alongside [`crate::SoftwareCustody::for_recovery`] / `resume_with_external_key`.
    #[must_use]
    pub fn export_seed(&self) -> SecretBox<[u8; RECOVERY_SEED_BYTES]> {
        SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
            dst.copy_from_slice(self.keypair.seed().expose());
        })
    }

    /// Consume the card into its transferable [`SoftwareKeyPair`] for [`crate::SoftwareCustody::for_recovery`].
    #[must_use]
    pub fn into_keypair(self) -> SoftwareKeyPair {
        self.keypair
    }

    /// Consume the card into its underlying [`SecretSeed`].
    #[must_use]
    pub fn into_seed(self) -> SecretSeed {
        self.keypair.into_seed()
    }

    fn seed(&self) -> &SecretSeed {
        self.keypair.seed()
    }
}

fn fill_card_payload(
    dst: &mut [u8; RECOVERY_PLAINTEXT_BYTES],
    algorithm: KeyAlgorithm,
    seed: &SecretSeed,
) {
    dst[0] = RECOVERY_CARD_VERSION_V1;
    dst[1] = algorithm.domain_tag();
    dst[2..].copy_from_slice(seed.expose());
}

/// Non-secret Tier 2 2-Secret Encrypted Recovery Kit artifact suitable for cloud backup/sync
/// (HLD §4.3).
///
/// Contains zero secret passphrases, secret keys, or plaintext seeds. Every header field,
/// Argon2id parameter, salt, nonce, CMT-4 key commitment, Root AID, and `BLAKE3-512`
/// pre-rotation commitment is authenticated inside `AES-256-GCM` AAD. Deserialization fails
/// closed through [`RecoveryKit::from_wire_bytes`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryKit {
    version: u8,
    key_algorithm: KeyAlgorithm,
    argon2_params: Argon2Params,
    salt: [u8; RECOVERY_SALT_BYTES],
    nonce: [u8; RECOVERY_NONCE_BYTES],
    key_commitment: [u8; RECOVERY_KEY_COMMITMENT_BYTES],
    aid: Identifier<'static>,
    pre_rotation_commitment: Digest<'static>,
    ciphertext: [u8; RECOVERY_CIPHERTEXT_BYTES],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryKitWire {
    bytes: Vec<u8>,
}

impl Serialize for RecoveryKit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RecoveryKitWire {
            bytes: self.to_wire_bytes(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RecoveryKit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RecoveryKitWire::deserialize(deserializer)?;
        Self::from_wire_bytes(&wire.bytes).map_err(de::Error::custom)
    }
}

impl RecoveryKit {
    /// Wire format version (`0x01`).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Signing algorithm of the wrapped pre-rotated recovery key.
    #[must_use]
    pub const fn key_algorithm(&self) -> KeyAlgorithm {
        self.key_algorithm
    }

    /// Validated Argon2id cost parameters used to derive the KEK.
    #[must_use]
    pub const fn argon2_params(&self) -> Argon2Params {
        self.argon2_params
    }

    /// Per-kit 256-bit random salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; RECOVERY_SALT_BYTES] {
        &self.salt
    }

    /// Per-kit 96-bit `AES-256-GCM` nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; RECOVERY_NONCE_BYTES] {
        &self.nonce
    }

    /// 256-bit CMT-4 key commitment authenticating the derived KEK prior to AEAD decryption.
    #[must_use]
    pub const fn key_commitment(&self) -> &[u8; RECOVERY_KEY_COMMITMENT_BYTES] {
        &self.key_commitment
    }

    /// Transferable Root AID bound to this recovery kit.
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// `BLAKE3-512` (`0D`) pre-rotation commitment bound to this recovery kit.
    #[must_use]
    pub const fn pre_rotation_commitment(&self) -> &Digest<'static> {
        &self.pre_rotation_commitment
    }

    /// 50-byte `AES-256-GCM` ciphertext (`34`-byte encrypted payload + `16`-byte tag).
    #[must_use]
    pub const fn ciphertext(&self) -> &[u8; RECOVERY_CIPHERTEXT_BYTES] {
        &self.ciphertext
    }

    /// Encode this kit into its canonical deterministic binary wire format.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let aid_qb64 = identifier_to_qb64(&self.aid);
        let commit_qb64 = self.pre_rotation_commitment.to_qb64();
        let aid_len = u16::try_from(aid_qb64.len()).unwrap_or(u16::MAX);
        let commit_len = u16::try_from(commit_qb64.len()).unwrap_or(u16::MAX);
        let ct_len = u16::try_from(RECOVERY_CIPHERTEXT_BYTES).unwrap_or(u16::MAX);

        let mut out = Vec::with_capacity(
            4 + 1
                + 1
                + 12
                + RECOVERY_SALT_BYTES
                + RECOVERY_NONCE_BYTES
                + RECOVERY_KEY_COMMITMENT_BYTES
                + 2
                + aid_qb64.len()
                + 2
                + commit_qb64.len()
                + 2
                + RECOVERY_CIPHERTEXT_BYTES,
        );
        out.extend_from_slice(&RECOVERY_KIT_MAGIC);
        out.push(self.version);
        out.push(self.key_algorithm.domain_tag());
        out.extend_from_slice(&self.argon2_params.memory_kib.to_be_bytes());
        out.extend_from_slice(&self.argon2_params.iterations.to_be_bytes());
        out.extend_from_slice(&self.argon2_params.parallelism.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.key_commitment);
        out.extend_from_slice(&aid_len.to_be_bytes());
        out.extend_from_slice(aid_qb64.as_bytes());
        out.extend_from_slice(&commit_len.to_be_bytes());
        out.extend_from_slice(commit_qb64.as_bytes());
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode and strictly validate an untrusted binary wire representation of a [`RecoveryKit`].
    ///
    /// Enforces size bounds, magic, version, algorithm tag, RFC 9106 / OWASP Argon2id bounds,
    /// non-zero salt/nonce/key-commitment, transferable canonical KERI AID, `BLAKE3-512`
    /// commitment, exact 50-byte ciphertext, and zero trailing bytes.
    ///
    /// # Errors
    /// Returns [`RecoveryError`] if any structural or invariant check fails.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.is_empty() || bytes.len() > MAX_RECOVERY_KIT_WIRE_BYTES {
            return Err(RecoveryError::KitWireBound);
        }
        let mut cursor = WireSliceReader::new(bytes);
        let magic = cursor.read_array::<4>()?;
        if magic != RECOVERY_KIT_MAGIC {
            return Err(RecoveryError::MalformedKitWire);
        }
        let version = cursor.read_u8()?;
        if version != RECOVERY_KIT_VERSION_V1 {
            return Err(RecoveryError::UnsupportedVersion { version });
        }
        let alg_tag = cursor.read_u8()?;
        let key_algorithm = KeyAlgorithm::from_domain_tag(alg_tag)
            .ok_or(RecoveryError::UnsupportedKeyAlgorithm { tag: alg_tag })?;
        let memory_kib = cursor.read_u32_be()?;
        let iterations = cursor.read_u32_be()?;
        let parallelism = cursor.read_u32_be()?;
        let argon2_params = Argon2Params::new(memory_kib, iterations, parallelism)?;
        let salt = cursor.read_array::<RECOVERY_SALT_BYTES>()?;
        let nonce = cursor.read_array::<RECOVERY_NONCE_BYTES>()?;
        let key_commitment = cursor.read_array::<RECOVERY_KEY_COMMITMENT_BYTES>()?;
        validate_kit_random_fields(&salt, &nonce, &key_commitment)?;

        let aid_bytes = cursor.read_u16_prefixed()?;
        let aid = parse_transferable_aid_bytes(aid_bytes)?;
        let commit_bytes = cursor.read_u16_prefixed()?;
        let pre_rotation_commitment = parse_blake3_512_commitment_bytes(commit_bytes)?;
        let ct_slice = cursor.read_u16_prefixed()?;
        let Ok(ciphertext): Result<[u8; RECOVERY_CIPHERTEXT_BYTES], _> = ct_slice.try_into() else {
            return Err(RecoveryError::MalformedKitWire);
        };
        if !cursor.is_empty() {
            return Err(RecoveryError::MalformedKitWire);
        }

        Ok(Self {
            version,
            key_algorithm,
            argon2_params,
            salt,
            nonce,
            key_commitment,
            aid,
            pre_rotation_commitment,
            ciphertext,
        })
    }

    fn header(&self) -> RecoveryKitHeader<'_> {
        RecoveryKitHeader {
            version: self.version,
            key_algorithm: self.key_algorithm,
            argon2_params: self.argon2_params,
            salt: &self.salt,
            nonce: &self.nonce,
            aid: &self.aid,
            pre_rotation_commitment: &self.pre_rotation_commitment,
        }
    }
}

/// Authenticated result of opening a Tier 2 [`RecoveryKit`] with both `passphrase` and
/// `secret_key`, holding the verified Root AID and recovered [`RecoveryCard`].
///
/// Redacts both private key material and the unexposed pre-rotated verifying key in `Debug`.
pub struct OpenedRecoveryKit {
    aid: Identifier<'static>,
    card: RecoveryCard,
}

impl ZeroizeOnDrop for OpenedRecoveryKit {}

impl fmt::Debug for OpenedRecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedRecoveryKit")
            .field("aid", &identifier_to_qb64(&self.aid))
            .field("key_algorithm", &self.card.key_algorithm())
            .field(
                "pre_rotation_commitment",
                &self.card.pre_rotation_commitment().to_qb64(),
            )
            .finish_non_exhaustive()
    }
}

impl OpenedRecoveryKit {
    /// Authenticated Root AID bound to this recovery kit.
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// Signing algorithm of the recovered pre-rotated key.
    #[must_use]
    pub const fn key_algorithm(&self) -> KeyAlgorithm {
        self.card.key_algorithm()
    }

    /// Public verifying key of the recovered pre-rotated key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<'static> {
        self.card.verifying_key()
    }

    /// Authenticated `BLAKE3-512` (`0D`) pre-rotation commitment digest.
    #[must_use]
    pub const fn pre_rotation_commitment(&self) -> &Digest<'static> {
        self.card.pre_rotation_commitment()
    }

    /// Borrow the recovered [`RecoveryCard`].
    #[must_use]
    pub const fn card(&self) -> &RecoveryCard {
        &self.card
    }

    /// Verify that `verified_kel` belongs to [`Self::aid`] and check in constant time whether
    /// the recovered commitment appears in `verified_kel`'s `n` next-key commitments.
    ///
    /// # Errors
    /// Returns [`RecoveryError::AidMismatch`] if `verified_kel` belongs to a different AID.
    pub fn matches_kel_next_commitments(
        &self,
        verified_kel: &VerifiedKel,
    ) -> Result<CommitmentMatch, RecoveryError> {
        if verified_kel.state().prefix() != &self.aid {
            return Err(RecoveryError::AidMismatch);
        }
        Ok(self.card.matches_kel_next_commitments(verified_kel))
    }

    /// Export a heap-allocated copy of the 32-byte recovery seed for durable OS Keychain backup
    /// alongside [`crate::SoftwareCustody::for_recovery`] / `resume_with_external_key`.
    #[must_use]
    pub fn export_seed(&self) -> SecretBox<[u8; RECOVERY_SEED_BYTES]> {
        self.card.export_seed()
    }

    /// Consume into the underlying [`RecoveryCard`].
    #[must_use]
    pub fn into_card(self) -> RecoveryCard {
        self.card
    }

    /// Consume directly into the transferable [`SoftwareKeyPair`] for [`crate::SoftwareCustody::for_recovery`].
    #[must_use]
    pub fn into_keypair(self) -> SoftwareKeyPair {
        self.card.into_keypair()
    }

    /// Consume directly into the underlying [`SecretSeed`].
    #[must_use]
    pub fn into_seed(self) -> SecretSeed {
        self.card.into_seed()
    }
}

/// Seal a pre-rotated [`RecoveryCard`] into a Tier 2 2-Secret Encrypted [`RecoveryKit`] using
/// `HKDF-SHA512(Argon2id(passphrase, salt) || secret_key)` + CMT-4 `AES-256-GCM` (HLD §4.3).
///
/// The caller must store the returned [`RecoveryKit`] separately from `secret_key` (never store
/// the printable/QR `secret_key` alongside the cloud ciphertext).
///
/// # Errors
/// Returns [`RecoveryError`] if `aid` is non-transferable, `rng` emits all-zero salt/nonce,
/// or key derivation fails.
pub fn seal_recovery_kit<R: CryptoRng + ?Sized>(
    aid: Identifier<'static>,
    card: &RecoveryCard,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
    params: Argon2Params,
    rng: &mut R,
) -> Result<RecoveryKit, RecoveryError> {
    if !aid.is_transferable() {
        return Err(RecoveryError::NonTransferableAid);
    }
    let mut salt = [0u8; RECOVERY_SALT_BYTES];
    let mut nonce = [0u8; RECOVERY_NONCE_BYTES];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    validate_salt_and_nonce(&salt, &nonce)?;

    let header = RecoveryKitHeader {
        version: RECOVERY_KIT_VERSION_V1,
        key_algorithm: card.key_algorithm(),
        argon2_params: params,
        salt: &salt,
        nonce: &nonce,
        aid: &aid,
        pre_rotation_commitment: card.pre_rotation_commitment(),
    };
    let derived = derive_recovery_keys(&header, passphrase, secret_key)?;
    if bool::from(
        derived
            .key_commitment
            .ct_eq(&[0u8; RECOVERY_KEY_COMMITMENT_BYTES]),
    ) {
        return Err(RecoveryError::InvalidSaltOrNonce);
    }

    let aad = build_aead_aad(&header, &derived.key_commitment);
    let ciphertext = encrypt_recovery_payload(
        &derived.kek,
        &nonce,
        &aad,
        card.key_algorithm(),
        card.seed(),
    )?;

    Ok(RecoveryKit {
        version: RECOVERY_KIT_VERSION_V1,
        key_algorithm: card.key_algorithm(),
        argon2_params: params,
        salt,
        nonce,
        key_commitment: derived.key_commitment,
        aid,
        pre_rotation_commitment: card.pre_rotation_commitment().clone(),
        ciphertext,
    })
}

/// Open and authenticate a Tier 2 2-Secret Encrypted [`RecoveryKit`] using both `passphrase`
/// and `secret_key`.
///
/// Validates `kit.aid() == expected_aid` before running Argon2id (returning
/// [`RecoveryError::AidMismatch`] fast without KDF work). All post-KDF authentication,
/// CMT-4 key-commitment, inner-payload, scalar, and `BLAKE3-512` pre-rotation commitment
/// failures map uniformly to [`RecoveryError::DecryptionFailed`] to prevent partitioning oracles.
///
/// # Errors
/// Returns [`RecoveryError::AidMismatch`], [`RecoveryError::DecryptionFailed`], or KDF error.
pub fn open_recovery_kit(
    kit: &RecoveryKit,
    expected_aid: &Identifier<'_>,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
) -> Result<OpenedRecoveryKit, RecoveryError> {
    if kit.aid() != expected_aid {
        return Err(RecoveryError::AidMismatch);
    }
    let header = kit.header();
    let derived = derive_recovery_keys(&header, passphrase, secret_key)?;
    if !bool::from(derived.key_commitment.ct_eq(&kit.key_commitment)) {
        return Err(RecoveryError::DecryptionFailed);
    }
    let aad = build_aead_aad(&header, &kit.key_commitment);
    let plaintext = decrypt_recovery_payload(&derived.kek, &kit.nonce, &aad, &kit.ciphertext)?;
    let card = verify_decrypted_recovery_card(kit, &plaintext)?;
    Ok(OpenedRecoveryKit {
        aid: kit.aid.clone(),
        card,
    })
}

struct RecoveryKitHeader<'a> {
    version: u8,
    key_algorithm: KeyAlgorithm,
    argon2_params: Argon2Params,
    salt: &'a [u8; RECOVERY_SALT_BYTES],
    nonce: &'a [u8; RECOVERY_NONCE_BYTES],
    aid: &'a Identifier<'static>,
    pre_rotation_commitment: &'a Digest<'static>,
}

struct DerivedRecoveryKeys {
    kek: SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    key_commitment: [u8; RECOVERY_KEY_COMMITMENT_BYTES],
}

fn derive_recovery_keys(
    header: &RecoveryKitHeader<'_>,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
) -> Result<DerivedRecoveryKeys, RecoveryError> {
    let argon2_params = header.argon2_params.to_argon2_params()?;
    let mut blocks = Zeroizing::new(vec![Block::default(); argon2_params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut argon2_out = SecretBox::new(Box::new([0u8; ARGON2_OUTPUT_BYTES]));
    argon2
        .hash_password_into_with_memory(
            passphrase.expose(),
            header.salt,
            argon2_out.expose_secret_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|reason| RecoveryError::Argon2 { reason })?;
    drop(blocks);

    let mut extract = HkdfExtract::<Sha512>::new(Some(header.salt));
    extract.input_ikm(argon2_out.expose_secret());
    extract.input_ikm(secret_key.expose());
    let (prk, hkdf) = extract.finalize();
    let prk_guard = Zeroizing::new(prk);
    drop(argon2_out);

    let aid_qb64 = identifier_to_qb64(header.aid);
    let commit_qb64 = header.pre_rotation_commitment.to_qb64();
    let Ok(aid_len_u16) = u16::try_from(aid_qb64.len()) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let aid_len = aid_len_u16.to_be_bytes();
    let Ok(commit_len_u16) = u16::try_from(commit_qb64.len()) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let commit_len = commit_len_u16.to_be_bytes();
    let ver_and_alg = [header.version, header.key_algorithm.domain_tag()];
    let mem_be = header.argon2_params.memory_kib.to_be_bytes();
    let iter_be = header.argon2_params.iterations.to_be_bytes();
    let par_be = header.argon2_params.parallelism.to_be_bytes();

    let info_parts: [&[u8]; 9] = [
        HKDF_INFO_DOMAIN,
        &ver_and_alg,
        &mem_be,
        &iter_be,
        &par_be,
        &aid_len,
        aid_qb64.as_bytes(),
        &commit_len,
        commit_qb64.as_bytes(),
    ];

    let mut okm = SecretBox::new(Box::new([0u8; RECOVERY_HKDF_OKM_BYTES]));
    if let Err(InvalidLength) = hkdf.expand_multi_info(&info_parts, okm.expose_secret_mut()) {
        return Err(RecoveryError::HkdfLength);
    }
    drop(prk_guard);

    let kek = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
        dst.copy_from_slice(&okm.expose_secret()[..RECOVERY_SEED_BYTES]);
    });
    let mut key_commitment = [0u8; RECOVERY_KEY_COMMITMENT_BYTES];
    key_commitment.copy_from_slice(&okm.expose_secret()[RECOVERY_SEED_BYTES..]);
    drop(okm);

    Ok(DerivedRecoveryKeys {
        kek,
        key_commitment,
    })
}

fn build_aead_aad(
    header: &RecoveryKitHeader<'_>,
    key_commitment: &[u8; RECOVERY_KEY_COMMITMENT_BYTES],
) -> Vec<u8> {
    let aid_qb64 = identifier_to_qb64(header.aid);
    let commit_qb64 = header.pre_rotation_commitment.to_qb64();
    let aid_len = u16::try_from(aid_qb64.len()).unwrap_or(u16::MAX);
    let commit_len = u16::try_from(commit_qb64.len()).unwrap_or(u16::MAX);

    let mut aad = Vec::with_capacity(
        AEAD_AAD_DOMAIN.len()
            + 2
            + 12
            + RECOVERY_SALT_BYTES
            + RECOVERY_NONCE_BYTES
            + RECOVERY_KEY_COMMITMENT_BYTES
            + 2
            + aid_qb64.len()
            + 2
            + commit_qb64.len(),
    );
    aad.extend_from_slice(AEAD_AAD_DOMAIN);
    aad.push(header.version);
    aad.push(header.key_algorithm.domain_tag());
    aad.extend_from_slice(&header.argon2_params.memory_kib.to_be_bytes());
    aad.extend_from_slice(&header.argon2_params.iterations.to_be_bytes());
    aad.extend_from_slice(&header.argon2_params.parallelism.to_be_bytes());
    aad.extend_from_slice(header.salt);
    aad.extend_from_slice(header.nonce);
    aad.extend_from_slice(key_commitment);
    aad.extend_from_slice(&aid_len.to_be_bytes());
    aad.extend_from_slice(aid_qb64.as_bytes());
    aad.extend_from_slice(&commit_len.to_be_bytes());
    aad.extend_from_slice(commit_qb64.as_bytes());
    aad
}

fn encrypt_recovery_payload(
    kek: &SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    aad: &[u8],
    algorithm: KeyAlgorithm,
    seed: &SecretSeed,
) -> Result<[u8; RECOVERY_CIPHERTEXT_BYTES], RecoveryError> {
    let cipher = Aes256Gcm::new(kek.expose_secret().into());
    let mut plaintext = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
    fill_card_payload(plaintext.expose_secret_mut(), algorithm, seed);

    let tag = match cipher.encrypt_inout_detached(
        nonce.into(),
        aad,
        InOutBuf::from(plaintext.expose_secret_mut().as_mut_slice()),
    ) {
        Ok(tag) => tag,
        Err(aes_gcm::Error) => return Err(RecoveryError::DecryptionFailed),
    };

    let mut out = [0u8; RECOVERY_CIPHERTEXT_BYTES];
    out[..RECOVERY_PLAINTEXT_BYTES].copy_from_slice(plaintext.expose_secret());
    out[RECOVERY_PLAINTEXT_BYTES..].copy_from_slice(tag.as_slice());
    drop(plaintext);
    Ok(out)
}

fn decrypt_recovery_payload(
    kek: &SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8; RECOVERY_CIPHERTEXT_BYTES],
) -> Result<SecretBox<[u8; RECOVERY_PLAINTEXT_BYTES]>, RecoveryError> {
    let cipher = Aes256Gcm::new(kek.expose_secret().into());
    let mut plaintext = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
    plaintext
        .expose_secret_mut()
        .copy_from_slice(&ciphertext[..RECOVERY_PLAINTEXT_BYTES]);
    let Ok(tag_bytes): Result<[u8; RECOVERY_TAG_BYTES], _> =
        ciphertext[RECOVERY_PLAINTEXT_BYTES..].try_into()
    else {
        return Err(RecoveryError::DecryptionFailed);
    };

    match cipher.decrypt_inout_detached(
        nonce.into(),
        aad,
        InOutBuf::from(plaintext.expose_secret_mut().as_mut_slice()),
        (&tag_bytes).into(),
    ) {
        Ok(()) => Ok(plaintext),
        Err(aes_gcm::Error) => Err(RecoveryError::DecryptionFailed),
    }
}

fn verify_decrypted_recovery_card(
    kit: &RecoveryKit,
    plaintext: &SecretBox<[u8; RECOVERY_PLAINTEXT_BYTES]>,
) -> Result<RecoveryCard, RecoveryError> {
    let raw = plaintext.expose_secret();
    if raw[0] != RECOVERY_CARD_VERSION_V1 || raw[1] != kit.key_algorithm.domain_tag() {
        return Err(RecoveryError::DecryptionFailed);
    }
    let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
        dst.copy_from_slice(&raw[2..]);
    });
    let Ok(seed) = SecretSeed::from_secret_box(seed_box) else {
        return Err(RecoveryError::DecryptionFailed);
    };
    let Ok(card) = RecoveryCard::from_seed(kit.key_algorithm, seed) else {
        return Err(RecoveryError::DecryptionFailed);
    };
    let Ok(commit_match) =
        verify_pre_rotation_commitment(&card.verifying_key(), &kit.pre_rotation_commitment)
    else {
        return Err(RecoveryError::DecryptionFailed);
    };
    if commit_match != CommitmentMatch::Matched {
        return Err(RecoveryError::DecryptionFailed);
    }
    Ok(card)
}

fn identifier_to_qb64(id: &Identifier<'_>) -> String {
    match id {
        Identifier::Basic(prefix) => prefix.as_matter().to_qb64(),
        Identifier::SelfAddressing(said) => said.as_matter().to_qb64(),
    }
}

fn validate_salt_and_nonce(
    salt: &[u8; RECOVERY_SALT_BYTES],
    nonce: &[u8; RECOVERY_NONCE_BYTES],
) -> Result<(), RecoveryError> {
    let zero_salt = bool::from(salt.ct_eq(&[0u8; RECOVERY_SALT_BYTES]));
    let zero_nonce = bool::from(nonce.ct_eq(&[0u8; RECOVERY_NONCE_BYTES]));
    if zero_salt || zero_nonce {
        return Err(RecoveryError::InvalidSaltOrNonce);
    }
    Ok(())
}

fn validate_kit_random_fields(
    salt: &[u8; RECOVERY_SALT_BYTES],
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    key_commitment: &[u8; RECOVERY_KEY_COMMITMENT_BYTES],
) -> Result<(), RecoveryError> {
    validate_salt_and_nonce(salt, nonce)?;
    let zero_commit = bool::from(key_commitment.ct_eq(&[0u8; RECOVERY_KEY_COMMITMENT_BYTES]));
    if zero_commit {
        return Err(RecoveryError::InvalidSaltOrNonce);
    }
    Ok(())
}

fn parse_transferable_aid_bytes(bytes: &[u8]) -> Result<Identifier<'static>, RecoveryError> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let aid = parse_identifier_qb64(text).ok_or(RecoveryError::MalformedKitWire)?;
    if !aid.is_transferable() {
        return Err(RecoveryError::NonTransferableAid);
    }
    Ok(aid)
}

fn parse_blake3_512_commitment_bytes(bytes: &[u8]) -> Result<Digest<'static>, RecoveryError> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    if let Some(digest) = parse_blake3_512_digest_qb64(text) {
        return Ok(digest);
    }
    if crate::parse_said_qb64(text).is_some() {
        return Err(RecoveryError::WeakPreRotationDigest);
    }
    Err(RecoveryError::MalformedKitWire)
}

struct WireSliceReader<'a> {
    rest: &'a [u8],
}

impl<'a> WireSliceReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], RecoveryError> {
        let Some((head, tail)) = self.rest.split_at_checked(len) else {
            return Err(RecoveryError::MalformedKitWire);
        };
        self.rest = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, RecoveryError> {
        let slice = self.read_slice(1)?;
        Ok(slice[0])
    }

    fn read_u16_be(&mut self) -> Result<u16, RecoveryError> {
        let bytes = self.read_array::<2>()?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_u32_be(&mut self) -> Result<u32, RecoveryError> {
        let bytes = self.read_array::<4>()?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RecoveryError> {
        let slice = self.read_slice(N)?;
        let Ok(arr) = slice.try_into() else {
            return Err(RecoveryError::MalformedKitWire);
        };
        Ok(arr)
    }

    fn read_u16_prefixed(&mut self) -> Result<&'a [u8], RecoveryError> {
        let len = usize::from(self.read_u16_be()?);
        self.read_slice(len)
    }
}

#[derive(Clone, Copy)]
struct CardProfile {
    expected_hrp: Hrp,
    expected_hrp_str: &'static str,
    data_fe_len: usize,
    total_fe_len: usize,
    trailing_pad_mask: u8,
}

struct NormalizedCard {
    text: Zeroizing<String>,
    norm_to_orig: Vec<usize>,
}

fn encode_bech32m_lower(hrp: Hrp, payload: &[u8], exact_len: usize) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    for ch in payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
    {
        out.push(ch);
    }
    out
}

fn encode_bech32m_grouped_upper(hrp: Hrp, payload: &[u8], exact_len: usize) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(exact_len));

    for ch in hrp.as_str().chars() {
        out.push(ch.to_ascii_uppercase());
    }
    out.push('1');

    let prefix_len = hrp.len() + 1;
    for (body_idx, ch) in payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
        .skip(prefix_len)
        .enumerate()
    {
        if body_idx % PRINTABLE_GROUP_LEN == 0 {
            out.push('-');
        }
        out.push(ch.to_ascii_uppercase());
    }
    out
}

fn normalize_card_input(encoded: &str) -> Result<NormalizedCard, RecoveryError> {
    if encoded.len() > MAX_CARD_INPUT_BYTES {
        return Err(RecoveryError::CardInputTooLong);
    }
    let mut text = Zeroizing::new(String::with_capacity(encoded.len()));
    let mut norm_to_orig = Vec::with_capacity(encoded.len());
    let mut saw_lower = false;
    let mut saw_upper = false;

    for (orig_idx, ch) in encoded.chars().enumerate() {
        if matches!(ch, '-' | ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if !(33..=126).contains(&(ch as u32)) {
            return Err(RecoveryError::InvalidCardCharacter { position: orig_idx });
        }
        saw_lower |= ch.is_ascii_lowercase();
        saw_upper |= ch.is_ascii_uppercase();
        text.push(ch.to_ascii_lowercase());
        norm_to_orig.push(orig_idx);
    }

    if text.is_empty() {
        return Err(RecoveryError::InvalidCardFormat);
    }
    if saw_lower && saw_upper {
        return Err(RecoveryError::MixedCaseCard);
    }
    Ok(NormalizedCard { text, norm_to_orig })
}

fn decode_bech32m_payload(
    encoded: &str,
    profile: CardProfile,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    let normalized = normalize_card_input(encoded)?;
    let Some(sep_idx) = normalized.text.find('1') else {
        return Err(RecoveryError::InvalidCardFormat);
    };
    let hrp_str = &normalized.text[..sep_idx];
    if hrp_str != profile.expected_hrp_str {
        return Err(RecoveryError::WrongCardHrp {
            expected: profile.expected_hrp_str,
        });
    }

    let body = &normalized.text[sep_idx + 1..];
    let mut fe_raw = Zeroizing::new(Vec::with_capacity(body.len()));
    for (body_idx, ch) in body.chars().enumerate() {
        let Ok(fe) = Fe32::from_char(ch) else {
            return Err(RecoveryError::InvalidCardCharacter {
                position: normalized.norm_to_orig[sep_idx + 1 + body_idx],
            });
        };
        fe_raw.push(fe.to_u8());
    }

    if fe_raw.len() != profile.total_fe_len {
        return Err(RecoveryError::InvalidCardPayload);
    }

    verify_bech32m_checksum(
        profile.expected_hrp,
        &fe_raw,
        &normalized.norm_to_orig[sep_idx + 1..],
    )?;

    let last_data_fe = fe_raw[profile.data_fe_len - 1];
    if (last_data_fe & profile.trailing_pad_mask) != 0 {
        return Err(RecoveryError::InvalidCardPadding);
    }

    unpack_fe32_bytes(&fe_raw[..profile.data_fe_len], out)
}

fn verify_bech32m_checksum(
    expected_hrp: Hrp,
    fe_raw: &[u8],
    body_orig_indices: &[usize],
) -> Result<(), RecoveryError> {
    let mut base_engine = Engine::<Bech32m>::new();
    base_engine.input_hrp(expected_hrp);

    let mut engine = base_engine;
    for &raw in fe_raw {
        engine.input_fe(ALL_FE32[usize::from(raw)]);
    }
    let residue = *engine.residue();
    if residue == Bech32m::TARGET_RESIDUE {
        return Ok(());
    }
    if residue == Bech32::TARGET_RESIDUE {
        return Err(RecoveryError::InvalidCardChecksum {
            suspected_position: None,
        });
    }

    let suspected_position =
        locate_single_char_typo(base_engine, fe_raw).map(|pos| body_orig_indices[pos]);
    Err(RecoveryError::InvalidCardChecksum { suspected_position })
}

fn locate_single_char_typo(base_engine: Engine<Bech32m>, fe_raw: &[u8]) -> Option<usize> {
    let mut prefix = base_engine;
    let mut matched_pos: Option<usize> = None;

    for (pos, &orig_raw) in fe_raw.iter().enumerate() {
        let orig_fe = ALL_FE32[usize::from(orig_raw)];
        for alt in ALL_FE32 {
            if alt == orig_fe {
                continue;
            }
            if substitution_matches_target(prefix, alt, &fe_raw[pos + 1..]) {
                if matched_pos.is_some() {
                    return None;
                }
                matched_pos = Some(pos);
            }
        }
        prefix.input_fe(orig_fe);
    }
    matched_pos
}

fn substitution_matches_target(mut engine: Engine<Bech32m>, candidate: Fe32, tail: &[u8]) -> bool {
    engine.input_fe(candidate);
    for &raw in tail {
        engine.input_fe(ALL_FE32[usize::from(raw)]);
    }
    *engine.residue() == Bech32m::TARGET_RESIDUE
}

fn unpack_fe32_bytes(data_fe_raw: &[u8], out: &mut [u8]) -> Result<(), RecoveryError> {
    let mut written = 0usize;
    for byte in data_fe_raw
        .iter()
        .map(|&raw| ALL_FE32[usize::from(raw)])
        .fes_to_bytes()
    {
        if written >= out.len() {
            return Err(RecoveryError::InvalidCardPayload);
        }
        out[written] = byte;
        written += 1;
    }
    if written != out.len() {
        return Err(RecoveryError::InvalidCardPayload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use core::convert::Infallible;

    use hpke::rand_core::{TryCryptoRng, TryRng};
    use keri_events::Identifier;

    use super::*;
    use crate::custody::SoftwareCustody;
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

    fn sample_transferable_aid(
        tag: &[u8],
    ) -> Result<Identifier<'static>, Box<dyn core::error::Error>> {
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
            } else {
                dst.fill(0x00);
            }
            self.calls = self.calls.saturating_add(1);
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

            let aid_qb64 = identifier_to_qb64(kit.aid());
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
