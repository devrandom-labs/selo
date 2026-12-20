//! RFC 9180 HPKE (`XWing` / `MLKEM768-X25519` + `HkdfSha256` + `AesGcm256`) Relay E2EE
//! and dedicated `Push-Decrypt Subkey` (`<= 2 KiB`) teaser cryptography, with KERI
//! sender-signed inner authentication, versioned `(active, previous)` keyring rotation,
//! and `zeroize`/`secrecy`/`subtle` memory hygiene (HLD §4.2, §5.2).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
use cesr::core::matter::error::MatterBuildError;
use cesr::core::primitives::Siger;
use core::cmp::Ordering;
use core::convert::Infallible;
use core::fmt;
use core::hash::{Hash, Hasher};
use hpke::aead::{AeadTag, AesGcm256};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem as _, XWing, XWingRejectNonContrib};
use hpke::rand_core::CryptoRng;
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, single_shot_open_inout_detached,
    single_shot_seal_with_rng,
};
use keri::Authority;
use keri_events::{BasicPrefix, Identifier, Said, SigningThreshold, VerifyingKey};
use secrecy::{ExposeSecret, SecretBox};
use selo_verify::{MAX_WIRE_FRAME_BYTES, VerifiedKel};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::custody::{SecretSeed, Signer};
use crate::error::RelayCryptoError;
use crate::{WakeClass, is_cesr_qb64_ascii, parse_identifier_qb64, parse_said_qb64};

/// Exact serialized byte length of an RFC X-Wing (`ML-KEM-768 + X25519`) public key.
pub const XWING_PUBLIC_KEY_BYTES: usize = 1_216;

/// Exact serialized byte length of an RFC X-Wing encapsulated key (`ct_m || ct_x`).
pub const XWING_ENCAPPED_KEY_BYTES: usize = 1_120;

/// Exact byte length of the compact wire [`XWingKeyId`] lookup tag.
pub const XWING_KEY_ID_BYTES: usize = 16;

/// Exact byte length of an `AES-256-GCM` authentication tag.
pub const HPKE_AEAD_TAG_BYTES: usize = 16;

/// Hard wire size ceiling (`2 KiB`) for [`SealedPushTeaser`] inline APNs/FCM payloads (HLD §5.2).
pub const MAX_PUSH_TEASER_WIRE_BYTES: usize = 2_048;

/// Bounded wire size ceiling (`1 MiB`) for [`SealedRelayEnvelope`] untrusted frames.
pub const MAX_RELAY_ENVELOPE_WIRE_BYTES: usize = MAX_WIRE_FRAME_BYTES;

/// Maximum number of KERI indexed signatures accepted inside one sealed inner payload.
pub const MAX_INNER_SIGNATURES: usize = 16;

/// Minimum valid sealed wire length:
/// `outer(1 version + 1 purpose + 16 key_id + 1120 encapped + 16 tag = 1154)`
/// + `inner(1 version + 1 sig_count + 2 len + 88 min CESR Siger + 4 pt_len = 96)`.
pub const MIN_SEALED_WIRE_BYTES: usize = 1_250;

const WIRE_VERSION_V1: u8 = 0x01;
const INNER_VERSION_V1: u8 = 0x01;
const OUTER_HEADER_BYTES: usize = 1 + 1 + XWING_KEY_ID_BYTES + XWING_ENCAPPED_KEY_BYTES;
const OUTER_OVERHEAD_BYTES: usize = OUTER_HEADER_BYTES + HPKE_AEAD_TAG_BYTES;
const XWING_MLKEM_PK_BYTES: usize = 1_184;
const XWING_SEED_BYTES: usize = 32;
const KEY_HASH_BYTES: usize = 32;
const BLAKE3_512_BYTES: usize = 64;

const SEED_DERIVE_DOMAIN: &[u8] = b"selo.xwing.seed.v1\0";
const KEY_ID_DOMAIN: &[u8] = b"selo.xwing.key-id.v1\0";
const COMMAND_ID_DOMAIN: &[u8] = b"selo.command-id.v1\0";
const HPKE_INFO_DOMAIN: &[u8] = b"selo.hpke.info.v1\0";
const HPKE_AAD_DOMAIN: &[u8] = b"selo.hpke.aad.v1\0";
const PLAINTEXT_DIGEST_DOMAIN: &[u8] = b"selo.e2ee.pt.v1\0";
const SIGNING_TRANSCRIPT_DOMAIN: &[u8] = b"selo.e2ee.sig.v1\0";

/// Already-clamped scalar `2^254` (`8 | 2^254`, `gcd(2^254, l) = gcd(2^254, l') = 1`).
/// Multiplying any Curve25519/twist low-order torsion point by `2^254` produces the
/// non-contributory all-zero u-coordinate, while every honest X-Wing point stays contributory.
const CLAMPED_TWO_POW_254: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x40,
];

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
const _: () = assert_zeroize_on_drop::<aes_gcm::Aes256Gcm>();

/// Cryptographic domain purpose of an X-Wing encryption key (never encoded as a `bool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum XWingKeyPurpose {
    /// Main-app key for arbitrary-size Relay envelopes.
    RelayEnvelope,
    /// Dedicated Push-Decrypt Subkey (`<= 2 KiB` inline APNs/FCM teasers for iOS NSE / Android FCM).
    PushTeaser,
}

impl XWingKeyPurpose {
    const fn tag(self) -> u8 {
        match self {
            Self::RelayEnvelope => 0x01,
            Self::PushTeaser => 0x02,
        }
    }
}

const fn wake_class_tag(wake_class: WakeClass) -> u8 {
    match wake_class {
        WakeClass::UserActionRequired => 0x01,
        WakeClass::BackgroundSync => 0x02,
    }
}

/// 16-byte compact wire key identifier (`recipient_key_hash[0..16]`).
///
/// Compares in constant time via [`ConstantTimeEq`] and deserializes fail-closed.
#[derive(Clone, Copy, Eq)]
pub struct XWingKeyId {
    bytes: [u8; XWING_KEY_ID_BYTES],
}

impl ConstantTimeEq for XWingKeyId {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for XWingKeyId {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Ord for XWingKeyId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl PartialOrd for XWingKeyId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for XWingKeyId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Debug for XWingKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingKeyId(")?;
        for byte in &self.bytes {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct XWingKeyIdWire {
    bytes: [u8; XWING_KEY_ID_BYTES],
}

impl Serialize for XWingKeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        XWingKeyIdWire { bytes: self.bytes }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for XWingKeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = XWingKeyIdWire::deserialize(deserializer)?;
        Ok(Self { bytes: wire.bytes })
    }
}

impl XWingKeyId {
    /// Construct an [`XWingKeyId`] from exact 16-byte wire key identifier bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; XWING_KEY_ID_BYTES]) -> Self {
        Self { bytes }
    }

    /// Borrow the 16-byte wire key identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; XWING_KEY_ID_BYTES] {
        &self.bytes
    }

    /// Derive the 16-byte wire [`XWingKeyId`] for `(purpose, public_key_bytes)`.
    #[must_use]
    pub fn derive(
        purpose: XWingKeyPurpose,
        public_key_bytes: &[u8; XWING_PUBLIC_KEY_BYTES],
    ) -> Self {
        let hash = compute_recipient_key_hash(purpose, public_key_bytes);
        let mut bytes = [0u8; XWING_KEY_ID_BYTES];
        bytes.copy_from_slice(&hash[..XWING_KEY_ID_BYTES]);
        Self { bytes }
    }
}

/// Validated 1,216-byte X-Wing (`ML-KEM-768 + X25519`) public key bound to an [`XWingKeyPurpose`].
///
/// Rejects malformed ML-KEM-768 modulus encodings and non-contributory X25519 low-order points
/// at construction and deserialization time so callers cannot seal to a degraded hybrid key.
#[derive(Clone, Eq, PartialEq)]
pub struct XWingPublicKey {
    purpose: XWingKeyPurpose,
    key_hash: [u8; KEY_HASH_BYTES],
    key_id: XWingKeyId,
    raw: Box<[u8; XWING_PUBLIC_KEY_BYTES]>,
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingPublicKey")
            .field("purpose", &self.purpose)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct XWingPublicKeyWireRef<'a> {
    purpose: XWingKeyPurpose,
    bytes: &'a [u8],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XWingPublicKeyWireOwned {
    purpose: XWingKeyPurpose,
    bytes: Vec<u8>,
}

impl Serialize for XWingPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        XWingPublicKeyWireRef {
            purpose: self.purpose,
            bytes: self.raw.as_slice(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for XWingPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = XWingPublicKeyWireOwned::deserialize(deserializer)?;
        Self::from_bytes(wire.purpose, &wire.bytes).map_err(de::Error::custom)
    }
}

impl XWingPublicKey {
    /// Validate and wrap a 1,216-byte RFC X-Wing public key bound to `purpose`.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidPublicKeyLength`], [`RelayCryptoError::InvalidPublicKey`],
    /// or [`RelayCryptoError::NonContributoryPublicKey`] if the key is malformed or carries a
    /// low-order X25519 torsion point.
    pub fn from_bytes(
        purpose: XWingKeyPurpose,
        bytes: &[u8],
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let Ok(arr): Result<[u8; XWING_PUBLIC_KEY_BYTES], _> = bytes.try_into() else {
            return Err(RelayCryptoError::InvalidPublicKeyLength {
                actual: bytes.len(),
            });
        };
        let _validated = <XWingRejectNonContrib as hpke::Kem>::PublicKey::from_bytes(&arr)
            .map_err(|source| RelayCryptoError::InvalidPublicKey { source })?;
        validate_contributory_x25519_pk(&arr)?;
        Ok(Self::from_validated_array(purpose, Box::new(arr)))
    }

    fn from_validated_array(
        purpose: XWingKeyPurpose,
        raw: Box<[u8; XWING_PUBLIC_KEY_BYTES]>,
    ) -> Self {
        let key_hash = compute_recipient_key_hash(purpose, &raw);
        let mut id_bytes = [0u8; XWING_KEY_ID_BYTES];
        id_bytes.copy_from_slice(&key_hash[..XWING_KEY_ID_BYTES]);
        Self {
            purpose,
            key_hash,
            key_id: XWingKeyId { bytes: id_bytes },
            raw,
        }
    }

    /// Cryptographic purpose bound to this public key.
    #[must_use]
    pub const fn purpose(&self) -> XWingKeyPurpose {
        self.purpose
    }

    /// Compact 16-byte wire key identifier (`key_hash[0..16]`).
    #[must_use]
    pub const fn key_id(&self) -> XWingKeyId {
        self.key_id
    }

    /// Full 32-byte domain-separated `BLAKE3-256` recipient key fingerprint.
    #[must_use]
    pub const fn key_hash(&self) -> &[u8; KEY_HASH_BYTES] {
        &self.key_hash
    }

    /// Borrow the exact 1,216-byte RFC X-Wing public key representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_BYTES] {
        &self.raw
    }

    fn to_hpke_public_key<E: core::error::Error>(
        &self,
    ) -> Result<<XWingRejectNonContrib as hpke::Kem>::PublicKey, RelayCryptoError<E>> {
        <XWingRejectNonContrib as hpke::Kem>::PublicKey::from_bytes(self.raw.as_slice())
            .map_err(|source| RelayCryptoError::InvalidPublicKey { source })
    }
}

struct ZeroizingXWingPrivateKey {
    inner: Option<<XWingRejectNonContrib as hpke::Kem>::PrivateKey>,
}

impl Zeroize for ZeroizingXWingPrivateKey {
    fn zeroize(&mut self) {
        // Dropping `PrivateKeyRejectNonContrib` runs `x_wing::DecapsulationKey::drop`
        // which zeroizes its internal 32-byte decapsulation seed in place.
        self.inner = None;
    }
}

/// X-Wing private/public encryption keypair with heap-allocated [`SecretBox`] secret storage
/// and [`ZeroizeOnDrop`] memory hygiene.
///
/// Intentionally does not implement `Clone` or `Serialize`, and redacts secrets in `Debug`.
pub struct XWingKeyPair {
    seed: SecretBox<[u8; XWING_SEED_BYTES]>,
    sk: SecretBox<ZeroizingXWingPrivateKey>,
    public_key: XWingPublicKey,
}

impl ZeroizeOnDrop for XWingKeyPair {}

impl fmt::Debug for XWingKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingKeyPair")
            .field("purpose", &self.public_key.purpose)
            .field("key_id", &self.public_key.key_id)
            .field("secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl XWingKeyPair {
    /// Derive a purpose-separated X-Wing keypair from `seed` via RFC 9180 `DeriveKeyPair`.
    ///
    /// Uses `BLAKE3-256("selo.xwing.seed.v1\0" || purpose_tag || seed)` so `RelayEnvelope`
    /// and `PushTeaser` keypairs derived from the same [`SecretSeed`] are cryptographically
    /// independent.
    #[must_use]
    pub fn from_seed(purpose: XWingKeyPurpose, seed: SecretSeed) -> Self {
        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        hasher.update(SEED_DERIVE_DOMAIN);
        hasher.update(&[purpose.tag()]);
        hasher.update(seed.expose());
        let mut xof = Zeroizing::new(hasher.finalize_xof());
        let derived = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            xof.fill(dst);
        });
        drop(xof);
        drop(hasher);
        drop(seed);

        let (sk_standard, _pk_standard) = XWing::derive_keypair(derived.expose_secret());
        let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            sk_standard.write_exact(dst);
        });
        drop(sk_standard);
        drop(derived);

        Self::from_seed_box(purpose, seed_box)
    }

    /// Construct directly from a raw 32-byte RFC X-Wing decapsulation key seed
    /// (matching Apple `CryptoKit` `XWing.PrivateKey(seedRepresentation:)`).
    #[must_use]
    pub fn from_xwing_seed(purpose: XWingKeyPurpose, seed: SecretSeed) -> Self {
        let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            dst.copy_from_slice(seed.expose());
        });
        drop(seed);
        Self::from_seed_box(purpose, seed_box)
    }

    /// Generate a fresh X-Wing keypair from an explicit sans-IO cryptographic RNG.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::Custody`] if `csprng` produces an all-zero 32-byte seed.
    pub fn generate<R: CryptoRng>(
        purpose: XWingKeyPurpose,
        csprng: &mut R,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let raw_box = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            csprng.fill_bytes(dst);
        });
        let seed = SecretSeed::from_secret_box(raw_box)
            .map_err(|source| RelayCryptoError::Custody { source })?;
        Ok(Self::from_seed(purpose, seed))
    }

    /// Explicit opt-in heap-to-heap export of the 32-byte RFC X-Wing decapsulation seed inside
    /// [`SecretBox`] for encrypted persistence (iOS Keychain Access Group / Android Keystore).
    #[must_use]
    pub fn export_xwing_seed(&self) -> SecretBox<[u8; XWING_SEED_BYTES]> {
        SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            dst.copy_from_slice(self.seed.expose_secret());
        })
    }

    /// Cryptographic purpose bound to this keypair.
    #[must_use]
    pub const fn purpose(&self) -> XWingKeyPurpose {
        self.public_key.purpose
    }

    /// Compact 16-byte wire key identifier.
    #[must_use]
    pub const fn key_id(&self) -> XWingKeyId {
        self.public_key.key_id
    }

    /// Borrow the corresponding validated [`XWingPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &XWingPublicKey {
        &self.public_key
    }

    fn from_seed_box(
        purpose: XWingKeyPurpose,
        seed_box: SecretBox<[u8; XWING_SEED_BYTES]>,
    ) -> Self {
        let sk_inner =
            <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(seed_box.expose_secret())
                .ok();
        let mut pk_bytes = Box::new([0u8; XWING_PUBLIC_KEY_BYTES]);
        if let Some(ref sk_ref) = sk_inner {
            let pk = XWingRejectNonContrib::sk_to_pk(sk_ref);
            pk.write_exact(pk_bytes.as_mut_slice());
        }
        let public_key = XWingPublicKey::from_validated_array(purpose, pk_bytes);
        let sk = SecretBox::new(Box::new(ZeroizingXWingPrivateKey { inner: sk_inner }));
        Self {
            seed: seed_box,
            sk,
            public_key,
        }
    }

    fn private_key(
        &self,
    ) -> Result<&<XWingRejectNonContrib as hpke::Kem>::PrivateKey, RelayCryptoError<Infallible>>
    {
        self.sk
            .expose_secret()
            .inner
            .as_ref()
            .ok_or(RelayCryptoError::HpkeOpen {
                source: hpke::HpkeError::DecapError,
            })
    }
}

/// One versioned (`version >= 1`) key slot inside an [`XWingEncryptionKeyring`].
pub struct XWingKeySlot {
    version: u64,
    key_pair: XWingKeyPair,
}

impl ZeroizeOnDrop for XWingKeySlot {}

impl fmt::Debug for XWingKeySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingKeySlot")
            .field("version", &self.version)
            .field("key_pair", &self.key_pair)
            .finish()
    }
}

impl XWingKeySlot {
    /// Construct a validated key slot (`version >= 1`).
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidKeyVersion`] if `version == 0`.
    pub fn new(version: u64, key_pair: XWingKeyPair) -> Result<Self, RelayCryptoError<Infallible>> {
        if version == 0 {
            return Err(RelayCryptoError::InvalidKeyVersion);
        }
        Ok(Self { version, key_pair })
    }

    /// Monotonic slot version (`>= 1`).
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Cryptographic purpose bound to this slot's keypair.
    #[must_use]
    pub const fn purpose(&self) -> XWingKeyPurpose {
        self.key_pair.purpose()
    }

    /// Compact 16-byte wire key identifier.
    #[must_use]
    pub const fn key_id(&self) -> XWingKeyId {
        self.key_pair.key_id()
    }

    /// Borrow this slot's validated [`XWingPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &XWingPublicKey {
        self.key_pair.public_key()
    }

    /// Borrow this slot's [`XWingKeyPair`].
    #[must_use]
    pub const fn key_pair(&self) -> &XWingKeyPair {
        &self.key_pair
    }
}

/// Outcome of retiring the previous key slot from [`XWingEncryptionKeyring`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirePreviousOutcome {
    /// Dropped and zeroized the previous key slot.
    Retired {
        /// Version number of the retired slot.
        version: u64,
        /// Key ID of the retired slot.
        key_id: XWingKeyId,
    },
    /// No previous key slot was present.
    AlreadyEmpty,
}

/// Key slot that successfully decrypted a sealed Relay envelope or Push teaser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecryptionKeySlot {
    /// Decrypted with the current active key slot.
    Active {
        /// Active key version.
        version: u64,
        /// Active key ID.
        key_id: XWingKeyId,
    },
    /// Decrypted with the retiring previous key slot (in-flight rotation overlap).
    Previous {
        /// Previous key version.
        version: u64,
        /// Previous key ID.
        key_id: XWingKeyId,
    },
}

/// Versioned `(active, previous)` X-Wing keyring supporting zero-drop in-flight key rotation
/// and explicit forward-secrecy retirement (HLD §4.2, §5.2).
pub struct XWingEncryptionKeyring {
    purpose: XWingKeyPurpose,
    active: XWingKeySlot,
    previous: Option<XWingKeySlot>,
}

impl ZeroizeOnDrop for XWingEncryptionKeyring {}

impl fmt::Debug for XWingEncryptionKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingEncryptionKeyring")
            .field("purpose", &self.purpose)
            .field("active", &self.active)
            .field("previous", &self.previous)
            .finish()
    }
}

impl XWingEncryptionKeyring {
    /// Initialize a fresh keyring at version `1` with `active_key` and no previous key.
    #[must_use]
    pub fn new(active_key: XWingKeyPair) -> Self {
        let purpose = active_key.purpose();
        Self {
            purpose,
            active: XWingKeySlot {
                version: 1,
                key_pair: active_key,
            },
            previous: None,
        }
    }

    /// Rehydrate a persisted `(active, previous)` keyring (e.g., from iOS Keychain or Android
    /// Keystore) while enforcing matching purposes, strictly monotonic versions, and distinct keys.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::KeyPurposeMismatch`], [`RelayCryptoError::InvalidKeyVersion`],
    /// or [`RelayCryptoError::DuplicateKeyInRotation`] if slot invariants are violated.
    pub fn from_slots(
        active: XWingKeySlot,
        previous: Option<XWingKeySlot>,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let purpose = active.purpose();
        if let Some(ref prev) = previous {
            if prev.purpose() != purpose {
                return Err(RelayCryptoError::KeyPurposeMismatch {
                    expected: purpose,
                    actual: prev.purpose(),
                });
            }
            if prev.version() >= active.version() {
                return Err(RelayCryptoError::InvalidKeyVersion);
            }
            if bool::from(prev.key_id().ct_eq(&active.key_id())) {
                return Err(RelayCryptoError::DuplicateKeyInRotation);
            }
        }
        Ok(Self {
            purpose,
            active,
            previous,
        })
    }

    /// Cryptographic purpose enforced by this keyring.
    #[must_use]
    pub const fn purpose(&self) -> XWingKeyPurpose {
        self.purpose
    }

    /// Current active slot version (`>= 1`).
    #[must_use]
    pub const fn active_version(&self) -> u64 {
        self.active.version()
    }

    /// Current active key identifier.
    #[must_use]
    pub const fn active_key_id(&self) -> XWingKeyId {
        self.active.key_id()
    }

    /// Current active [`XWingPublicKey`].
    #[must_use]
    pub const fn active_public_key(&self) -> &XWingPublicKey {
        self.active.public_key()
    }

    /// Previous retiring slot version, if any.
    #[must_use]
    pub fn previous_version(&self) -> Option<u64> {
        self.previous.as_ref().map(XWingKeySlot::version)
    }

    /// Previous retiring key identifier, if any.
    #[must_use]
    pub fn previous_key_id(&self) -> Option<XWingKeyId> {
        self.previous.as_ref().map(XWingKeySlot::key_id)
    }

    /// Previous retiring [`XWingPublicKey`], if any.
    #[must_use]
    pub fn previous_public_key(&self) -> Option<&XWingPublicKey> {
        self.previous.as_ref().map(XWingKeySlot::public_key)
    }

    /// Borrow the active [`XWingKeySlot`].
    #[must_use]
    pub const fn active_slot(&self) -> &XWingKeySlot {
        &self.active
    }

    /// Borrow the previous retiring [`XWingKeySlot`], if any.
    #[must_use]
    pub const fn previous_slot(&self) -> Option<&XWingKeySlot> {
        self.previous.as_ref()
    }

    /// Rotate `active` -> `previous` (dropping and zeroizing any older grandparent key) and
    /// install `new_key` at `active_version() + 1`.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::KeyPurposeMismatch`], [`RelayCryptoError::DuplicateKeyInRotation`],
    /// or [`RelayCryptoError::VersionOverflow`].
    pub fn rotate(&mut self, new_key: XWingKeyPair) -> Result<u64, RelayCryptoError<Infallible>> {
        if new_key.purpose() != self.purpose {
            return Err(RelayCryptoError::KeyPurposeMismatch {
                expected: self.purpose,
                actual: new_key.purpose(),
            });
        }
        let matches_active = bool::from(new_key.key_id().ct_eq(&self.active.key_id()));
        let matches_previous = self
            .previous
            .as_ref()
            .is_some_and(|prev| bool::from(new_key.key_id().ct_eq(&prev.key_id())));
        if matches_active || matches_previous {
            return Err(RelayCryptoError::DuplicateKeyInRotation);
        }
        let next_version = self
            .active
            .version
            .checked_add(1)
            .ok_or(RelayCryptoError::VersionOverflow)?;
        let next_slot = XWingKeySlot {
            version: next_version,
            key_pair: new_key,
        };
        let old_active = core::mem::replace(&mut self.active, next_slot);
        self.previous = Some(old_active);
        Ok(next_version)
    }

    /// Drop and zeroize the retiring `previous` key slot once the overlap window closes.
    pub fn retire_previous(&mut self) -> RetirePreviousOutcome {
        match self.previous.take() {
            Some(prev) => RetirePreviousOutcome::Retired {
                version: prev.version(),
                key_id: prev.key_id(),
            },
            None => RetirePreviousOutcome::AlreadyEmpty,
        }
    }

    fn resolve_key_slot(
        &self,
        key_id: XWingKeyId,
    ) -> Result<ResolvedKeySlot<'_>, RelayCryptoError<Infallible>> {
        if bool::from(self.active.key_id().ct_eq(&key_id)) {
            return Ok(ResolvedKeySlot {
                slot: &self.active,
                descriptor: DecryptionKeySlot::Active {
                    version: self.active.version(),
                    key_id: self.active.key_id(),
                },
            });
        }
        if let Some(ref prev) = self.previous
            && bool::from(prev.key_id().ct_eq(&key_id))
        {
            return Ok(ResolvedKeySlot {
                slot: prev,
                descriptor: DecryptionKeySlot::Previous {
                    version: prev.version(),
                    key_id: prev.key_id(),
                },
            });
        }
        Err(RelayCryptoError::UnknownRecipientKey { key_id })
    }
}

struct ResolvedKeySlot<'a> {
    slot: &'a XWingKeySlot,
    descriptor: DecryptionKeySlot,
}

/// Canonical deterministic Relay command identifier wrapping a KERI `Said<'static>` (HLD §5.2).
///
/// Never derived from raw signature bytes or ciphertext; safe for `ProcessedCommands` dedup rings.
#[derive(Clone, Debug, Eq)]
pub struct CommandId {
    said: Said<'static>,
}

impl Ord for CommandId {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.said.as_matter();
        let b = other.said.as_matter();
        a.code()
            .as_str()
            .cmp(b.code().as_str())
            .then_with(|| a.soft().cmp(b.soft()))
            .then_with(|| a.raw().cmp(b.raw()))
    }
}

impl PartialOrd for CommandId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for CommandId {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Hash for CommandId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let matter = self.said.as_matter();
        matter.code().as_str().hash(state);
        matter.soft().hash(state);
        matter.raw().hash(state);
    }
}

#[derive(Serialize)]
struct CommandIdWireRef {
    said: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandIdWireOwned {
    said: String,
}

impl Serialize for CommandId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        CommandIdWireRef {
            said: self.to_qb64(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CommandId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CommandIdWireOwned::deserialize(deserializer)?;
        Self::from_qb64(&wire.said).map_err(de::Error::custom)
    }
}

impl CommandId {
    /// Wrap an already-validated KERI [`Said<'static>`].
    #[must_use]
    pub const fn from_said(said: Said<'static>) -> Self {
        Self { said }
    }

    /// Parse a canonical CESR qb64 SAID string into a [`CommandId`].
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidCommandId`] if `qb64` is malformed or non-canonical.
    pub fn from_qb64(qb64: &str) -> Result<Self, RelayCryptoError<Infallible>> {
        let said = parse_said_qb64(qb64).ok_or(RelayCryptoError::InvalidCommandId)?;
        Ok(Self { said })
    }

    /// Deterministically derive a canonical `BLAKE3-256` (`E...`) [`CommandId`] over
    /// `(sender_aid, recipient_aid, command_bytes)` using domain-separated length-prefixed framing.
    ///
    /// Callers must include per-invocation uniqueness inside `command_bytes` so downstream
    /// `ProcessedCommands` rings deduplicate retries without collapsing distinct invocations.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidContextEncoding`] or [`RelayCryptoError::KeyEncoding`].
    pub fn derive(
        sender_aid: &Identifier<'_>,
        recipient_aid: &Identifier<'_>,
        command_bytes: &[u8],
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let sender_qb64 = identifier_to_qb64(sender_aid);
        let recipient_qb64 = identifier_to_qb64(recipient_aid);
        let sender_len = u16::try_from(sender_qb64.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidContextEncoding)?;
        let recipient_len = u16::try_from(recipient_qb64.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidContextEncoding)?;
        let cmd_len = u64::try_from(command_bytes.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidContextEncoding)?;

        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        hasher.update(COMMAND_ID_DOMAIN);
        hasher.update(&sender_len.to_be_bytes());
        hasher.update(sender_qb64.as_bytes());
        hasher.update(&recipient_len.to_be_bytes());
        hasher.update(recipient_qb64.as_bytes());
        hasher.update(&cmd_len.to_be_bytes());
        hasher.update(command_bytes);
        let raw_hash = hasher.finalize();
        drop(hasher);

        let matter = MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(Cow::Owned(raw_hash.as_bytes().to_vec()))
            .map_err(|source| RelayCryptoError::KeyEncoding {
                source: MatterBuildError::Parsing(source),
            })?
            .build()
            .map_err(|source| RelayCryptoError::KeyEncoding { source })?;
        Ok(Self {
            said: Said::from_matter(matter),
        })
    }

    /// Borrow the underlying KERI [`Said`].
    #[must_use]
    pub const fn as_said(&self) -> &Said<'static> {
        &self.said
    }

    /// Encode this command identifier as its canonical CESR qb64 string.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        self.said.as_matter().to_qb64()
    }
}

/// HPKE AAD and sender-signature routing context binding
/// `(sender_aid, recipient_aid, command_id, wake_class)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeContext {
    sender_aid: Identifier<'static>,
    recipient_aid: Identifier<'static>,
    command_id: CommandId,
    wake_class: WakeClass,
}

#[derive(Serialize)]
struct EnvelopeContextWireRef {
    sender_aid: String,
    recipient_aid: String,
    command_id: String,
    wake_class: WakeClass,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeContextWireOwned {
    sender_aid: String,
    recipient_aid: String,
    command_id: String,
    wake_class: WakeClass,
}

impl Serialize for EnvelopeContext {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EnvelopeContextWireRef {
            sender_aid: identifier_to_qb64(&self.sender_aid),
            recipient_aid: identifier_to_qb64(&self.recipient_aid),
            command_id: self.command_id.to_qb64(),
            wake_class: self.wake_class,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EnvelopeContext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = EnvelopeContextWireOwned::deserialize(deserializer)?;
        Self::from_qb64(
            &wire.sender_aid,
            &wire.recipient_aid,
            &wire.command_id,
            wire.wake_class,
        )
        .map_err(de::Error::custom)
    }
}

impl EnvelopeContext {
    /// Construct an [`EnvelopeContext`] from typed KERI identifiers, [`CommandId`], and [`WakeClass`].
    #[must_use]
    pub const fn new(
        sender_aid: Identifier<'static>,
        recipient_aid: Identifier<'static>,
        command_id: CommandId,
        wake_class: WakeClass,
    ) -> Self {
        Self {
            sender_aid,
            recipient_aid,
            command_id,
            wake_class,
        }
    }

    /// Parse an [`EnvelopeContext`] from canonical CESR qb64 strings (used directly in iOS NSE /
    /// Android FCM and `selo-bombay` boundaries).
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::InvalidContextEncoding`] or [`RelayCryptoError::InvalidCommandId`].
    pub fn from_qb64(
        sender_aid: &str,
        recipient_aid: &str,
        command_id: &str,
        wake_class: WakeClass,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let sender =
            parse_identifier_qb64(sender_aid).ok_or(RelayCryptoError::InvalidContextEncoding)?;
        let recipient =
            parse_identifier_qb64(recipient_aid).ok_or(RelayCryptoError::InvalidContextEncoding)?;
        let command = CommandId::from_qb64(command_id)?;
        Ok(Self {
            sender_aid: sender,
            recipient_aid: recipient,
            command_id: command,
            wake_class,
        })
    }

    /// Sender KERI AID (`sender_aid`).
    #[must_use]
    pub const fn sender_aid(&self) -> &Identifier<'static> {
        &self.sender_aid
    }

    /// Recipient KERI AID (`recipient_aid`).
    #[must_use]
    pub const fn recipient_aid(&self) -> &Identifier<'static> {
        &self.recipient_aid
    }

    /// Canonical deterministic command identifier (`command_id`).
    #[must_use]
    pub const fn command_id(&self) -> &CommandId {
        &self.command_id
    }

    /// Closed mobile wake classification (`wake_class`).
    #[must_use]
    pub const fn wake_class(&self) -> WakeClass {
        self.wake_class
    }
}

/// Parse and validate a non-transferable basic prefix (`B...` / `1AAI...`, HLD §2.3) from qb64.
///
/// Rejects transferable basic prefixes (`D...` / `1AAJ...`) and self-addressing prefixes (`E...`).
///
/// # Errors
/// Returns [`RelayCryptoError::InvalidContextEncoding`] or
/// [`RelayCryptoError::TransferableBasicPrefixRequiresKel`].
pub fn parse_non_transferable_basic_prefix(
    qb64: &str,
) -> Result<BasicPrefix<'static>, RelayCryptoError<Infallible>> {
    if !is_cesr_qb64_ascii(qb64.as_bytes()) {
        return Err(RelayCryptoError::InvalidContextEncoding);
    }
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;
    let narrowed = matter
        .narrow::<VerKeyCode>()
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;
    if narrowed.to_qb64() != qb64 {
        return Err(RelayCryptoError::InvalidContextEncoding);
    }
    if narrowed.code().is_transferable() {
        return Err(RelayCryptoError::TransferableBasicPrefixRequiresKel);
    }
    Ok(BasicPrefix::from_matter(narrowed.into_static()))
}

/// Sender signing capability paired with its active KERI key index (single-signer scope;
/// multisig senders use [`envelope_signing_transcript`] + [`seal_relay_with_signatures`] or
/// [`seal_push_teaser_with_signatures`]).
pub struct SenderSigningSlot<'a, S: Signer> {
    signer: &'a S,
    key_index: u32,
    expected_aid: Option<Identifier<'static>>,
}

impl<'a, S: Signer> SenderSigningSlot<'a, S> {
    /// Sign using key index `0` (standard single-key controller or basic prefix).
    #[must_use]
    pub const fn single_key(signer: &'a S) -> Self {
        Self {
            signer,
            key_index: 0,
            expected_aid: None,
        }
    }

    /// Sign using an explicit active key index `key_index`.
    #[must_use]
    pub const fn at_index(signer: &'a S, key_index: u32) -> Self {
        Self {
            signer,
            key_index,
            expected_aid: None,
        }
    }

    /// Locate `signer`'s active verifying key inside `sender_kel` and latch `sender_kel`'s AID
    /// so `seal_*` fails fast if `context.sender_aid()` disagrees.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::Signer`] or [`RelayCryptoError::SenderKeyNotActive`].
    pub fn from_verified_kel(
        signer: &'a S,
        sender_kel: &VerifiedKel,
    ) -> Result<Self, RelayCryptoError<S::Error>> {
        let vk = signer
            .current_verifying_key()
            .map_err(|source| RelayCryptoError::Signer { source })?;
        let position = sender_kel
            .state()
            .keys()
            .iter()
            .position(|candidate| candidate.to_qb64b() == vk.to_qb64b())
            .ok_or(RelayCryptoError::SenderKeyNotActive)?;
        let key_index = u32::try_from(position)
            .ok()
            .ok_or(RelayCryptoError::SenderKeyNotActive)?;
        Ok(Self {
            signer,
            key_index,
            expected_aid: Some(sender_kel.state().prefix().clone().into_static()),
        })
    }
}

/// Verified sender KERI authority used to authenticate inner signatures on open.
///
/// # Trust Scope
/// `VerifiedKel` authenticates inner signatures against the terminal key state of the supplied
/// KEL; because `selo-core` is stateless, callers own KEL completeness, freshness, and witness
/// policy verification (`selo_verify::Verifier`) to prevent replay of truncated pre-rotation KELs.
/// `BasicPrefix` accepts **only non-transferable** prefixes (`B...` / `1AAI...`, HLD §2.3) and
/// fails closed with [`RelayCryptoError::TransferableBasicPrefixRequiresKel`] on transferable
/// prefixes (`D...` / `1AAJ...`); callers own `deployment_roots` / TOFU pinning.
#[derive(Clone, Copy, Debug)]
pub enum SenderAuthority<'a> {
    /// Transferable AID authenticated via a verified KEL (`selo-verify`).
    VerifiedKel(&'a VerifiedKel),
    /// Non-transferable basic prefix (`B...` / `1AAI...`, HLD §2.3).
    BasicPrefix(&'a BasicPrefix<'a>),
}

impl<'a> From<&'a VerifiedKel> for SenderAuthority<'a> {
    fn from(kel: &'a VerifiedKel) -> Self {
        Self::VerifiedKel(kel)
    }
}

impl<'a> From<&'a BasicPrefix<'a>> for SenderAuthority<'a> {
    fn from(prefix: &'a BasicPrefix<'a>) -> Self {
        Self::BasicPrefix(prefix)
    }
}

/// Validated opaque wire bytes of a sealed Relay envelope (`MIN_SEALED_WIRE_BYTES..=1 MiB`).
///
/// Deserialization fails closed via [`Self::from_bytes`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SealedRelayEnvelope {
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedBytesWire {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for SealedRelayEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SealedBytesWire::deserialize(deserializer)?;
        Self::from_bytes(wire.bytes).map_err(de::Error::custom)
    }
}

impl SealedRelayEnvelope {
    /// Validate outer sealed Relay envelope wire bytes.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::WireFrameTooShort`], [`RelayCryptoError::RelayEnvelopeTooLarge`],
    /// [`RelayCryptoError::UnsupportedWireVersion`], or [`RelayCryptoError::WirePurposeMismatch`].
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, RelayCryptoError<Infallible>> {
        validate_outer_wire(
            &bytes,
            XWingKeyPurpose::RelayEnvelope,
            MAX_RELAY_ENVELOPE_WIRE_BYTES,
        )?;
        Ok(Self { bytes })
    }

    /// Borrow the exact sealed wire bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the envelope into its exact sealed wire bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Recipient 16-byte wire key identifier from the outer header.
    #[must_use]
    pub fn recipient_key_id(&self) -> XWingKeyId {
        extract_wire_key_id(&self.bytes)
    }

    /// Borrow the 1,120-byte RFC X-Wing encapsulated key from the outer header.
    #[must_use]
    pub fn encapped_key_bytes(&self) -> &[u8; XWING_ENCAPPED_KEY_BYTES] {
        extract_wire_encapped_key(&self.bytes)
    }

    /// Borrow the `AES-256-GCM` ciphertext + 16-byte tag bytes.
    #[must_use]
    pub fn ciphertext_bytes(&self) -> &[u8] {
        &self.bytes[OUTER_HEADER_BYTES..]
    }
}

/// Validated opaque wire bytes of a sealed Push Teaser (`MIN_SEALED_WIRE_BYTES..=2 KiB`).
///
/// Distinct from [`SealedRelayEnvelope`]; strictly enforces the `<= 2,048`-byte wire ceiling
/// required for inline APNs/FCM delivery (HLD §5.2). Deserialization fails closed via
/// [`Self::from_bytes`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SealedPushTeaser {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for SealedPushTeaser {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SealedBytesWire::deserialize(deserializer)?;
        Self::from_bytes(wire.bytes).map_err(de::Error::custom)
    }
}

impl SealedPushTeaser {
    /// Validate outer sealed Push Teaser wire bytes (`<= 2 KiB`).
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::WireFrameTooShort`], [`RelayCryptoError::PushTeaserTooLarge`],
    /// [`RelayCryptoError::UnsupportedWireVersion`], or [`RelayCryptoError::WirePurposeMismatch`].
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, RelayCryptoError<Infallible>> {
        validate_outer_wire(
            &bytes,
            XWingKeyPurpose::PushTeaser,
            MAX_PUSH_TEASER_WIRE_BYTES,
        )?;
        Ok(Self { bytes })
    }

    /// Borrow the exact sealed wire bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the teaser into its exact sealed wire bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Recipient 16-byte wire key identifier from the outer header.
    #[must_use]
    pub fn recipient_key_id(&self) -> XWingKeyId {
        extract_wire_key_id(&self.bytes)
    }

    /// Borrow the 1,120-byte RFC X-Wing encapsulated key from the outer header.
    #[must_use]
    pub fn encapped_key_bytes(&self) -> &[u8; XWING_ENCAPPED_KEY_BYTES] {
        extract_wire_encapped_key(&self.bytes)
    }

    /// Borrow the `AES-256-GCM` ciphertext + 16-byte tag bytes.
    #[must_use]
    pub fn ciphertext_bytes(&self) -> &[u8] {
        &self.bytes[OUTER_HEADER_BYTES..]
    }
}

/// Decrypted and sender-authenticated Relay envelope (`ZeroizeOnDrop`, redacted `Debug`).
pub struct OpenedRelayEnvelope {
    plaintext: Zeroizing<Vec<u8>>,
    context: EnvelopeContext,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

impl ZeroizeOnDrop for OpenedRelayEnvelope {}

impl fmt::Debug for OpenedRelayEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedRelayEnvelope")
            .field("plaintext_len", &self.plaintext.len())
            .field("context", &self.context)
            .field("decrypted_with", &self.decrypted_with)
            .field("verified_signature_count", &self.verified_signature_count)
            .finish()
    }
}

impl OpenedRelayEnvelope {
    /// Borrow the authenticated plaintext bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Consume into the owned [`Zeroizing<Vec<u8>>`] plaintext buffer without copying.
    #[must_use]
    pub fn into_plaintext(self) -> Zeroizing<Vec<u8>> {
        self.plaintext
    }

    /// Authenticated [`EnvelopeContext`] bound to HPKE AAD and the sender's KERI signature.
    #[must_use]
    pub const fn context(&self) -> &EnvelopeContext {
        &self.context
    }

    /// Keyring slot (`Active` or `Previous`) that decrypted this envelope.
    #[must_use]
    pub const fn decrypted_with(&self) -> DecryptionKeySlot {
        self.decrypted_with
    }

    /// Count of distinct verified KERI controller key indices (`u32`) authenticating this envelope.
    #[must_use]
    pub const fn verified_signature_count(&self) -> usize {
        self.verified_signature_count
    }
}

/// Decrypted and sender-authenticated Push Teaser (`ZeroizeOnDrop`, redacted `Debug`).
pub struct OpenedPushTeaser {
    plaintext: Zeroizing<Vec<u8>>,
    context: EnvelopeContext,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

impl ZeroizeOnDrop for OpenedPushTeaser {}

impl fmt::Debug for OpenedPushTeaser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedPushTeaser")
            .field("plaintext_len", &self.plaintext.len())
            .field("context", &self.context)
            .field("decrypted_with", &self.decrypted_with)
            .field("verified_signature_count", &self.verified_signature_count)
            .finish()
    }
}

impl OpenedPushTeaser {
    /// Borrow the authenticated teaser plaintext bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Consume into the owned [`Zeroizing<Vec<u8>>`] plaintext buffer without copying.
    #[must_use]
    pub fn into_plaintext(self) -> Zeroizing<Vec<u8>> {
        self.plaintext
    }

    /// Authenticated [`EnvelopeContext`] bound to HPKE AAD and the sender's KERI signature.
    #[must_use]
    pub const fn context(&self) -> &EnvelopeContext {
        &self.context
    }

    /// Keyring slot (`Active` or `Previous`) that decrypted this teaser.
    #[must_use]
    pub const fn decrypted_with(&self) -> DecryptionKeySlot {
        self.decrypted_with
    }

    /// Count of distinct verified KERI controller key indices (`u32`) authenticating this teaser.
    #[must_use]
    pub const fn verified_signature_count(&self) -> usize {
        self.verified_signature_count
    }
}

/// Compute the canonical sender signing transcript for multisig or external HSM co-signing.
///
/// # Errors
/// Returns [`RelayCryptoError::KeyPurposeMismatch`] or [`RelayCryptoError::InvalidContextEncoding`].
pub fn envelope_signing_transcript(
    purpose: XWingKeyPurpose,
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<Infallible>> {
    if recipient_key.purpose() != purpose {
        return Err(RelayCryptoError::KeyPurposeMismatch {
            expected: purpose,
            actual: recipient_key.purpose(),
        });
    }
    build_signing_transcript(purpose, context, recipient_key.key_hash(), plaintext)
}

/// Sign and seal an arbitrary-size (up to 1 MiB) Relay envelope using RFC 9180 HPKE
/// `XWingRejectNonContrib + HkdfSha256 + AesGcm256` with KERI sender-signed inner authentication.
///
/// # Errors
/// Returns [`RelayCryptoError`] if key purpose mismatches, sender AID disagrees with a latched
/// KEL or non-transferable basic prefix, wire size exceeds 1 MiB, signing fails, or HPKE fails.
pub fn seal_relay<S: Signer, R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedRelayEnvelope, RelayCryptoError<S::Error>> {
    let bytes = seal_with_signer(
        XWingKeyPurpose::RelayEnvelope,
        MAX_RELAY_ENVELOPE_WIRE_BYTES,
        context,
        recipient_key,
        sender,
        plaintext,
        csprng,
    )?;
    Ok(SealedRelayEnvelope { bytes })
}

/// Seal a Relay envelope using pre-collected KERI indexed signatures over
/// [`envelope_signing_transcript`] (supports multisig AIDs and external co-signing).
///
/// # Errors
/// Returns [`RelayCryptoError`] if key purpose mismatches, signature count is out of `1..=16`,
/// wire size exceeds 1 MiB, or HPKE sealing fails.
pub fn seal_relay_with_signatures<R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedRelayEnvelope, RelayCryptoError<Infallible>> {
    let bytes = seal_with_pre_signed(
        XWingKeyPurpose::RelayEnvelope,
        MAX_RELAY_ENVELOPE_WIRE_BYTES,
        context,
        recipient_key,
        signatures,
        plaintext,
        csprng,
    )?;
    Ok(SealedRelayEnvelope { bytes })
}

/// Decrypt and sender-authenticate a [`SealedRelayEnvelope`] using `keyring`'s `(active, previous)`
/// slots with constant-time key lookup and zero network I/O.
///
/// # Trust Scope
/// Callers own KEL completeness, freshness, and witness-quorum policy for
/// [`SenderAuthority::VerifiedKel`], and `deployment_roots`/TOFU pinning for
/// [`SenderAuthority::BasicPrefix`].
///
/// # Errors
/// Returns [`RelayCryptoError`] on purpose mismatch, transferable basic prefix, sender AID
/// mismatch, unknown recipient key, HPKE/AEAD failure, malformed inner payload, or failed KERI
/// signature verification.
pub fn open_relay(
    context: &EnvelopeContext,
    keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    sealed: &SealedRelayEnvelope,
) -> Result<OpenedRelayEnvelope, RelayCryptoError<Infallible>> {
    let opened = open_envelope_core(
        XWingKeyPurpose::RelayEnvelope,
        context,
        keyring,
        sender,
        &sealed.bytes,
    )?;
    Ok(OpenedRelayEnvelope {
        plaintext: opened.plaintext,
        context: context.clone(),
        decrypted_with: opened.decrypted_with,
        verified_signature_count: opened.verified_signature_count,
    })
}

/// Sign and seal a `<= 2 KiB` Push Teaser to a recipient's dedicated Push-Decrypt Subkey
/// (`XWingKeyPurpose::PushTeaser`).
///
/// # Errors
/// Returns [`RelayCryptoError::PushTeaserTooLarge`] if the sealed wire frame would exceed
/// `2,048` bytes, or another [`RelayCryptoError`] if key purpose, signing, or HPKE fails.
pub fn seal_push_teaser<S: Signer, R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_push_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedPushTeaser, RelayCryptoError<S::Error>> {
    let bytes = seal_with_signer(
        XWingKeyPurpose::PushTeaser,
        MAX_PUSH_TEASER_WIRE_BYTES,
        context,
        recipient_push_key,
        sender,
        plaintext,
        csprng,
    )?;
    Ok(SealedPushTeaser { bytes })
}

/// Seal a `<= 2 KiB` Push Teaser using pre-collected KERI indexed signatures over
/// [`envelope_signing_transcript`] (supports multisig AIDs and external co-signing).
///
/// # Errors
/// Returns [`RelayCryptoError::PushTeaserTooLarge`] if the sealed wire frame would exceed
/// `2,048` bytes, or another [`RelayCryptoError`] on validation or HPKE failure.
pub fn seal_push_teaser_with_signatures<R: CryptoRng>(
    context: &EnvelopeContext,
    recipient_push_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<SealedPushTeaser, RelayCryptoError<Infallible>> {
    let bytes = seal_with_pre_signed(
        XWingKeyPurpose::PushTeaser,
        MAX_PUSH_TEASER_WIRE_BYTES,
        context,
        recipient_push_key,
        signatures,
        plaintext,
        csprng,
    )?;
    Ok(SealedPushTeaser { bytes })
}

/// Decrypt and sender-authenticate a `<= 2 KiB` [`SealedPushTeaser`] with zero network I/O
/// (runs directly inside iOS Notification Service Extension and Android `FirebaseMessagingService`).
///
/// # Trust Scope
/// Callers own KEL completeness, freshness, and witness-quorum policy for
/// [`SenderAuthority::VerifiedKel`], and `deployment_roots`/TOFU pinning for
/// [`SenderAuthority::BasicPrefix`].
///
/// # Errors
/// Returns [`RelayCryptoError`] on purpose mismatch, transferable basic prefix, sender AID
/// mismatch, unknown recipient key, HPKE/AEAD failure, malformed inner payload, or failed KERI
/// signature verification.
pub fn open_push_teaser(
    context: &EnvelopeContext,
    push_keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    sealed: &SealedPushTeaser,
) -> Result<OpenedPushTeaser, RelayCryptoError<Infallible>> {
    let opened = open_envelope_core(
        XWingKeyPurpose::PushTeaser,
        context,
        push_keyring,
        sender,
        &sealed.bytes,
    )?;
    Ok(OpenedPushTeaser {
        plaintext: opened.plaintext,
        context: context.clone(),
        decrypted_with: opened.decrypted_with,
        verified_signature_count: opened.verified_signature_count,
    })
}

struct OpenedCore {
    plaintext: Zeroizing<Vec<u8>>,
    decrypted_with: DecryptionKeySlot,
    verified_signature_count: usize,
}

fn seal_with_signer<S: Signer, R: CryptoRng>(
    purpose: XWingKeyPurpose,
    max_wire_bytes: usize,
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    sender: &SenderSigningSlot<'_, S>,
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<Vec<u8>, RelayCryptoError<S::Error>> {
    check_key_purpose(purpose, recipient_key.purpose())?;
    // Pre-check plaintext ceiling before hashing or invoking hardware Signer.
    let min_single_sig_wire = MIN_SEALED_WIRE_BYTES.saturating_add(plaintext.len());
    check_wire_upper_bound(purpose, min_single_sig_wire, max_wire_bytes)?;
    validate_sender_signing_slot(context, sender)?;

    let transcript =
        build_signing_transcript(purpose, context, recipient_key.key_hash(), plaintext)?;
    let sig = sender
        .signer
        .sign_indexed(transcript.as_slice(), sender.key_index, None)
        .map_err(|source| RelayCryptoError::Signer { source })?;
    drop(transcript);

    seal_with_pre_signed(
        purpose,
        max_wire_bytes,
        context,
        recipient_key,
        &[sig],
        plaintext,
        csprng,
    )
}

fn validate_sender_signing_slot<S: Signer>(
    context: &EnvelopeContext,
    sender: &SenderSigningSlot<'_, S>,
) -> Result<(), RelayCryptoError<S::Error>> {
    if let Some(ref expected) = sender.expected_aid
        && expected != context.sender_aid()
    {
        return Err(RelayCryptoError::SenderAidMismatch);
    }
    if let Identifier::Basic(prefix) = context.sender_aid()
        && !prefix.as_matter().code().is_transferable()
    {
        if sender.key_index != 0 {
            return Err(RelayCryptoError::SenderKeyNotActive);
        }
        let vk = sender
            .signer
            .current_verifying_key()
            .map_err(|source| RelayCryptoError::Signer { source })?;
        if vk.to_qb64b() != prefix.as_matter().to_qb64b() {
            return Err(RelayCryptoError::SenderAidMismatch);
        }
    }
    Ok(())
}

fn seal_with_pre_signed<E: core::error::Error, R: CryptoRng>(
    purpose: XWingKeyPurpose,
    max_wire_bytes: usize,
    context: &EnvelopeContext,
    recipient_key: &XWingPublicKey,
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    csprng: &mut R,
) -> Result<Vec<u8>, RelayCryptoError<E>> {
    check_key_purpose(purpose, recipient_key.purpose())?;
    if signatures.is_empty() || signatures.len() > MAX_INNER_SIGNATURES {
        return Err(RelayCryptoError::InvalidSignatureCount {
            actual: signatures.len(),
            max: MAX_INNER_SIGNATURES,
        });
    }
    let inner_len = compute_inner_payload_len(signatures, plaintext);
    let expected_wire = OUTER_OVERHEAD_BYTES.saturating_add(inner_len);
    check_wire_upper_bound(purpose, expected_wire, max_wire_bytes)?;
    let inner = encode_inner_payload(signatures, plaintext, inner_len)?;

    let hpke_pk = recipient_key.to_hpke_public_key()?;
    let info = build_hpke_info(purpose, recipient_key.key_hash());
    let aad = build_hpke_aad(purpose, context, recipient_key.key_hash())?;
    let (encapped_key, ciphertext) =
        single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
            &OpModeS::Base,
            &hpke_pk,
            &info,
            inner.as_slice(),
            &aad,
            csprng,
        )
        .map_err(|source| RelayCryptoError::HpkeSeal { source })?;
    drop(inner);

    let total_len = OUTER_HEADER_BYTES.saturating_add(ciphertext.len());
    let mut wire = Vec::with_capacity(total_len);
    wire.push(WIRE_VERSION_V1);
    wire.push(purpose.tag());
    wire.extend_from_slice(recipient_key.key_id().as_bytes());
    let mut encapped_buf = [0u8; XWING_ENCAPPED_KEY_BYTES];
    encapped_key.write_exact(&mut encapped_buf);
    wire.extend_from_slice(&encapped_buf);
    wire.extend_from_slice(&ciphertext);
    Ok(wire)
}

fn open_envelope_core(
    purpose: XWingKeyPurpose,
    context: &EnvelopeContext,
    keyring: &XWingEncryptionKeyring,
    sender: SenderAuthority<'_>,
    wire: &[u8],
) -> Result<OpenedCore, RelayCryptoError<Infallible>> {
    check_key_purpose(purpose, keyring.purpose())?;
    validate_sender_authority_pre_decap(context, sender)?;

    let wire_key_id = extract_wire_key_id(wire);
    let resolved = keyring.resolve_key_slot(wire_key_id)?;
    let recipient_key_hash = resolved.slot.public_key().key_hash();
    let sk = resolved.slot.key_pair().private_key()?;

    let encapped = <XWingRejectNonContrib as hpke::Kem>::EncappedKey::from_bytes(
        extract_wire_encapped_key(wire),
    )
    .map_err(|source| RelayCryptoError::HpkeOpen { source })?;
    let ciphertext = &wire[OUTER_HEADER_BYTES..];
    let tag_split = ciphertext
        .len()
        .checked_sub(HPKE_AEAD_TAG_BYTES)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let (ct_body, tag_bytes) = ciphertext.split_at(tag_split);
    let tag = AeadTag::<AesGcm256>::from_bytes(tag_bytes)
        .map_err(|source| RelayCryptoError::HpkeOpen { source })?;

    let info = build_hpke_info(purpose, recipient_key_hash);
    let aad = build_hpke_aad(purpose, context, recipient_key_hash)?;
    let mut decrypted = Zeroizing::new(ct_body.to_vec());
    single_shot_open_inout_detached::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        sk,
        &encapped,
        &info,
        InOutBuf::from(decrypted.as_mut_slice()),
        &aad,
        &tag,
    )
    .map_err(|source| RelayCryptoError::HpkeOpen { source })?;

    let parsed = parse_inner_payload(decrypted.as_slice())?;
    drop(decrypted);

    let transcript =
        build_signing_transcript(purpose, context, recipient_key_hash, &parsed.plaintext)?;
    let verified_signature_count =
        verify_sender_signatures(sender, transcript.as_slice(), &parsed.signatures)?;
    drop(transcript);

    Ok(OpenedCore {
        plaintext: parsed.plaintext,
        decrypted_with: resolved.descriptor,
        verified_signature_count,
    })
}

fn validate_sender_authority_pre_decap(
    context: &EnvelopeContext,
    sender: SenderAuthority<'_>,
) -> Result<(), RelayCryptoError<Infallible>> {
    match sender {
        SenderAuthority::VerifiedKel(kel) => {
            if kel.state().prefix() != context.sender_aid() {
                return Err(RelayCryptoError::SenderAidMismatch);
            }
            Ok(())
        }
        SenderAuthority::BasicPrefix(prefix) => {
            if prefix.as_matter().code().is_transferable() {
                return Err(RelayCryptoError::TransferableBasicPrefixRequiresKel);
            }
            let expected = Identifier::Basic(prefix.clone().into_static());
            if &expected != context.sender_aid() {
                return Err(RelayCryptoError::SenderAidMismatch);
            }
            Ok(())
        }
    }
}

fn verify_sender_signatures(
    sender: SenderAuthority<'_>,
    transcript: &[u8],
    signatures: &[Siger<'static>],
) -> Result<usize, RelayCryptoError<Infallible>> {
    match sender {
        SenderAuthority::VerifiedKel(kel) => {
            let authority = Authority::new(kel.state().keys(), kel.state().threshold());
            let verified = authority
                .verify(transcript, signatures)
                .map_err(|source| RelayCryptoError::SenderAuthenticationFailed { source })?;
            let distinct_indices: BTreeSet<u32> =
                verified.sigs().iter().map(|sig| sig.index()).collect();
            Ok(distinct_indices.len())
        }
        SenderAuthority::BasicPrefix(prefix) => {
            let vk = VerifyingKey::from_matter(prefix.as_matter().clone().into_static());
            let keys = [vk];
            let threshold = SigningThreshold::Simple(1);
            let authority = Authority::new(&keys, &threshold);
            let verified = authority
                .verify(transcript, signatures)
                .map_err(|source| RelayCryptoError::SenderAuthenticationFailed { source })?;
            let distinct_indices: BTreeSet<u32> =
                verified.sigs().iter().map(|sig| sig.index()).collect();
            Ok(distinct_indices.len())
        }
    }
}

fn compute_recipient_key_hash(
    purpose: XWingKeyPurpose,
    public_key_bytes: &[u8; XWING_PUBLIC_KEY_BYTES],
) -> [u8; KEY_HASH_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(&[purpose.tag()]);
    hasher.update(public_key_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_contributory_x25519_pk(
    public_key_bytes: &[u8; XWING_PUBLIC_KEY_BYTES],
) -> Result<(), RelayCryptoError<Infallible>> {
    let mut x_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&public_key_bytes[XWING_MLKEM_PK_BYTES..]);
    let pk_x = X25519PublicKey::from(x_bytes);
    let scalar = X25519StaticSecret::from(CLAMPED_TWO_POW_254);
    let shared = scalar.diffie_hellman(&pk_x);
    if !shared.was_contributory() {
        return Err(RelayCryptoError::NonContributoryPublicKey);
    }
    Ok(())
}

fn check_key_purpose<E: core::error::Error>(
    expected: XWingKeyPurpose,
    actual: XWingKeyPurpose,
) -> Result<(), RelayCryptoError<E>> {
    if expected != actual {
        return Err(RelayCryptoError::KeyPurposeMismatch { expected, actual });
    }
    Ok(())
}

fn check_wire_upper_bound<E: core::error::Error>(
    purpose: XWingKeyPurpose,
    wire_bytes: usize,
    max_bytes: usize,
) -> Result<(), RelayCryptoError<E>> {
    if wire_bytes > max_bytes {
        return match purpose {
            XWingKeyPurpose::PushTeaser => Err(RelayCryptoError::PushTeaserTooLarge {
                wire_bytes,
                max_bytes,
            }),
            XWingKeyPurpose::RelayEnvelope => Err(RelayCryptoError::RelayEnvelopeTooLarge {
                wire_bytes,
                max_bytes,
            }),
        };
    }
    Ok(())
}

fn validate_outer_wire(
    bytes: &[u8],
    expected_purpose: XWingKeyPurpose,
    max_wire_bytes: usize,
) -> Result<(), RelayCryptoError<Infallible>> {
    if bytes.len() < MIN_SEALED_WIRE_BYTES {
        return Err(RelayCryptoError::WireFrameTooShort {
            actual: bytes.len(),
            min: MIN_SEALED_WIRE_BYTES,
        });
    }
    check_wire_upper_bound(expected_purpose, bytes.len(), max_wire_bytes)?;
    if bytes[0] != WIRE_VERSION_V1 {
        return Err(RelayCryptoError::UnsupportedWireVersion { version: bytes[0] });
    }
    if bytes[1] != expected_purpose.tag() {
        return Err(RelayCryptoError::WirePurposeMismatch {
            expected: expected_purpose,
            actual: bytes[1],
        });
    }
    Ok(())
}

fn extract_wire_key_id(bytes: &[u8]) -> XWingKeyId {
    let mut id = [0u8; XWING_KEY_ID_BYTES];
    id.copy_from_slice(&bytes[2..2 + XWING_KEY_ID_BYTES]);
    XWingKeyId { bytes: id }
}

fn extract_wire_encapped_key(bytes: &[u8]) -> &[u8; XWING_ENCAPPED_KEY_BYTES] {
    let slice = &bytes[2 + XWING_KEY_ID_BYTES..OUTER_HEADER_BYTES];
    // Guaranteed `XWING_ENCAPPED_KEY_BYTES` by `validate_outer_wire` / `MIN_SEALED_WIRE_BYTES`.
    slice.try_into().unwrap_or(&[0u8; XWING_ENCAPPED_KEY_BYTES])
}

fn build_hpke_info(
    purpose: XWingKeyPurpose,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
) -> [u8; 18 + 1 + KEY_HASH_BYTES] {
    let mut info = [0u8; 18 + 1 + KEY_HASH_BYTES];
    info[..18].copy_from_slice(HPKE_INFO_DOMAIN);
    info[18] = purpose.tag();
    info[19..].copy_from_slice(recipient_key_hash);
    info
}

fn build_hpke_aad<E: core::error::Error>(
    purpose: XWingKeyPurpose,
    context: &EnvelopeContext,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
) -> Result<Vec<u8>, RelayCryptoError<E>> {
    let mut aad = Vec::new();
    aad.extend_from_slice(HPKE_AAD_DOMAIN);
    aad.push(purpose.tag());
    append_context_fields(&mut aad, context)?;
    aad.extend_from_slice(recipient_key_hash);
    Ok(aad)
}

fn build_signing_transcript<E: core::error::Error>(
    purpose: XWingKeyPurpose,
    context: &EnvelopeContext,
    recipient_key_hash: &[u8; KEY_HASH_BYTES],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<E>> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new());
    hasher.update(PLAINTEXT_DIGEST_DOMAIN);
    hasher.update(plaintext);
    let mut xof = Zeroizing::new(hasher.finalize_xof());
    let mut pt_digest = Zeroizing::new([0u8; BLAKE3_512_BYTES]);
    xof.fill(pt_digest.as_mut_slice());
    drop(xof);
    drop(hasher);

    let pt_len = u64::try_from(plaintext.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;

    let mut transcript = Zeroizing::new(Vec::new());
    transcript.extend_from_slice(SIGNING_TRANSCRIPT_DOMAIN);
    transcript.push(purpose.tag());
    append_context_fields(&mut transcript, context)?;
    transcript.extend_from_slice(recipient_key_hash);
    transcript.extend_from_slice(&pt_len.to_be_bytes());
    transcript.extend_from_slice(pt_digest.as_slice());
    Ok(transcript)
}

fn identifier_to_qb64(id: &Identifier<'_>) -> String {
    match id {
        Identifier::Basic(prefix) => prefix.as_matter().to_qb64(),
        Identifier::SelfAddressing(said) => said.as_matter().to_qb64(),
    }
}

fn append_context_fields<E: core::error::Error>(
    out: &mut Vec<u8>,
    context: &EnvelopeContext,
) -> Result<(), RelayCryptoError<E>> {
    append_u16_prefixed(out, identifier_to_qb64(context.sender_aid()).as_bytes())?;
    append_u16_prefixed(out, identifier_to_qb64(context.recipient_aid()).as_bytes())?;
    append_u16_prefixed(out, context.command_id().to_qb64().as_bytes())?;
    out.push(wake_class_tag(context.wake_class()));
    Ok(())
}

fn append_u16_prefixed<E: core::error::Error>(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), RelayCryptoError<E>> {
    let len = u16::try_from(bytes.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn compute_inner_payload_len(signatures: &[Siger<'static>], plaintext: &[u8]) -> usize {
    let sig_bytes = signatures.iter().fold(0usize, |acc, sig| {
        acc.saturating_add(2).saturating_add(sig.to_qb64().len())
    });
    1usize
        .saturating_add(1)
        .saturating_add(sig_bytes)
        .saturating_add(4)
        .saturating_add(plaintext.len())
}

fn encode_inner_payload<E: core::error::Error>(
    signatures: &[Siger<'static>],
    plaintext: &[u8],
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, RelayCryptoError<E>> {
    let sig_count =
        u8::try_from(signatures.len())
            .ok()
            .ok_or(RelayCryptoError::InvalidSignatureCount {
                actual: signatures.len(),
                max: MAX_INNER_SIGNATURES,
            })?;
    let pt_len = u32::try_from(plaintext.len())
        .ok()
        .ok_or(RelayCryptoError::InvalidContextEncoding)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
    buf.push(INNER_VERSION_V1);
    buf.push(sig_count);
    for sig in signatures {
        let qb64 = sig.to_qb64();
        append_u16_prefixed(&mut buf, qb64.as_bytes())?;
    }
    buf.extend_from_slice(&pt_len.to_be_bytes());
    buf.extend_from_slice(plaintext);
    Ok(buf)
}

struct ParsedInnerPayload {
    signatures: Vec<Siger<'static>>,
    plaintext: Zeroizing<Vec<u8>>,
}

fn parse_inner_payload(bytes: &[u8]) -> Result<ParsedInnerPayload, RelayCryptoError<Infallible>> {
    let (&version, rest) = bytes
        .split_first()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if version != INNER_VERSION_V1 {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    let (&sig_count_u8, mut cursor) = rest
        .split_first()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let sig_count = usize::from(sig_count_u8);
    if sig_count == 0 || sig_count > MAX_INNER_SIGNATURES {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }

    let mut signatures = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        let (len_bytes, after_len) = cursor
            .split_at_checked(2)
            .ok_or(RelayCryptoError::MalformedInnerPayload)?;
        let sig_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
        let (sig_bytes, after_sig) = after_len
            .split_at_checked(sig_len)
            .ok_or(RelayCryptoError::MalformedInnerPayload)?;
        cursor = after_sig;
        signatures.push(parse_canonical_siger(sig_bytes)?);
    }

    let (pt_len_bytes, after_pt_len) = cursor
        .split_at_checked(4)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let pt_len = usize::try_from(u32::from_be_bytes([
        pt_len_bytes[0],
        pt_len_bytes[1],
        pt_len_bytes[2],
        pt_len_bytes[3],
    ]))
    .ok()
    .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    let (pt_bytes, trailing) = after_pt_len
        .split_at_checked(pt_len)
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if !trailing.is_empty() {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }

    Ok(ParsedInnerPayload {
        signatures,
        plaintext: Zeroizing::new(pt_bytes.to_vec()),
    })
}

fn parse_canonical_siger(bytes: &[u8]) -> Result<Siger<'static>, RelayCryptoError<Infallible>> {
    if !is_cesr_qb64_ascii(bytes) {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    let (indexer, consumed) = IndexerBuilder::new()
        .from_qb64(bytes)
        .ok()
        .ok_or(RelayCryptoError::MalformedInnerPayload)?;
    if consumed != bytes.len() {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    if indexer.to_qb64().as_bytes() != bytes {
        return Err(RelayCryptoError::MalformedInnerPayload);
    }
    Ok(Siger::new(indexer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use hpke::rand_core::{TryCryptoRng, TryRng};

    struct ZeroRng;

    impl TryRng for ZeroRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(0);
            Ok(())
        }
    }

    impl TryCryptoRng for ZeroRng {}

    #[test]
    fn zeroizing_xwing_private_key_drops_inner_on_zeroize()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut raw = [0x42u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw)?;
        let kp = XWingKeyPair::from_seed(XWingKeyPurpose::RelayEnvelope, seed);
        assert!(kp.private_key().is_ok());
        let mut wrapper = ZeroizingXWingPrivateKey {
            inner: <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(
                kp.export_xwing_seed().expose_secret(),
            )
            .ok(),
        };
        assert!(wrapper.inner.is_some());
        wrapper.zeroize();
        assert!(wrapper.inner.is_none());
        Ok(())
    }

    #[test]
    fn generate_rejects_all_zero_rng() {
        let mut rng = ZeroRng;
        let result = XWingKeyPair::generate(XWingKeyPurpose::RelayEnvelope, &mut rng);
        assert!(matches!(
            result,
            Err(RelayCryptoError::Custody {
                source: crate::CustodyError::InvalidSeed
            })
        ));
    }

    #[test]
    fn parse_inner_payload_rejects_malformed_headers() {
        let cases: &[&[u8]] = &[
            &[],
            &[0x02, 1],
            &[INNER_VERSION_V1],
            &[INNER_VERSION_V1, 0],
            &[INNER_VERSION_V1, 0, 0, 0, 0, 0],
            &[INNER_VERSION_V1, 17],
            &[INNER_VERSION_V1, 18],
            &[INNER_VERSION_V1, 1, 0],
            &[INNER_VERSION_V1, 1, 0, 4, b'A', b'A', b'A', b'A'],
        ];
        for raw in cases {
            assert!(matches!(
                parse_inner_payload(raw),
                Err(RelayCryptoError::MalformedInnerPayload)
            ));
        }
    }

    #[test]
    fn parse_inner_payload_accepts_max_signatures_and_rejects_trailing_siger_bytes()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x11u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let pair = crate::SoftwareKeyPair::from_seed(crate::KeyAlgorithm::Ed25519, seed)?;
        let sig = pair.sign_indexed(b"msg", 0, None)?;

        let max_sigs = vec![sig.clone(); MAX_INNER_SIGNATURES];
        let max_cap = compute_inner_payload_len(&max_sigs, b"max-sigs");
        let encoded_max = encode_inner_payload::<Infallible>(&max_sigs, b"max-sigs", max_cap)?;
        let parsed_max = parse_inner_payload(encoded_max.as_slice())?;
        assert_eq!(parsed_max.signatures.len(), MAX_INNER_SIGNATURES);
        assert_eq!(parsed_max.plaintext.as_slice(), b"max-sigs");

        let mut sig_with_trailing = sig.to_qb64().into_bytes();
        sig_with_trailing.extend_from_slice(b"AAAA");
        assert!(matches!(
            parse_canonical_siger(&sig_with_trailing),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));
        Ok(())
    }

    #[test]
    fn build_hpke_info_matches_normative_v1_layout() -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x77u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let kp = XWingKeyPair::from_seed(XWingKeyPurpose::PushTeaser, seed);
        let info = build_hpke_info(XWingKeyPurpose::PushTeaser, kp.public_key().key_hash());
        assert_eq!(&info[..18], b"selo.hpke.info.v1\0");
        assert_eq!(info[18], 0x02);
        assert_eq!(&info[19..], kp.public_key().key_hash());
        Ok(())
    }

    #[test]
    fn drop_glue_invariants_for_secret_and_copy_types() {
        assert!(core::mem::needs_drop::<XWingKeyPair>());
        assert!(core::mem::needs_drop::<XWingKeySlot>());
        assert!(core::mem::needs_drop::<XWingEncryptionKeyring>());
        assert!(core::mem::needs_drop::<OpenedRelayEnvelope>());
        assert!(core::mem::needs_drop::<OpenedPushTeaser>());
        assert!(core::mem::needs_drop::<SecretSeed>());
        assert!(!core::mem::needs_drop::<XWingKeyId>());
        assert!(!core::mem::needs_drop::<XWingKeyPurpose>());
        assert!(!core::mem::needs_drop::<DecryptionKeySlot>());
        assert!(!core::mem::needs_drop::<RetirePreviousOutcome>());
    }

    #[test]
    fn parse_inner_payload_round_trip_and_rejects_trailing_or_bad_sig()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut raw_seed = [0x11u8; 32];
        let seed = SecretSeed::from_bytes(&mut raw_seed)?;
        let pair = crate::SoftwareKeyPair::from_seed(crate::KeyAlgorithm::Ed25519, seed)?;
        let sig = pair.sign_indexed(b"msg", 0, None)?;
        let cap = compute_inner_payload_len(core::slice::from_ref(&sig), b"hello");
        let encoded = encode_inner_payload::<Infallible>(&[sig], b"hello", cap)?;
        let parsed = parse_inner_payload(encoded.as_slice())?;
        assert_eq!(parsed.plaintext.as_slice(), b"hello");
        assert_eq!(parsed.signatures.len(), 1);

        let mut trailing = encoded.as_slice().to_vec();
        trailing.push(0xFF);
        assert!(matches!(
            parse_inner_payload(&trailing),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));

        let truncated = &encoded.as_slice()[..encoded.len() - 1];
        assert!(matches!(
            parse_inner_payload(truncated),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));

        let mut bad_sig = vec![INNER_VERSION_V1, 1, 0, 88];
        bad_sig.extend_from_slice(&[b'!'; 88]);
        bad_sig.extend_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            parse_inner_payload(&bad_sig),
            Err(RelayCryptoError::MalformedInnerPayload)
        ));
        Ok(())
    }
}
