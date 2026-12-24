//! X-Wing (`ML-KEM-768 + X25519`) encryption keys: purpose-bound public keys,
//! their compact wire identifiers, and zeroizing key pairs.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::convert::Infallible;
use core::fmt;
use core::hash::{Hash, Hasher};

use hpke::kem::{Kem as _, XWing, XWingRejectNonContrib};
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, Serializable};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::RelayCryptoError;
use crate::secret_seed::SecretSeed;

/// Exact serialized byte length of an RFC X-Wing (`ML-KEM-768 + X25519`) public key.
pub const XWING_PUBLIC_KEY_BYTES: usize = 1_216;

/// Exact serialized byte length of an RFC X-Wing encapsulated key (`ct_m || ct_x`).
pub const XWING_ENCAPPED_KEY_BYTES: usize = 1_120;

/// Exact byte length of the compact wire [`XWingKeyId`] lookup tag.
pub const XWING_KEY_ID_BYTES: usize = 16;

/// Exact byte length of an `AES-256-GCM` authentication tag.
pub const HPKE_AEAD_TAG_BYTES: usize = 16;

const XWING_MLKEM_PK_BYTES: usize = 1_184;
const XWING_SEED_BYTES: usize = 32;
pub(crate) const KEY_HASH_BYTES: usize = 32;

const SEED_DERIVE_DOMAIN: &[u8] = b"selo.xwing.seed.v1\0";
const KEY_ID_DOMAIN: &[u8] = b"selo.xwing.key-id.v1\0";

/// Already-clamped scalar `2^254` (`8 | 2^254`, `gcd(2^254, l) = gcd(2^254, l') = 1`).
/// Multiplying any Curve25519/twist low-order torsion point by `2^254` produces the
/// non-contributory all-zero u-coordinate, while every honest X-Wing point stays contributory.
const CLAMPED_TWO_POW_254: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x40,
];

/// Cryptographic domain purpose of an X-Wing encryption key (never encoded as a `bool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum XWingKeyPurpose {
    /// Main-app key for arbitrary-size Relay envelopes.
    RelayEnvelope,
    /// Dedicated Push-Decrypt Subkey (`<= 2 KiB` inline APNs/FCM teasers for iOS NSE / Android FCM).
    PushTeaser,
}

impl XWingKeyPurpose {
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::RelayEnvelope => 0x01,
            Self::PushTeaser => 0x02,
        }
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

    pub(crate) fn to_hpke_public_key<E: core::error::Error>(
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
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::HpkeOpen`] if the derived X-Wing decapsulation key
    /// cannot be parsed by the KEM backend, or [`RelayCryptoError::NonContributoryPublicKey`]
    /// if the derived X25519 key is non-contributory.
    pub fn from_seed(
        purpose: XWingKeyPurpose,
        seed: SecretSeed,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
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
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::HpkeOpen`] if `seed` fails KEM decapsulation-key parsing,
    /// or [`RelayCryptoError::NonContributoryPublicKey`] if the derived X25519 key is non-contributory.
    pub fn from_xwing_seed(
        purpose: XWingKeyPurpose,
        seed: SecretSeed,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            dst.copy_from_slice(seed.expose());
        });
        drop(seed);
        Self::from_seed_box(purpose, seed_box)
    }

    /// Generate a fresh X-Wing keypair from an explicit sans-IO cryptographic RNG.
    ///
    /// # Errors
    /// Returns [`RelayCryptoError::Custody`] if `csprng` produces an all-zero 32-byte seed,
    /// or [`RelayCryptoError::HpkeOpen`] if KEM key derivation fails.
    pub fn generate<R: CryptoRng>(
        purpose: XWingKeyPurpose,
        csprng: &mut R,
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let raw_box = SecretBox::init_with_mut(|dst: &mut [u8; XWING_SEED_BYTES]| {
            csprng.fill_bytes(dst);
        });
        let seed = SecretSeed::from_secret_box(raw_box)
            .map_err(|source| RelayCryptoError::Custody { source })?;
        Self::from_seed(purpose, seed)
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
    ) -> Result<Self, RelayCryptoError<Infallible>> {
        let sk_inner =
            <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(seed_box.expose_secret())
                .map_err(|source| RelayCryptoError::HpkeOpen { source })?;
        let mut pk_bytes = Box::new([0u8; XWING_PUBLIC_KEY_BYTES]);
        let pk = XWingRejectNonContrib::sk_to_pk(&sk_inner);
        pk.write_exact(pk_bytes.as_mut_slice());
        validate_contributory_x25519_pk(&pk_bytes)?;
        let public_key = XWingPublicKey::from_validated_array(purpose, pk_bytes);
        let sk = SecretBox::new(Box::new(ZeroizingXWingPrivateKey {
            inner: Some(sk_inner),
        }));
        Ok(Self {
            seed: seed_box,
            sk,
            public_key,
        })
    }

    pub(crate) fn private_key(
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

#[cfg(test)]
mod tests {
    use super::*;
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
        let kp = XWingKeyPair::from_seed(XWingKeyPurpose::RelayEnvelope, seed)?;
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
}
