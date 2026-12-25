//! The printed secret-key half of the two secrets that open a recovery kit.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use hpke::rand_core::CryptoRng;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::RecoveryError;

use super::bech32m_text::{
    CardProfile, SECRET_KEY_CANONICAL_LEN, SECRET_KEY_DATA_FE_LEN, SECRET_KEY_GROUPED_LEN,
    SECRET_KEY_HRP, SECRET_KEY_TOTAL_FE_LEN, SECRET_KEY_TRAILING_PAD_MASK, decode_bech32m_payload,
    encode_bech32m_grouped_upper, encode_bech32m_lower,
};
use super::{
    MAX_GENERATION_ATTEMPTS, MIN_SECRET_KEY_DISTINCT_BYTES, RECOVERY_SECRET_KEY_BYTES,
    RECOVERY_SECRET_KEY_HRP, RECOVERY_SECRET_KEY_PAYLOAD_BYTES, RECOVERY_SECRET_KEY_VERSION_V1,
};

/// Independent 256-bit printable/QR Secret Key for Tier 2 2-Secret Recovery Kits (HLD §4.3).
///
/// Stored exclusively on the heap inside [`SecretBox<[u8; 32]>`] with [`ZeroizeOnDrop`],
/// constant-time equality ([`ConstantTimeEq`]), redacted `Debug`, and BIP-350 `Bech32m`
/// encoding under the `"selokey"` HRP. Never stored alongside cloud
/// [`RecoveryKit`](super::RecoveryKit) blobs.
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

    pub(super) fn expose(&self) -> &[u8; RECOVERY_SECRET_KEY_BYTES] {
        self.inner.expose_secret()
    }
}

pub(super) fn is_weak_secret_key(bytes: &[u8; RECOVERY_SECRET_KEY_BYTES]) -> bool {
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
