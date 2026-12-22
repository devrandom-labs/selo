//! The 32-byte secret every software key and custody is rooted in, held on the heap and
//! wiped on drop.

use cesr::crypto::{Salt, Tier};
use core::fmt;
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CustodyError;

/// Non-zero 32-byte secret key seed protected by [`SecretBox`] (heap-allocated) and [`ZeroizeOnDrop`].
///
/// Never exposes raw secret material via `Debug` or `Serialize`.
pub struct SecretSeed {
    inner: SecretBox<[u8; 32]>,
}

impl ZeroizeOnDrop for SecretSeed {}

impl fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSeed([REDACTED])")
    }
}

impl SecretSeed {
    /// Construct a [`SecretSeed`] by allocating directly on the heap inside a
    /// [`SecretBox`] wrapper and immediately zeroizing the caller's input buffer.
    ///
    /// Rejects all-zero `[0u8; 32]` seeds using constant-time comparison.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidSeed`] if `bytes` is all-zero.
    pub fn from_bytes(bytes: &mut [u8; 32]) -> Result<Self, CustodyError> {
        let is_zero = bool::from(bytes.ct_eq(&[0u8; 32]));
        if is_zero {
            bytes.zeroize();
            return Err(CustodyError::InvalidSeed);
        }
        let boxed = SecretBox::init_with_mut(|dst: &mut [u8; 32]| dst.copy_from_slice(bytes));
        bytes.zeroize();
        Ok(Self { inner: boxed })
    }

    /// Construct a [`SecretSeed`] directly from an already heap-allocated [`SecretBox<[u8; 32]>`]
    /// without copying secret bytes onto the stack, rejecting all-zero seeds in constant time.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidSeed`] if `boxed` is all-zero.
    pub fn from_secret_box(boxed: SecretBox<[u8; 32]>) -> Result<Self, CustodyError> {
        let is_zero = bool::from(boxed.expose_secret().ct_eq(&[0u8; 32]));
        if is_zero {
            drop(boxed);
            return Err(CustodyError::InvalidSeed);
        }
        Ok(Self { inner: boxed })
    }

    /// Stretch `path` under the root `salt` into a seed with one Argon2id run at `tier` cost,
    /// byte-identical to keripy `Salter.stretch`.
    ///
    /// This is the only Argon2id run a custody rooted in the seed ever pays: generations
    /// derive from the seed by keyed `BLAKE3`, and signing uses the derived keys. Along
    /// [`crate::SaltyStretcher::derivation_path`] the seed is the key that stretch policy
    /// holds for the algorithms whose seed is 32 bytes (`Ed25519`, `Secp256r1`, `ML-DSA`).
    ///
    /// # Errors
    /// Returns [`CustodyError::Stretch`] if Argon2id fails, or [`CustodyError::InvalidSeed`]
    /// if the stretched seed is all-zero.
    pub fn stretch(salt: &Salt, path: &str, tier: Tier) -> Result<Self, CustodyError> {
        let mut stretched = salt
            .stretch(path, tier)
            .map_err(|source| CustodyError::Stretch { source })?;
        Self::from_bytes(&mut stretched)
    }

    pub(crate) fn expose(&self) -> &[u8; 32] {
        self.inner.expose_secret()
    }
}

#[cfg(test)]
mod tests {
    use super::SecretSeed;
    use crate::error::CustodyError;
    use alloc::boxed::Box;
    use secrecy::{ExposeSecret, SecretBox};
    use zeroize::Zeroize;

    #[test]
    fn secret_seed_from_secret_box_and_zeroize_clears_buffer()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut boxed = SecretBox::init_with_mut(|dst: &mut [u8; 32]| dst.fill(0xA5));
        boxed.zeroize();
        assert_eq!(*boxed.expose_secret(), [0u8; 32]);
        assert!(matches!(
            SecretSeed::from_secret_box(boxed),
            Err(CustodyError::InvalidSeed)
        ));

        let valid = SecretBox::init_with_mut(|dst: &mut [u8; 32]| dst.fill(0x5A));
        let seed = SecretSeed::from_secret_box(valid)?;
        assert_eq!(seed.expose(), &[0x5A; 32]);
        Ok(())
    }
}
