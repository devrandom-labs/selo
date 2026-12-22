//! The passphrase half of the two secrets that open a recovery kit.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;

use secrecy::{ExposeSecret, SecretBox};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::RecoveryError;

use super::{MAX_RECOVERY_PASSPHRASE_BYTES, MIN_RECOVERY_PASSPHRASE_BYTES};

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

    pub(super) fn expose(&self) -> &[u8] {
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
