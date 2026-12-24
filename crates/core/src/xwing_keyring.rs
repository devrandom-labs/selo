//! Versioned `(active, previous)` X-Wing keyring: zero-drop rotation overlap
//! and explicit retirement of the previous key.

use core::convert::Infallible;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::error::RelayCryptoError;
use crate::xwing_keys::{XWingKeyId, XWingKeyPair, XWingKeyPurpose, XWingPublicKey};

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

    pub(crate) fn resolve_key_slot(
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

pub(crate) struct ResolvedKeySlot<'a> {
    pub(crate) slot: &'a XWingKeySlot,
    pub(crate) descriptor: DecryptionKeySlot,
}
