//! What opening a recovery kit yields.

use core::fmt;

use keri_events::{Digest, VerifyingKey};
use secrecy::SecretBox;
use selo_verify::VerifiedKel;
use zeroize::ZeroizeOnDrop;

use crate::CommitmentMatch;
use crate::error::RecoveryError;
use crate::identifiers::ControllerAid;
use crate::key_algorithm::KeyAlgorithm;
use crate::secret_seed::SecretSeed;
use crate::software_key_pair::SoftwareKeyPair;

use super::{RECOVERY_SEED_BYTES, RecoveryCard};

/// Authenticated result of opening a Tier 2 [`RecoveryKit`](super::RecoveryKit) with both
/// `passphrase` and `secret_key`, holding the verified Root AID and recovered [`RecoveryCard`].
///
/// Redacts both private key material and the unexposed pre-rotated verifying key in `Debug`.
pub struct OpenedRecoveryKit {
    pub(super) aid: ControllerAid,
    pub(super) card: RecoveryCard,
}

impl ZeroizeOnDrop for OpenedRecoveryKit {}

impl fmt::Debug for OpenedRecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedRecoveryKit")
            .field("aid", &self.aid.to_qb64())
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
    pub const fn aid(&self) -> &ControllerAid {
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
        if verified_kel.state().prefix() != self.aid.as_identifier() {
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
