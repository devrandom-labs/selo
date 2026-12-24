//! The offline recovery card that carries a pre-rotated next-key seed.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use cesr::core::matter::code::DigestCode;
use hpke::rand_core::CryptoRng;
use keri_events::{Digest, VerifyingKey};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use selo_verify::VerifiedKel;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::CommitmentMatch;
use crate::error::RecoveryError;
use crate::key_algorithm::{KeyAlgorithm, KeyTransferability};
use crate::secret_seed::SecretSeed;
use crate::software_key_pair::SoftwareKeyPair;

use super::bech32m_text::{
    CARD_CANONICAL_LEN, CARD_DATA_FE_LEN, CARD_GROUPED_LEN, CARD_HRP, CARD_TOTAL_FE_LEN,
    CARD_TRAILING_PAD_MASK, CardProfile, decode_bech32m_payload, encode_bech32m_grouped_upper,
    encode_bech32m_lower,
};
use super::{
    MAX_GENERATION_ATTEMPTS, RECOVERY_CARD_HRP, RECOVERY_CARD_VERSION_V1, RECOVERY_PLAINTEXT_BYTES,
    RECOVERY_SEED_BYTES,
};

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

    pub(super) fn seed(&self) -> &SecretSeed {
        self.keypair.seed()
    }
}

pub(super) fn fill_card_payload(
    dst: &mut [u8; RECOVERY_PLAINTEXT_BYTES],
    algorithm: KeyAlgorithm,
    seed: &SecretSeed,
) {
    dst[0] = RECOVERY_CARD_VERSION_V1;
    dst[1] = algorithm.domain_tag();
    dst[2..].copy_from_slice(seed.expose());
}
