//! Recovery kit sealed under the output of a passkey's `WebAuthn` `prf` extension, for browsers
//! that have no device key store.
//!
//! The authenticator computes a secret from [`passkey_prf_input`]. `HKDF-SHA512` turns it into
//! an `AES-256-GCM` key and a commitment to that key, as the two-secret kit does with its own
//! secrets.

use alloc::vec::Vec;
use core::fmt;

use hpke::rand_core::CryptoRng;
use keri_events::Digest;
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::RecoveryError;
use crate::identifiers::ControllerAid;
use crate::key_algorithm::KeyAlgorithm;

use super::kit::{
    WireSliceReader, parse_blake3_512_commitment_bytes, parse_transferable_aid_bytes,
    validate_kit_random_fields, validate_salt_and_nonce,
};
use super::kit_cipher::{
    DerivedRecoveryKeys, decrypt_recovery_payload, encrypt_recovery_payload,
    expand_recovery_secret, verify_decrypted_recovery_card,
};
use super::secret_key::is_weak_secret_key;
use super::{
    MAX_RECOVERY_KIT_WIRE_BYTES, OpenedRecoveryKit, RECOVERY_CIPHERTEXT_BYTES,
    RECOVERY_KEY_COMMITMENT_BYTES, RECOVERY_NONCE_BYTES, RECOVERY_SALT_BYTES, RecoveryCard,
    assert_zeroize_on_drop,
};

/// Wire format version of [`PrfRecoveryKit`].
pub const PRF_RECOVERY_KIT_VERSION_V1: u8 = 0x01;

/// Byte length of a `WebAuthn` `prf` output.
const PRF_OUTPUT_BYTES: usize = 32;

const PRF_RECOVERY_KIT_MAGIC: [u8; 4] = *b"SRKP";
const PRF_INPUT_DOMAIN: &[u8] = b"selo-passkey-prf-v1";
const PRF_HKDF_INFO_DOMAIN: &[u8] = b"selo.recovery.prf.v1.hkdf";
const PRF_AEAD_AAD_DOMAIN: &[u8] = b"selo.recovery.prf.v1.aead";

/// Whether a browser and its authenticator offer the `WebAuthn` `prf` extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrfAvailability {
    /// Both offer it.
    Supported,
    /// One of them does not.
    Unsupported,
}

/// How the user recovers where the `prf` extension is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NonPrfFallbackPreference {
    /// Approve the browser from a phone that holds a key.
    PhoneEnclaveDelegation,
    /// Open a kit with a passphrase and a printed secret key.
    TwoSecretRecoveryKit,
    /// Type in the offline card.
    OfflineRecoveryCard,
}

/// How a browser recovers an identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserRecoveryRoute {
    /// Open a [`PrfRecoveryKit`] with a passkey.
    PasskeyPrf,
    /// Approve the browser from a phone that holds a key.
    PhoneEnclaveDelegation,
    /// Open a kit with a passphrase and a printed secret key.
    TwoSecretRecoveryKit,
    /// Type in the offline card.
    OfflineRecoveryCard,
}

/// Choose the passkey wherever it works, and the user's `fallback` elsewhere.
#[must_use]
pub const fn select_browser_recovery_route(
    prf: PrfAvailability,
    fallback: NonPrfFallbackPreference,
) -> BrowserRecoveryRoute {
    match (prf, fallback) {
        (PrfAvailability::Supported, _) => BrowserRecoveryRoute::PasskeyPrf,
        (PrfAvailability::Unsupported, NonPrfFallbackPreference::PhoneEnclaveDelegation) => {
            BrowserRecoveryRoute::PhoneEnclaveDelegation
        }
        (PrfAvailability::Unsupported, NonPrfFallbackPreference::TwoSecretRecoveryKit) => {
            BrowserRecoveryRoute::TwoSecretRecoveryKit
        }
        (PrfAvailability::Unsupported, NonPrfFallbackPreference::OfflineRecoveryCard) => {
            BrowserRecoveryRoute::OfflineRecoveryCard
        }
    }
}

/// Input to give the `prf` extension for the kit of `controller_aid`:
/// `BLAKE3-256("selo-passkey-prf-v1" || aid_qb64)`.
#[must_use]
pub fn passkey_prf_input(controller_aid: &ControllerAid) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PRF_INPUT_DOMAIN);
    hasher.update(controller_aid.to_qb64().as_bytes());
    hasher.finalize().into()
}

/// Secret the authenticator computed from [`passkey_prf_input`].
///
/// Held on the heap, wiped on drop, and absent from `Debug` output.
pub struct PrfOutput {
    inner: SecretBox<[u8; PRF_OUTPUT_BYTES]>,
}

impl ZeroizeOnDrop for PrfOutput {}

const _: () = assert_zeroize_on_drop::<PrfOutput>();

impl fmt::Debug for PrfOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrfOutput([REDACTED])")
    }
}

impl PrfOutput {
    /// Take the secret out of `bytes`, which are wiped whatever the result.
    ///
    /// # Errors
    /// Returns [`RecoveryError::WeakSecretKey`] if fewer than 8 bytes are distinct, or they
    /// count up or down.
    pub fn from_bytes(bytes: &mut [u8; 32]) -> Result<Self, RecoveryError> {
        if is_weak_secret_key(bytes) {
            bytes.zeroize();
            return Err(RecoveryError::WeakSecretKey);
        }
        let inner = SecretBox::init_with_mut(|secret: &mut [u8; PRF_OUTPUT_BYTES]| {
            secret.copy_from_slice(bytes);
        });
        bytes.zeroize();
        Ok(Self { inner })
    }
}

/// Recovery key sealed under a [`PrfOutput`], fit for cloud storage.
///
/// It names its own identifier, so a new device can learn [`passkey_prf_input`] from the kit.
/// Every field but the ciphertext is authenticated as associated data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrfRecoveryKit {
    key_algorithm: KeyAlgorithm,
    salt: [u8; RECOVERY_SALT_BYTES],
    nonce: [u8; RECOVERY_NONCE_BYTES],
    key_commitment: [u8; RECOVERY_KEY_COMMITMENT_BYTES],
    aid: ControllerAid,
    pre_rotation_commitment: Digest<'static>,
    ciphertext: [u8; RECOVERY_CIPHERTEXT_BYTES],
    /// Wire form of everything that precedes the ciphertext.
    header: Vec<u8>,
}

impl PrfRecoveryKit {
    /// Wire format version.
    #[must_use]
    pub const fn version(&self) -> u8 {
        PRF_RECOVERY_KIT_VERSION_V1
    }

    /// Algorithm of the sealed recovery key.
    #[must_use]
    pub const fn key_algorithm(&self) -> KeyAlgorithm {
        self.key_algorithm
    }

    /// Random `HKDF` salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; RECOVERY_SALT_BYTES] {
        &self.salt
    }

    /// Random `AES-256-GCM` nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; RECOVERY_NONCE_BYTES] {
        &self.nonce
    }

    /// Commitment to the derived key, checked before decryption.
    #[must_use]
    pub const fn key_commitment(&self) -> &[u8; RECOVERY_KEY_COMMITMENT_BYTES] {
        &self.key_commitment
    }

    /// Identifier the kit recovers.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// `BLAKE3-512` pre-rotation commitment that the sealed key opens.
    #[must_use]
    pub const fn pre_rotation_commitment(&self) -> &Digest<'static> {
        &self.pre_rotation_commitment
    }

    /// Encrypted recovery key and its authentication tag.
    #[must_use]
    pub const fn ciphertext(&self) -> &[u8; RECOVERY_CIPHERTEXT_BYTES] {
        &self.ciphertext
    }

    /// Encode the kit. Equal kits have equal bytes.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        [self.header.as_slice(), self.ciphertext.as_slice()].concat()
    }

    /// Decode and validate an untrusted kit.
    ///
    /// # Errors
    /// Returns [`RecoveryError`] if the size, magic, version, algorithm, identifier or
    /// commitment is unacceptable, a random field is all zero, or bytes are missing or left
    /// over.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.is_empty() || bytes.len() > MAX_RECOVERY_KIT_WIRE_BYTES {
            return Err(RecoveryError::KitWireBound);
        }
        let mut cursor = WireSliceReader::new(bytes);
        if cursor.read_array::<4>()? != PRF_RECOVERY_KIT_MAGIC {
            return Err(RecoveryError::MalformedKitWire);
        }
        let version = cursor.read_u8()?;
        if version != PRF_RECOVERY_KIT_VERSION_V1 {
            return Err(RecoveryError::UnsupportedVersion { version });
        }
        let tag = cursor.read_u8()?;
        let key_algorithm = KeyAlgorithm::from_domain_tag(tag)
            .ok_or(RecoveryError::UnsupportedKeyAlgorithm { tag })?;
        let salt = cursor.read_array::<RECOVERY_SALT_BYTES>()?;
        let nonce = cursor.read_array::<RECOVERY_NONCE_BYTES>()?;
        let key_commitment = cursor.read_array::<RECOVERY_KEY_COMMITMENT_BYTES>()?;
        validate_kit_random_fields(&salt, &nonce, &key_commitment)?;
        let aid = parse_transferable_aid_bytes(cursor.read_u16_prefixed()?)?;
        let pre_rotation_commitment =
            parse_blake3_512_commitment_bytes(cursor.read_u16_prefixed()?)?;
        let Ok(ciphertext) = cursor.read_u16_prefixed()?.try_into() else {
            return Err(RecoveryError::MalformedKitWire);
        };
        if !cursor.is_empty() {
            return Err(RecoveryError::MalformedKitWire);
        }
        let identity = encode_identity(&aid, &pre_rotation_commitment)?;
        let header = encode_header(key_algorithm, &salt, &nonce, &key_commitment, &identity)?;
        Ok(Self {
            key_algorithm,
            salt,
            nonce,
            key_commitment,
            aid,
            pre_rotation_commitment,
            ciphertext,
            header,
        })
    }
}

/// Seal the recovery key on `card` for `aid` under `prf_output`.
///
/// # Errors
/// Returns [`RecoveryError::InvalidSaltOrNonce`] if `rng` gives zeros, or
/// [`RecoveryError::KitWireBound`] if a field is too long for its length prefix.
pub fn seal_prf_recovery_kit<R: CryptoRng + ?Sized>(
    aid: ControllerAid,
    card: &RecoveryCard,
    prf_output: &PrfOutput,
    rng: &mut R,
) -> Result<PrfRecoveryKit, RecoveryError> {
    let mut salt = [0u8; RECOVERY_SALT_BYTES];
    let mut nonce = [0u8; RECOVERY_NONCE_BYTES];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    validate_salt_and_nonce(&salt, &nonce)?;

    let key_algorithm = card.key_algorithm();
    let pre_rotation_commitment = card.pre_rotation_commitment().clone();
    let identity = encode_identity(&aid, &pre_rotation_commitment)?;
    let DerivedRecoveryKeys {
        kek,
        key_commitment,
    } = derive_prf_keys(prf_output, key_algorithm, &salt, &identity)?;
    validate_kit_random_fields(&salt, &nonce, &key_commitment)?;

    let header = encode_header(key_algorithm, &salt, &nonce, &key_commitment, &identity)?;
    let ciphertext = encrypt_recovery_payload(
        &kek,
        &nonce,
        &associated_bytes(&header),
        key_algorithm,
        card.seed(),
    )?;
    Ok(PrfRecoveryKit {
        key_algorithm,
        salt,
        nonce,
        key_commitment,
        aid,
        pre_rotation_commitment,
        ciphertext,
        header,
    })
}

/// Open `kit` with the output of the passkey it was sealed under.
///
/// # Errors
/// Returns [`RecoveryError::DecryptionFailed`] if the passkey is another one or the kit was
/// altered, without telling which.
pub fn open_prf_recovery_kit(
    kit: &PrfRecoveryKit,
    prf_output: &PrfOutput,
) -> Result<OpenedRecoveryKit, RecoveryError> {
    let identity = encode_identity(&kit.aid, &kit.pre_rotation_commitment)?;
    let derived = derive_prf_keys(prf_output, kit.key_algorithm, &kit.salt, &identity)?;
    if !bool::from(derived.key_commitment.ct_eq(&kit.key_commitment)) {
        return Err(RecoveryError::DecryptionFailed);
    }
    let plaintext = decrypt_recovery_payload(
        &derived.kek,
        &kit.nonce,
        &associated_bytes(&kit.header),
        &kit.ciphertext,
    )?;
    let card = verify_decrypted_recovery_card(
        kit.key_algorithm,
        &kit.pre_rotation_commitment,
        &plaintext,
    )?;
    Ok(OpenedRecoveryKit {
        aid: kit.aid.clone(),
        card,
    })
}

fn derive_prf_keys(
    prf_output: &PrfOutput,
    key_algorithm: KeyAlgorithm,
    salt: &[u8; RECOVERY_SALT_BYTES],
    identity: &[u8],
) -> Result<DerivedRecoveryKeys, RecoveryError> {
    expand_recovery_secret(
        salt,
        &[prf_output.inner.expose_secret()],
        &[
            PRF_HKDF_INFO_DOMAIN,
            &[PRF_RECOVERY_KIT_VERSION_V1, key_algorithm.domain_tag()],
            identity,
        ],
    )
}

fn associated_bytes(header: &[u8]) -> Vec<u8> {
    [PRF_AEAD_AAD_DOMAIN, header].concat()
}

/// Encode the identifier and commitment, each behind its length.
fn encode_identity(
    aid: &ControllerAid,
    pre_rotation_commitment: &Digest<'_>,
) -> Result<Vec<u8>, RecoveryError> {
    let aid = aid.to_qb64();
    let commitment = pre_rotation_commitment.to_qb64();
    Ok([
        length_prefix(aid.len())?.as_slice(),
        aid.as_bytes(),
        length_prefix(commitment.len())?.as_slice(),
        commitment.as_bytes(),
    ]
    .concat())
}

/// Encode everything that precedes the ciphertext, whose length comes last.
fn encode_header(
    key_algorithm: KeyAlgorithm,
    salt: &[u8; RECOVERY_SALT_BYTES],
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    key_commitment: &[u8; RECOVERY_KEY_COMMITMENT_BYTES],
    identity: &[u8],
) -> Result<Vec<u8>, RecoveryError> {
    Ok([
        PRF_RECOVERY_KIT_MAGIC.as_slice(),
        &[PRF_RECOVERY_KIT_VERSION_V1, key_algorithm.domain_tag()],
        salt,
        nonce,
        key_commitment,
        identity,
        &length_prefix(RECOVERY_CIPHERTEXT_BYTES)?,
    ]
    .concat())
}

fn length_prefix(len: usize) -> Result<[u8; 2], RecoveryError> {
    let Ok(len) = u16::try_from(len) else {
        return Err(RecoveryError::KitWireBound);
    };
    Ok(len.to_be_bytes())
}
