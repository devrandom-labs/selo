//! The sealed recovery kit and its wire form.

use alloc::vec::Vec;

use keri_events::Digest;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq;

use crate::error::RecoveryError;
use crate::identifiers::ControllerAid;
use crate::key_algorithm::KeyAlgorithm;
use crate::{parse_blake3_512_digest_qb64, parse_identifier_qb64};

use super::{
    Argon2Params, MAX_RECOVERY_KIT_WIRE_BYTES, RECOVERY_CIPHERTEXT_BYTES,
    RECOVERY_KEY_COMMITMENT_BYTES, RECOVERY_KIT_MAGIC, RECOVERY_KIT_VERSION_V1,
    RECOVERY_NONCE_BYTES, RECOVERY_SALT_BYTES,
};

/// Non-secret Tier 2 2-Secret Encrypted Recovery Kit artifact suitable for cloud backup/sync
/// (HLD §4.3).
///
/// Contains zero secret passphrases, secret keys, or plaintext seeds. Every header field,
/// Argon2id parameter, salt, nonce, CMT-4 key commitment, Root AID, and `BLAKE3-512`
/// pre-rotation commitment is authenticated inside `AES-256-GCM` AAD. Deserialization fails
/// closed through [`RecoveryKit::from_wire_bytes`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryKit {
    pub(super) version: u8,
    pub(super) key_algorithm: KeyAlgorithm,
    pub(super) argon2_params: Argon2Params,
    pub(super) salt: [u8; RECOVERY_SALT_BYTES],
    pub(super) nonce: [u8; RECOVERY_NONCE_BYTES],
    pub(super) key_commitment: [u8; RECOVERY_KEY_COMMITMENT_BYTES],
    pub(super) aid: ControllerAid,
    pub(super) pre_rotation_commitment: Digest<'static>,
    pub(super) ciphertext: [u8; RECOVERY_CIPHERTEXT_BYTES],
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
    pub const fn aid(&self) -> &ControllerAid {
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
        let aid_qb64 = self.aid.to_qb64();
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

    pub(super) fn header(&self) -> RecoveryKitHeader<'_> {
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

pub(super) struct RecoveryKitHeader<'a> {
    pub(super) version: u8,
    pub(super) key_algorithm: KeyAlgorithm,
    pub(super) argon2_params: Argon2Params,
    pub(super) salt: &'a [u8; RECOVERY_SALT_BYTES],
    pub(super) nonce: &'a [u8; RECOVERY_NONCE_BYTES],
    pub(super) aid: &'a ControllerAid,
    pub(super) pre_rotation_commitment: &'a Digest<'static>,
}

pub(super) fn validate_salt_and_nonce(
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

pub(super) fn validate_kit_random_fields(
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

pub(super) fn parse_transferable_aid_bytes(bytes: &[u8]) -> Result<ControllerAid, RecoveryError> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let identifier = parse_identifier_qb64(text).ok_or(RecoveryError::MalformedKitWire)?;
    let Ok(aid) = ControllerAid::new(identifier) else {
        return Err(RecoveryError::NonTransferableAid);
    };
    Ok(aid)
}

pub(super) fn parse_blake3_512_commitment_bytes(
    bytes: &[u8],
) -> Result<Digest<'static>, RecoveryError> {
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

pub(super) struct WireSliceReader<'a> {
    rest: &'a [u8],
}

impl<'a> WireSliceReader<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], RecoveryError> {
        let Some((head, tail)) = self.rest.split_at_checked(len) else {
            return Err(RecoveryError::MalformedKitWire);
        };
        self.rest = tail;
        Ok(head)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, RecoveryError> {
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

    pub(super) fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RecoveryError> {
        let slice = self.read_slice(N)?;
        let Ok(arr) = slice.try_into() else {
            return Err(RecoveryError::MalformedKitWire);
        };
        Ok(arr)
    }

    pub(super) fn read_u16_prefixed(&mut self) -> Result<&'a [u8], RecoveryError> {
        let len = usize::from(self.read_u16_be()?);
        self.read_slice(len)
    }
}
