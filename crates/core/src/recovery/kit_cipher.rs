//! Seals and opens a recovery kit: Argon2id, then HKDF-SHA512, then key-committing AES-256-GCM.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Block, Version};
use hkdf::{HkdfExtract, InvalidLength};
use hpke::rand_core::CryptoRng;
use keri_events::Digest;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::RecoveryError;
use crate::identifiers::ControllerAid;
use crate::key_algorithm::KeyAlgorithm;
use crate::secret_seed::SecretSeed;
use crate::{CommitmentMatch, verify_pre_rotation_commitment};

use super::card::fill_card_payload;
use super::kit::{RecoveryKitHeader, validate_salt_and_nonce};
use super::{
    ARGON2_OUTPUT_BYTES, Argon2Params, OpenedRecoveryKit, RECOVERY_CARD_VERSION_V1,
    RECOVERY_CIPHERTEXT_BYTES, RECOVERY_HKDF_OKM_BYTES, RECOVERY_KEY_COMMITMENT_BYTES,
    RECOVERY_KIT_VERSION_V1, RECOVERY_NONCE_BYTES, RECOVERY_PLAINTEXT_BYTES, RECOVERY_SALT_BYTES,
    RECOVERY_SEED_BYTES, RECOVERY_TAG_BYTES, RecoveryCard, RecoveryKit, RecoveryPassphrase,
    RecoverySecretKey,
};

const HKDF_INFO_DOMAIN: &[u8] = b"selo.recovery-kit.kek.v1\0";
pub(super) const AEAD_AAD_DOMAIN: &[u8] = b"selo.recovery-kit.aad.v1\0";

/// Seal a pre-rotated [`RecoveryCard`] into a Tier 2 2-Secret Encrypted [`RecoveryKit`] using
/// `HKDF-SHA512(Argon2id(passphrase, salt) || secret_key)` + CMT-4 `AES-256-GCM` (HLD §4.3).
///
/// The caller must store the returned [`RecoveryKit`] separately from `secret_key` (never store
/// the printable/QR `secret_key` alongside the cloud ciphertext).
///
/// # Errors
/// Returns [`RecoveryError`] if `rng` emits all-zero salt/nonce or key derivation fails.
pub fn seal_recovery_kit<R: CryptoRng + ?Sized>(
    aid: ControllerAid,
    card: &RecoveryCard,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
    params: Argon2Params,
    rng: &mut R,
) -> Result<RecoveryKit, RecoveryError> {
    let mut salt = [0u8; RECOVERY_SALT_BYTES];
    let mut nonce = [0u8; RECOVERY_NONCE_BYTES];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    validate_salt_and_nonce(&salt, &nonce)?;

    let header = RecoveryKitHeader {
        version: RECOVERY_KIT_VERSION_V1,
        key_algorithm: card.key_algorithm(),
        argon2_params: params,
        salt: &salt,
        nonce: &nonce,
        aid: &aid,
        pre_rotation_commitment: card.pre_rotation_commitment(),
    };
    let derived = derive_recovery_keys(&header, passphrase, secret_key)?;
    if bool::from(
        derived
            .key_commitment
            .ct_eq(&[0u8; RECOVERY_KEY_COMMITMENT_BYTES]),
    ) {
        return Err(RecoveryError::InvalidSaltOrNonce);
    }

    let aad = build_aead_aad(&header, &derived.key_commitment);
    let ciphertext = encrypt_recovery_payload(
        &derived.kek,
        &nonce,
        &aad,
        card.key_algorithm(),
        card.seed(),
    )?;

    Ok(RecoveryKit {
        version: RECOVERY_KIT_VERSION_V1,
        key_algorithm: card.key_algorithm(),
        argon2_params: params,
        salt,
        nonce,
        key_commitment: derived.key_commitment,
        aid,
        pre_rotation_commitment: card.pre_rotation_commitment().clone(),
        ciphertext,
    })
}

/// Open and authenticate a Tier 2 2-Secret Encrypted [`RecoveryKit`] using both `passphrase`
/// and `secret_key`.
///
/// Validates `kit.aid() == expected_aid` before running Argon2id (returning
/// [`RecoveryError::AidMismatch`] fast without KDF work). All post-KDF authentication,
/// CMT-4 key-commitment, inner-payload, scalar, and `BLAKE3-512` pre-rotation commitment
/// failures map uniformly to [`RecoveryError::DecryptionFailed`] to prevent partitioning oracles.
///
/// # Errors
/// Returns [`RecoveryError::AidMismatch`], [`RecoveryError::DecryptionFailed`], or KDF error.
pub fn open_recovery_kit(
    kit: &RecoveryKit,
    expected_aid: &ControllerAid,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
) -> Result<OpenedRecoveryKit, RecoveryError> {
    if kit.aid() != expected_aid {
        return Err(RecoveryError::AidMismatch);
    }
    let header = kit.header();
    let derived = derive_recovery_keys(&header, passphrase, secret_key)?;
    if !bool::from(derived.key_commitment.ct_eq(&kit.key_commitment)) {
        return Err(RecoveryError::DecryptionFailed);
    }
    let aad = build_aead_aad(&header, &kit.key_commitment);
    let plaintext = decrypt_recovery_payload(&derived.kek, &kit.nonce, &aad, &kit.ciphertext)?;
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

pub(super) struct DerivedRecoveryKeys {
    pub(super) kek: SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    pub(super) key_commitment: [u8; RECOVERY_KEY_COMMITMENT_BYTES],
}

pub(super) fn derive_recovery_keys(
    header: &RecoveryKitHeader<'_>,
    passphrase: &RecoveryPassphrase,
    secret_key: &RecoverySecretKey,
) -> Result<DerivedRecoveryKeys, RecoveryError> {
    let argon2_params = header.argon2_params.to_argon2_params()?;
    let mut blocks = Zeroizing::new(vec![Block::default(); argon2_params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut argon2_out = SecretBox::new(Box::new([0u8; ARGON2_OUTPUT_BYTES]));
    argon2
        .hash_password_into_with_memory(
            passphrase.expose(),
            header.salt,
            argon2_out.expose_secret_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|reason| RecoveryError::Argon2 { reason })?;
    drop(blocks);

    let aid_qb64 = header.aid.to_qb64();
    let commit_qb64 = header.pre_rotation_commitment.to_qb64();
    let Ok(aid_len_u16) = u16::try_from(aid_qb64.len()) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let aid_len = aid_len_u16.to_be_bytes();
    let Ok(commit_len_u16) = u16::try_from(commit_qb64.len()) else {
        return Err(RecoveryError::MalformedKitWire);
    };
    let commit_len = commit_len_u16.to_be_bytes();
    let ver_and_alg = [header.version, header.key_algorithm.domain_tag()];
    let mem_be = header.argon2_params.memory_kib.to_be_bytes();
    let iter_be = header.argon2_params.iterations.to_be_bytes();
    let par_be = header.argon2_params.parallelism.to_be_bytes();

    let info_parts: [&[u8]; 9] = [
        HKDF_INFO_DOMAIN,
        &ver_and_alg,
        &mem_be,
        &iter_be,
        &par_be,
        &aid_len,
        aid_qb64.as_bytes(),
        &commit_len,
        commit_qb64.as_bytes(),
    ];

    expand_recovery_secret(
        header.salt,
        &[argon2_out.expose_secret(), secret_key.expose()],
        &info_parts,
    )
}

/// Derive a KEK and the commitment that binds it with `HKDF-SHA512`.
///
/// `ikm_parts` and `info_parts` are each read as one concatenated input. The extracted key is
/// wiped before this returns, which `Hkdf::new` would not do.
pub(super) fn expand_recovery_secret(
    salt: &[u8; RECOVERY_SALT_BYTES],
    ikm_parts: &[&[u8]],
    info_parts: &[&[u8]],
) -> Result<DerivedRecoveryKeys, RecoveryError> {
    let mut extract = HkdfExtract::<Sha512>::new(Some(salt));
    for part in ikm_parts {
        extract.input_ikm(part);
    }
    let (prk, hkdf) = extract.finalize();
    let _prk = Zeroizing::new(prk);
    let mut okm = SecretBox::new(Box::new([0u8; RECOVERY_HKDF_OKM_BYTES]));
    if let Err(InvalidLength) = hkdf.expand_multi_info(info_parts, okm.expose_secret_mut()) {
        return Err(RecoveryError::HkdfLength);
    }

    let kek = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
        dst.copy_from_slice(&okm.expose_secret()[..RECOVERY_SEED_BYTES]);
    });
    let mut key_commitment = [0u8; RECOVERY_KEY_COMMITMENT_BYTES];
    key_commitment.copy_from_slice(&okm.expose_secret()[RECOVERY_SEED_BYTES..]);
    drop(okm);

    Ok(DerivedRecoveryKeys {
        kek,
        key_commitment,
    })
}

pub(super) fn build_aead_aad(
    header: &RecoveryKitHeader<'_>,
    key_commitment: &[u8; RECOVERY_KEY_COMMITMENT_BYTES],
) -> Vec<u8> {
    let aid_qb64 = header.aid.to_qb64();
    let commit_qb64 = header.pre_rotation_commitment.to_qb64();
    let aid_len = u16::try_from(aid_qb64.len()).unwrap_or(u16::MAX);
    let commit_len = u16::try_from(commit_qb64.len()).unwrap_or(u16::MAX);

    let mut aad = Vec::with_capacity(
        AEAD_AAD_DOMAIN.len()
            + 2
            + 12
            + RECOVERY_SALT_BYTES
            + RECOVERY_NONCE_BYTES
            + RECOVERY_KEY_COMMITMENT_BYTES
            + 2
            + aid_qb64.len()
            + 2
            + commit_qb64.len(),
    );
    aad.extend_from_slice(AEAD_AAD_DOMAIN);
    aad.push(header.version);
    aad.push(header.key_algorithm.domain_tag());
    aad.extend_from_slice(&header.argon2_params.memory_kib.to_be_bytes());
    aad.extend_from_slice(&header.argon2_params.iterations.to_be_bytes());
    aad.extend_from_slice(&header.argon2_params.parallelism.to_be_bytes());
    aad.extend_from_slice(header.salt);
    aad.extend_from_slice(header.nonce);
    aad.extend_from_slice(key_commitment);
    aad.extend_from_slice(&aid_len.to_be_bytes());
    aad.extend_from_slice(aid_qb64.as_bytes());
    aad.extend_from_slice(&commit_len.to_be_bytes());
    aad.extend_from_slice(commit_qb64.as_bytes());
    aad
}

pub(super) fn encrypt_recovery_payload(
    kek: &SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    aad: &[u8],
    algorithm: KeyAlgorithm,
    seed: &SecretSeed,
) -> Result<[u8; RECOVERY_CIPHERTEXT_BYTES], RecoveryError> {
    let cipher = Aes256Gcm::new(kek.expose_secret().into());
    let mut plaintext = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
    fill_card_payload(plaintext.expose_secret_mut(), algorithm, seed);

    let tag = match cipher.encrypt_inout_detached(
        nonce.into(),
        aad,
        InOutBuf::from(plaintext.expose_secret_mut().as_mut_slice()),
    ) {
        Ok(tag) => tag,
        Err(aes_gcm::Error) => return Err(RecoveryError::DecryptionFailed),
    };

    let mut out = [0u8; RECOVERY_CIPHERTEXT_BYTES];
    out[..RECOVERY_PLAINTEXT_BYTES].copy_from_slice(plaintext.expose_secret());
    out[RECOVERY_PLAINTEXT_BYTES..].copy_from_slice(tag.as_slice());
    drop(plaintext);
    Ok(out)
}

pub(super) fn decrypt_recovery_payload(
    kek: &SecretBox<[u8; RECOVERY_SEED_BYTES]>,
    nonce: &[u8; RECOVERY_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8; RECOVERY_CIPHERTEXT_BYTES],
) -> Result<SecretBox<[u8; RECOVERY_PLAINTEXT_BYTES]>, RecoveryError> {
    let cipher = Aes256Gcm::new(kek.expose_secret().into());
    let mut plaintext = SecretBox::new(Box::new([0u8; RECOVERY_PLAINTEXT_BYTES]));
    plaintext
        .expose_secret_mut()
        .copy_from_slice(&ciphertext[..RECOVERY_PLAINTEXT_BYTES]);
    let Ok(tag_bytes): Result<[u8; RECOVERY_TAG_BYTES], _> =
        ciphertext[RECOVERY_PLAINTEXT_BYTES..].try_into()
    else {
        return Err(RecoveryError::DecryptionFailed);
    };

    match cipher.decrypt_inout_detached(
        nonce.into(),
        aad,
        InOutBuf::from(plaintext.expose_secret_mut().as_mut_slice()),
        (&tag_bytes).into(),
    ) {
        Ok(()) => Ok(plaintext),
        Err(aes_gcm::Error) => Err(RecoveryError::DecryptionFailed),
    }
}

pub(super) fn verify_decrypted_recovery_card(
    key_algorithm: KeyAlgorithm,
    pre_rotation_commitment: &Digest<'_>,
    plaintext: &SecretBox<[u8; RECOVERY_PLAINTEXT_BYTES]>,
) -> Result<RecoveryCard, RecoveryError> {
    let raw = plaintext.expose_secret();
    if raw[0] != RECOVERY_CARD_VERSION_V1 || raw[1] != key_algorithm.domain_tag() {
        return Err(RecoveryError::DecryptionFailed);
    }
    let seed_box = SecretBox::init_with_mut(|dst: &mut [u8; RECOVERY_SEED_BYTES]| {
        dst.copy_from_slice(&raw[2..]);
    });
    let Ok(seed) = SecretSeed::from_secret_box(seed_box) else {
        return Err(RecoveryError::DecryptionFailed);
    };
    let Ok(card) = RecoveryCard::from_seed(key_algorithm, seed) else {
        return Err(RecoveryError::DecryptionFailed);
    };
    let Ok(commit_match) =
        verify_pre_rotation_commitment(&card.verifying_key(), pre_rotation_commitment)
    else {
        return Err(RecoveryError::DecryptionFailed);
    };
    if commit_match != CommitmentMatch::Matched {
        return Err(RecoveryError::DecryptionFailed);
    }
    Ok(card)
}
