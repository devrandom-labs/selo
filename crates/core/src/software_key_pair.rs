//! In-memory signing key pair of any [`KeyAlgorithm`], rooted in one [`SecretSeed`] and
//! signing through `cesr` (low-$S$ P-256, hedged ML-DSA and SLH-DSA).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::{KeyError, SEED_LEN, SigningKeyMaterial};
use core::fmt;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use keri_events::{BasicPrefix, Digest, VerifyingKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::custody::Signer;
use crate::error::CustodyError;
use crate::key_algorithm::{KeyAlgorithm, KeyTransferability};
use crate::pq_pre_rotation_commitment;
use crate::secret_seed::SecretSeed;

const WIDE_SEED_DOMAIN: &[u8] = b"selo-core.software-keypair.wide-seed.v1\0";

/// In-memory software signing key pair with [`SecretSeed`] zeroization and low-$S$ P-256 signing.
///
/// Every algorithm is rooted in one 32-byte [`SecretSeed`]. `Ed25519`, `Secp256r1` and
/// `ML-DSA` use it as their seed; `SLH-DSA`, whose FIPS 205 seed `SK.seed‖SK.prf‖PK.seed` is
/// `3n` bytes, takes that many bytes of keyed-`BLAKE3` extendable output over the root, bound
/// to the parameter set. The signing key is derived once, at construction.
pub struct SoftwareKeyPair {
    algorithm: KeyAlgorithm,
    transferability: KeyTransferability,
    seed: SecretSeed,
    // Boxed: `cesr` holds an SLH-DSA private key inline, and a moved pair must not leave
    // copies of it behind on the stack.
    signing_key: Box<SigningKeyMaterial>,
    verifying_key: VerifyingKey<'static>,
    basic_prefix: BasicPrefix<'static>,
}

impl ZeroizeOnDrop for SoftwareKeyPair {}

// `cesr` rebuilds the Ed25519 signing key from its seed for every signature; that key is
// wiped only while `ed25519-dalek/zeroize` is on. The build stops here if it is not.
const _: fn() = || {
    fn wiped_on_drop<T: ZeroizeOnDrop>() {}
    wiped_on_drop::<Ed25519SigningKey>();
};

impl fmt::Debug for SoftwareKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKeyPair")
            .field("algorithm", &self.algorithm)
            .field("transferability", &self.transferability)
            .field("verifying_key", &self.verifying_key.to_qb64())
            .finish_non_exhaustive()
    }
}

impl SoftwareKeyPair {
    /// Construct a transferable software key pair from `seed`.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidP256Scalar`] if `seed` is not a P-256 scalar, or
    /// [`CustodyError::KeyDerivation`] if the key or its verifying key does not build.
    pub fn from_seed(algorithm: KeyAlgorithm, seed: SecretSeed) -> Result<Self, CustodyError> {
        Self::from_seed_with_transferability(algorithm, KeyTransferability::Transferable, seed)
    }

    /// Construct a software key pair with explicit [`KeyTransferability`]
    /// (`NonTransferable` yields `B...` / `1AAI...` prefixes for infrastructure `NodeAid` bootstrap).
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidP256Scalar`] if `seed` is not a P-256 scalar, or
    /// [`CustodyError::KeyDerivation`] if the key or its verifying key does not build.
    pub fn from_seed_with_transferability(
        algorithm: KeyAlgorithm,
        transferability: KeyTransferability,
        seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        let signing_key = Box::new(derive_signing_key(algorithm, &seed)?);
        let verfer = signing_key
            .verfer(algorithm.verkey_code(transferability))
            .map_err(|source| CustodyError::KeyDerivation { source })?;
        let verifying_key = VerifyingKey::from_matter(verfer.clone());
        let basic_prefix = BasicPrefix::from_matter(verfer);
        Ok(Self {
            algorithm,
            transferability,
            seed,
            signing_key,
            verifying_key,
            basic_prefix,
        })
    }

    /// Signing algorithm of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Transferability class of this key pair.
    #[must_use]
    pub const fn transferability(&self) -> KeyTransferability {
        self.transferability
    }

    /// Public verifying key primitive.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<'static> {
        self.verifying_key.clone()
    }

    pub(crate) const fn verifying_key_ref(&self) -> &VerifyingKey<'static> {
        &self.verifying_key
    }

    /// Basic prefix view (`D...`/`1AAJ...` or `B...`/`1AAI...`).
    #[must_use]
    pub fn basic_prefix(&self) -> BasicPrefix<'static> {
        self.basic_prefix.clone()
    }

    /// Compute the Day-1 `BLAKE3-512` pre-rotation commitment digest for this key pair.
    ///
    /// # Errors
    /// Returns [`CustodyError::DigestComputation`] if hashing fails.
    pub fn pre_rotation_commitment(&self) -> Result<Digest<'static>, CustodyError> {
        pq_pre_rotation_commitment(&self.verifying_key)
            .map_err(|source| CustodyError::DigestComputation { source })
    }

    pub(crate) const fn seed(&self) -> &SecretSeed {
        &self.seed
    }

    pub(crate) fn into_seed(self) -> SecretSeed {
        self.seed
    }

    // ML-DSA and SLH-DSA sign hedged, with fresh randomness per signature: the default of
    // FIPS 204 Algorithm 2 (`rnd`) and FIPS 205 Algorithm 22 (`opt_rand`).
    fn sign_raw(&self, payload: &[u8]) -> Result<Vec<u8>, CustodyError> {
        match self.signing_key.as_ref() {
            SigningKeyMaterial::Ed25519(key) => key.sign(payload).map(|cigar| cigar.raw().to_vec()),
            SigningKeyMaterial::Secp256k1(key) => {
                key.sign(payload).map(|cigar| cigar.raw().to_vec())
            }
            SigningKeyMaterial::Secp256r1(key) => {
                key.sign(payload).map(|cigar| cigar.raw().to_vec())
            }
            SigningKeyMaterial::MlDsa(key) => key
                .sign(payload)
                .map(|signature| signature.as_bytes().to_vec()),
            SigningKeyMaterial::SlhDsa(key) => key
                .sign(payload)
                .map(|signature| signature.as_bytes().to_vec()),
        }
        .map_err(|source| CustodyError::Signing { source })
    }
}

impl Signer for SoftwareKeyPair {
    type Error = CustodyError;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        Ok(self.verifying_key.clone())
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        let raw = self.sign_raw(payload)?;
        let code = self.algorithm.indexed_sig_code(index, ondex);
        let with_index = match ondex {
            None => IndexerBuilder::new()
                .with_code(code)
                .with_index(index)
                .map_err(|source| CustodyError::SignatureEncoding { source })?,
            Some(o) => IndexerBuilder::new()
                .with_code(code)
                .with_indices(index, o)
                .map_err(|source| CustodyError::SignatureEncoding { source })?,
        };
        let indexer = with_index
            .with_raw(raw)
            .map_err(|source| CustodyError::SignatureEncoding { source })?;
        Ok(Siger::new(indexer).with_verfer(self.verifying_key.as_matter().clone()))
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        let raw = self.sign_raw(payload)?;
        MatterBuilder::new()
            .with_code(self.algorithm.signature_algorithm().signature_code())
            .with_raw(raw)
            .map_err(|source| CustodyError::KeyEncoding {
                source: source.into(),
            })?
            .build()
            .map_err(|source| CustodyError::KeyEncoding { source })
    }
}

fn derive_signing_key(
    algorithm: KeyAlgorithm,
    seed: &SecretSeed,
) -> Result<SigningKeyMaterial, CustodyError> {
    let signature_algorithm = algorithm.signature_algorithm();
    let seed_len = signature_algorithm.seed_len();
    let derived = if seed_len == SEED_LEN {
        SigningKeyMaterial::from_seed(signature_algorithm, seed.expose())
    } else {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(seed.expose()));
        hasher.update(WIDE_SEED_DOMAIN);
        hasher.update(&[algorithm.domain_tag()]);
        let mut wide_seed = Zeroizing::new(vec![0u8; seed_len]);
        Zeroizing::new(hasher.finalize_xof()).fill(&mut wide_seed);
        SigningKeyMaterial::from_seed(signature_algorithm, &wide_seed)
    };
    derived.map_err(|source| match (algorithm, source) {
        (KeyAlgorithm::Secp256r1, KeyError::InvalidSeedBytes(_)) => CustodyError::InvalidP256Scalar,
        (_, source) => CustodyError::KeyDerivation { source },
    })
}
