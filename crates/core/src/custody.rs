//! Algorithm-agile signing and 2-phase rotation custody ports plus an in-memory
//! software implementation with `zeroize`/`secrecy`/`subtle` hygiene and P-256
//! low-$S$ signature normalization (HLD §4.2).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::{
    KeyError, MlDsaParameterSet, SEED_LEN, Salt, SignatureAlgorithm, SigningKeyMaterial,
    SlhDsaParameterSet, Tier,
};
use core::fmt;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use keri_codec::Deserialize as _;
use keri_events::{BasicPrefix, Digest, KeriEvent, RotationEvent, VerifyingKey};
use secrecy::{ExposeSecret, SecretBox};
use selo_verify::DEFAULT_CESR_FRAME_LIMITS;
use serde::{Deserialize, Deserializer, Serialize, de};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CustodyError;
use crate::identifiers::{ControllerAid, EventSaid, SequenceNo, identifier_qb64};
use crate::rotation::{MAX_PREPARABLE_GENERATION, RotationCommandId};
use crate::{
    CommitmentMatch, MAX_PROMOTION_TICKET_BYTES, parse_said_qb64, pq_pre_rotation_commitment,
    verify_pre_rotation_commitment,
};

const GEN_DERIVATION_DOMAIN: &[u8] = b"selo-core.software-custody.gen.v1\0";
const TICKET_KEY_DOMAIN: &[u8] = b"selo-core.software-custody.ticket-key.v1\0";
const TICKET_MAC_DOMAIN: &[u8] = b"selo-core.software-custody.ticket.v1\0";
const MAX_P256_DERIVATION_ATTEMPTS: u32 = 256;
const WIDE_SEED_DOMAIN: &[u8] = b"selo-core.software-keypair.wide-seed.v1\0";

/// Supported cryptographic signature algorithms for controller and infrastructure keys.
///
/// Every variant delegates key derivation, CESR codes and signing to the `cesr`
/// [`SignatureAlgorithm`] it names through [`KeyAlgorithm::signature_algorithm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over NIST P-256 (`secp256r1`) with mandatory low-$S$ normalization.
    Secp256r1,
    /// ML-DSA-65 (FIPS 204), signed hedged.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), signed hedged.
    MlDsa87,
    /// SLH-DSA-SHAKE-128s (FIPS 205), signed hedged.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-192s (FIPS 205), signed hedged.
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-256s (FIPS 205), signed hedged.
    SlhDsaShake256s,
}

impl KeyAlgorithm {
    /// The `cesr` signature algorithm that derives, encodes and signs for this key algorithm.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519 => SignatureAlgorithm::Ed25519,
            Self::Secp256r1 => SignatureAlgorithm::Secp256r1,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            Self::SlhDsaShake128s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            Self::SlhDsaShake192s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            Self::SlhDsaShake256s => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
        }
    }

    pub(crate) const fn domain_tag(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::Secp256r1 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 4,
            Self::SlhDsaShake128s => 5,
            Self::SlhDsaShake192s => 6,
            Self::SlhDsaShake256s => 7,
        }
    }

    pub(crate) const fn from_domain_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Ed25519),
            2 => Some(Self::Secp256r1),
            3 => Some(Self::MlDsa65),
            4 => Some(Self::MlDsa87),
            5 => Some(Self::SlhDsaShake128s),
            6 => Some(Self::SlhDsaShake192s),
            7 => Some(Self::SlhDsaShake256s),
            _ => None,
        }
    }

    const fn verkey_code(self, transferability: KeyTransferability) -> VerKeyCode {
        match transferability {
            KeyTransferability::Transferable => self.signature_algorithm().verkey_code(),
            KeyTransferability::NonTransferable => {
                self.signature_algorithm().nontransferable_verkey_code()
            }
        }
    }

    const fn wide_dual_index_code(self) -> IndexedSigCode {
        match self {
            Self::Ed25519 => IndexedSigCode::Ed25519Big,
            Self::Secp256r1 => IndexedSigCode::ECDSA256r1Big,
            Self::MlDsa65 => IndexedSigCode::MlDsa65Big,
            Self::MlDsa87 => IndexedSigCode::MlDsa87Big,
            Self::SlhDsaShake128s => IndexedSigCode::SlhDsaShake128sBig,
            Self::SlhDsaShake192s => IndexedSigCode::SlhDsaShake192sBig,
            Self::SlhDsaShake256s => IndexedSigCode::SlhDsaShake256sBig,
        }
    }

    // keripy `Signer.sign` picks the narrow dual-index code only when the prior-next
    // index repeats the signing index and both fit; anything else is the wide code.
    const fn indexed_sig_code(self, index: u32, ondex: Option<u32>) -> IndexedSigCode {
        let algorithm = self.signature_algorithm();
        let Some(prior_next_index) = ondex else {
            return algorithm
                .indexed_code(IndexMode::CurrentOnly)
                .for_index(index);
        };
        let narrow = algorithm.indexed_code(IndexMode::Both);
        if prior_next_index == index && index <= narrow.max_index() {
            narrow
        } else {
            self.wide_dual_index_code()
        }
    }
}

/// Transferability class of a CESR verifying key prefix (`D...`/`1AAJ...` vs `B...`/`1AAI...`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum KeyTransferability {
    /// Transferable key suitable for `icp`/`dip`/`rot`/`drt` controllers.
    Transferable,
    /// Non-transferable basic prefix suitable for infrastructure `NodeAid` bootstrap (HLD §2.3).
    NonTransferable,
}

/// Current staging phase reported by [`SoftwareCustody`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyPhase {
    /// No rotation is currently staged in custody.
    Idle,
    /// A rotation is staged and awaits promotion or abandonment.
    Staged {
        /// Stable rotation command identifier.
        command_id: RotationCommandId,
        /// Target rotation sequence number.
        next_sn: SequenceNo,
    },
}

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

/// Opaque, bounded (`1..=4096` bytes), non-secret device-scoped promotion handle.
///
/// Compares in constant time via [`ConstantTimeEq`] and redacts its contents in `Debug`.
#[derive(Clone, Eq, Serialize)]
pub struct PromotionTicket {
    bytes: Vec<u8>,
}

impl PartialEq for PromotionTicket {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }
}

impl fmt::Debug for PromotionTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PromotionTicket([REDACTED; {} bytes])", self.bytes.len())
    }
}

impl PromotionTicket {
    /// Construct a validated promotion ticket bounded to `1..=MAX_PROMOTION_TICKET_BYTES`.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidTicketLength`] if empty or exceeding 4096 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CustodyError> {
        if bytes.is_empty() || bytes.len() > MAX_PROMOTION_TICKET_BYTES {
            return Err(CustodyError::InvalidTicketLength);
        }
        Ok(Self { bytes })
    }

    /// Borrow the raw ticket bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PromotionTicketWire {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for PromotionTicket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PromotionTicketWire::deserialize(deserializer)?;
        Self::new(wire.bytes).map_err(de::Error::custom)
    }
}

/// Authoritative acknowledgement returned by Phase 2 rotation promotion.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PromotionReceipt {
    /// Device promoted the staged key generation on this call.
    Promoted,
    /// Device had already durably promoted this exact command ID and returned its idempotent ack.
    AlreadyPromoted,
}

/// Authoritative acknowledgement returned by rotation abandonment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AbandonReceipt {
    /// Device discarded and zeroized the uncommitted staged rotation on this call.
    Abandoned,
    /// Device had already durably abandoned this exact command ID and returned its idempotent ack.
    AlreadyAbandoned,
}

/// Algorithm-agile hardware, enclave, KMS, or software signing boundary (HLD §4.2).
///
/// Non-transferable infrastructure nodes (`B...` / `1AAI...`) implement only [`Signer`];
/// transferable controllers additionally implement [`RotationCustody`].
/// Implementations never export raw private key material across this trait.
pub trait Signer {
    /// Backend-specific custody or hardware error.
    type Error: core::error::Error;

    /// Current public verifying key for this signing key slot.
    ///
    /// # Errors
    /// Returns `Self::Error` if the custody backend cannot read or does not hold an active key.
    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error>;

    /// Sign `payload` with the active key at indexed signature position `index`
    /// (and optional prior-next commitment `ondex` during rotation).
    ///
    /// # Errors
    /// Returns `Self::Error` if signing is denied or the hardware backend fails.
    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error>;

    /// Sign `payload` with the active key producing an unindexed CESR [`Cigar`]
    /// (used for non-transferable `-C` witness receipt couples and detached proofs).
    ///
    /// # Errors
    /// Returns `Self::Error` if signing is denied or the hardware backend fails.
    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error>;
}

/// Order sent to a [`RotationCustody`] backend to stage Phase 1 of a 2-phase rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageRotationOrder<'a> {
    /// Stable 16-byte idempotency key for this rotation operation.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extends.
    pub aid: &'a ControllerAid,
    /// Latest committed KEL event SAID (`p`).
    pub prior_said: &'a EventSaid,
    /// Required next KERI sequence number (`s`).
    pub next_sn: SequenceNo,
    /// Algorithm to use when generating/deriving the freshly pre-rotated `g + 2` key.
    pub next_key_algorithm: KeyAlgorithm,
}

/// Public key material and opaque promotion ticket returned by [`RotationCustody::stage_rotation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedKeyMaterial {
    exposed_verifying_key: VerifyingKey<'static>,
    next_key_commitment: Digest<'static>,
    promotion_ticket: PromotionTicket,
}

impl StagedKeyMaterial {
    /// Construct validated staged rotation key material.
    ///
    /// Enforces that `exposed_verifying_key` is transferable and `next_key_commitment`
    /// uses `BLAKE3-512` (`0D`).
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] or [`CustodyError::WeakPreRotationDigest`].
    pub fn new(
        exposed_verifying_key: VerifyingKey<'static>,
        next_key_commitment: Digest<'static>,
        promotion_ticket: PromotionTicket,
    ) -> Result<Self, CustodyError> {
        if !exposed_verifying_key.as_matter().code().is_transferable() {
            return Err(CustodyError::NonTransferableKey);
        }
        if *next_key_commitment.as_matter().code() != DigestCode::Blake3_512 {
            return Err(CustodyError::WeakPreRotationDigest);
        }
        Ok(Self {
            exposed_verifying_key,
            next_key_commitment,
            promotion_ticket,
        })
    }

    /// Pre-rotated public key (`g + 1`) exposed in the rotation event's `k` field.
    #[must_use]
    pub const fn exposed_verifying_key(&self) -> &VerifyingKey<'static> {
        &self.exposed_verifying_key
    }

    /// `BLAKE3-512` commitment digest to the newly staged `g + 2` key for the rotation's `n` field.
    #[must_use]
    pub const fn next_key_commitment(&self) -> &Digest<'static> {
        &self.next_key_commitment
    }

    /// Opaque bounded promotion ticket binding Phase 1 staging to Phase 2 promotion.
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }
}

/// Order asking a [`RotationCustody`] backend to sign a canonical `rot`/`drt` event body
/// using the staged pre-rotated key (`g + 1`) without promoting it to active custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignStagedOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extends.
    pub aid: &'a ControllerAid,
    /// Canonical SAID (`d`) of the rotation event body.
    pub rotation_said: &'a EventSaid,
    /// Unattached canonical JSON bytes of the `rot`/`drt` event body.
    pub payload: &'a [u8],
    /// Position of the exposed key in the rotation's `k` list.
    pub index: u32,
    /// Position of the opened commitment in the prior establishment event's `n` list.
    pub ondex: u32,
    /// Promotion ticket returned by [`RotationCustody::stage_rotation`].
    pub promotion_ticket: &'a PromotionTicket,
}

/// Phase 2 order instructing a [`RotationCustody`] backend to promote a committed rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromotionOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose key event log the rotation extended.
    pub aid: &'a ControllerAid,
    /// Committed rotation event SAID (`d`).
    pub rotation_said: &'a EventSaid,
    /// Promotion ticket bound during Phase 1 staging.
    pub promotion_ticket: &'a PromotionTicket,
}

/// Order instructing a [`RotationCustody`] backend to discard an uncommitted staged rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbandonOrder<'a> {
    /// Stable 16-byte rotation command identifier.
    pub command_id: RotationCommandId,
    /// Identifier (`i`) whose staged rotation is discarded.
    pub aid: &'a ControllerAid,
    /// Promotion ticket bound during Phase 1 staging.
    pub promotion_ticket: &'a PromotionTicket,
}

/// Metadata and promotion ticket for an active staged custody slot, enabling safe
/// orphaned-stage abandonment via [`crate::abandon_orphaned_rotation`] after a pre-persist
/// crash or signing denial once a fresh witness-quorum KEL confirms non-commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedAbandonTarget {
    command_id: RotationCommandId,
    aid: ControllerAid,
    prior_said: EventSaid,
    next_sn: SequenceNo,
    promotion_ticket: PromotionTicket,
}

impl StagedAbandonTarget {
    /// Stable rotation command identifier of the staged slot.
    #[must_use]
    pub const fn command_id(&self) -> RotationCommandId {
        self.command_id
    }

    /// Identifier (`i`) bound to the staged slot.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.aid
    }

    /// Predecessor event SAID (`p`) bound when staging occurred.
    #[must_use]
    pub const fn prior_said(&self) -> &EventSaid {
        &self.prior_said
    }

    /// Target rotation sequence number (`s`) bound when staging occurred.
    #[must_use]
    pub const fn next_sn(&self) -> SequenceNo {
        self.next_sn
    }

    /// Opaque bounded promotion ticket binding the staged slot to abandonment.
    #[must_use]
    pub const fn promotion_ticket(&self) -> &PromotionTicket {
        &self.promotion_ticket
    }
}

/// Crash-safe 2-phase key rotation custody port extending [`Signer`] (HLD §3.1, §4.2).
pub trait RotationCustody: Signer {
    /// `BLAKE3-512` pre-rotation commitment digest for the currently held next key (`g + 1`).
    ///
    /// # Errors
    /// Returns `Self::Error` if the backend cannot compute or read its next-key commitment.
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error>;

    /// Phase 1a: stage a fresh next-next key (`g + 2`) and return `(exposed_vk, next_commitment, ticket)`
    /// while retaining the active key (`g`) untouched.
    ///
    /// Replaying the exact same order while already staged is idempotent; conflicting orders
    /// fail closed.
    ///
    /// # Errors
    /// Returns `Self::Error` on conflict, finalized/abandoned command reuse, or backend failure.
    fn stage_rotation(
        &mut self,
        order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error>;

    /// Phase 1b: validate and sign the canonical `rot`/`drt` body using the pre-rotated key (`g + 1`),
    /// latching the rotation SAID to prevent equivocation on crash retry.
    ///
    /// # Errors
    /// Returns `Self::Error` if the payload is not a matching `rot`/`drt`, conflicts with an
    /// already-signed rotation SAID, or mismatches the staged slot.
    fn sign_staged_rotation(
        &mut self,
        order: &SignStagedOrder<'_>,
    ) -> Result<Siger<'static>, Self::Error>;

    /// Phase 2: promote the staged rotation (`g + 1 -> active`, `g + 2 -> next`, zeroizing `g`).
    ///
    /// Must be idempotent when retried after a crash between promotion and controller acknowledgement.
    ///
    /// # Errors
    /// Returns `Self::Error` on mismatched command/AID/SAID/ticket or unsigned staged slot.
    fn promote_rotation(
        &mut self,
        order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error>;

    /// Discard an uncommitted staged rotation (`g + 2`), keeping active `g` and next `g + 1` intact.
    ///
    /// Must be idempotent when retried after a crash between custody abandonment and controller persist.
    ///
    /// # Errors
    /// Returns `Self::Error` on mismatched command/AID/ticket or when no matching staged/abandoned slot exists.
    fn abandon_rotation(&mut self, order: &AbandonOrder<'_>)
    -> Result<AbandonReceipt, Self::Error>;
}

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

enum ActiveKeySlot {
    Available(SoftwareKeyPair),
    RecoveryPending,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRotationLatch {
    rotation_said_qb64: String,
    payload_blake3_256: [u8; 32],
    index: u32,
    ondex: u32,
}

impl SignedRotationLatch {
    fn matches(&self, said_qb64: &str, payload_digest: &[u8; 32], index: u32, ondex: u32) -> bool {
        self.rotation_said_qb64 == said_qb64
            && bool::from(self.payload_blake3_256.ct_eq(payload_digest))
            && self.index == index
            && self.ondex == ondex
    }
}

struct StagedRotationSlot {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    next_key_algorithm: KeyAlgorithm,
    staged_next_next: SoftwareKeyPair,
    next_key_commitment: Digest<'static>,
    ticket: PromotionTicket,
    signed_latch: Option<SignedRotationLatch>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedCheckpoint {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    next_key_algorithm: KeyAlgorithm,
    staged_verifying_key_qb64: String,
    ticket: PromotionTicket,
    signed_latch: Option<SignedRotationLatch>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PromotedRecord {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    prior_active_generation: u64,
    next_key_algorithm: KeyAlgorithm,
    rotation_said_qb64: String,
    ticket: PromotionTicket,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AbandonedRecord {
    command_id: RotationCommandId,
    aid_qb64: String,
    prior_said_qb64: String,
    next_sn: u128,
    active_generation: u64,
    next_key_algorithm: KeyAlgorithm,
    ticket: PromotionTicket,
}

/// Non-secret checkpoint capturing [`SoftwareCustody`] state for durable restart recovery.
///
/// Contains zero private key material and embeds expected public verifying keys so
/// [`SoftwareCustody::resume`] fails closed on wrong derivation seeds or mismatched keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareCustodyCheckpoint {
    active_generation: u64,
    active_algorithm: Option<KeyAlgorithm>,
    active_verifying_key_qb64: Option<String>,
    next_algorithm: KeyAlgorithm,
    next_verifying_key_qb64: String,
    staged: Option<StagedCheckpoint>,
    last_promoted: Option<PromotedRecord>,
    last_abandoned: Option<AbandonedRecord>,
}

/// In-memory software [`Signer`] + [`RotationCustody`] implementation with deterministic
/// keyed `BLAKE3` generation derivation, `zeroize`/`secrecy`/`subtle` hygiene, low-$S$
/// P-256 signing, equivocation latching, and idempotent restart recovery.
pub struct SoftwareCustody {
    active: ActiveKeySlot,
    next: SoftwareKeyPair,
    derivation_seed: SecretSeed,
    active_generation: u64,
    staged: Option<StagedRotationSlot>,
    last_promoted: Option<PromotedRecord>,
    last_abandoned: Option<AbandonedRecord>,
}

impl fmt::Debug for SoftwareCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareCustody")
            .field("active_generation", &self.active_generation)
            .field("phase", &self.phase())
            .field("next_verifying_key", &self.next.verifying_key.to_qb64())
            .finish_non_exhaustive()
    }
}

impl SoftwareCustody {
    /// Initialize a deterministic software custody instance at generation `0` from `master_seed`.
    ///
    /// # Errors
    /// Returns [`CustodyError`] if key derivation or CESR encoding fails.
    pub fn from_seed(
        algorithm: KeyAlgorithm,
        master_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        let active = derive_generation_keypair(&master_seed, 0, algorithm)?;
        let next = derive_generation_keypair(&master_seed, 1, algorithm)?;
        Ok(Self {
            active: ActiveKeySlot::Available(active),
            next,
            derivation_seed: master_seed,
            active_generation: 0,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Initialize a software custody instance with explicit initial active and pre-rotated
    /// next key pairs plus `derivation_seed` for subsequent staged rotations.
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] if either key pair is non-transferable.
    pub fn with_initial_keys(
        active: SoftwareKeyPair,
        next: SoftwareKeyPair,
        derivation_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        if active.transferability != KeyTransferability::Transferable
            || next.transferability != KeyTransferability::Transferable
        {
            return Err(CustodyError::NonTransferableKey);
        }
        Ok(Self {
            active: ActiveKeySlot::Available(active),
            next,
            derivation_seed,
            active_generation: 0,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Initialize a recovery-mode software custody instance for lost-device recovery (HLD §4.3).
    ///
    /// Holds only the recovered pre-rotated `recovered_next` key (`active_generation + 1`);
    /// ordinary signing calls fail with [`CustodyError::ActiveKeyUnavailable`] until the
    /// recovery rotation commits and promotes `recovered_next` into active custody.
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] or [`CustodyError::GenerationOverflow`].
    pub fn for_recovery(
        active_generation: u64,
        recovered_next: SoftwareKeyPair,
        derivation_seed: SecretSeed,
    ) -> Result<Self, CustodyError> {
        if recovered_next.transferability != KeyTransferability::Transferable {
            return Err(CustodyError::NonTransferableKey);
        }
        if active_generation > MAX_PREPARABLE_GENERATION {
            return Err(CustodyError::GenerationOverflow);
        }
        Ok(Self {
            active: ActiveKeySlot::RecoveryPending,
            next: recovered_next,
            derivation_seed,
            active_generation,
            staged: None,
            last_promoted: None,
            last_abandoned: None,
        })
    }

    /// Capture a non-secret checkpoint suitable for durable persistence across restarts.
    #[must_use]
    pub fn checkpoint(&self) -> SoftwareCustodyCheckpoint {
        let (active_algorithm, active_verifying_key_qb64) = match &self.active {
            ActiveKeySlot::Available(pair) => {
                (Some(pair.algorithm), Some(pair.verifying_key.to_qb64()))
            }
            ActiveKeySlot::RecoveryPending => (None, None),
        };
        let staged = self.staged.as_ref().map(|slot| StagedCheckpoint {
            command_id: slot.command_id,
            aid_qb64: slot.aid_qb64.clone(),
            prior_said_qb64: slot.prior_said_qb64.clone(),
            next_sn: slot.next_sn,
            next_key_algorithm: slot.next_key_algorithm,
            staged_verifying_key_qb64: slot.staged_next_next.verifying_key.to_qb64(),
            ticket: slot.ticket.clone(),
            signed_latch: slot.signed_latch.clone(),
        });
        SoftwareCustodyCheckpoint {
            active_generation: self.active_generation,
            active_algorithm,
            active_verifying_key_qb64,
            next_algorithm: self.next.algorithm,
            next_verifying_key_qb64: self.next.verifying_key.to_qb64(),
            staged,
            last_promoted: self.last_promoted.clone(),
            last_abandoned: self.last_abandoned.clone(),
        }
    }

    /// Reconstruct a [`SoftwareCustody`] instance from `derivation_seed` and a non-secret
    /// [`SoftwareCustodyCheckpoint`], verifying that re-derived public verifying keys,
    /// cross-field invariants, and all ticket MACs match the checkpoint.
    ///
    /// # Errors
    /// Returns [`CustodyError::InvalidCheckpoint`] if the seed, public keys, invariants,
    /// or authenticated tickets disagree with the checkpoint.
    pub fn resume(
        derivation_seed: SecretSeed,
        checkpoint: &SoftwareCustodyCheckpoint,
    ) -> Result<Self, CustodyError> {
        validate_checkpoint_invariants(&derivation_seed, checkpoint)?;
        let active = resume_active_slot(&derivation_seed, checkpoint)?;
        let next_gen = checkpoint
            .active_generation
            .checked_add(1)
            .ok_or(CustodyError::GenerationOverflow)?;
        let next =
            derive_generation_keypair(&derivation_seed, next_gen, checkpoint.next_algorithm)?;
        if next.verifying_key.to_qb64() != checkpoint.next_verifying_key_qb64 {
            return Err(CustodyError::InvalidCheckpoint);
        }
        let staged = match &checkpoint.staged {
            Some(staged_cp) => Some(resume_staged_slot(
                &derivation_seed,
                checkpoint.active_generation,
                staged_cp,
            )?),
            None => None,
        };
        Ok(Self {
            active,
            next,
            derivation_seed,
            active_generation: checkpoint.active_generation,
            staged,
            last_promoted: checkpoint.last_promoted.clone(),
            last_abandoned: checkpoint.last_abandoned.clone(),
        })
    }

    /// Reconstruct a [`SoftwareCustody`] instance originally initialized via
    /// [`SoftwareCustody::for_recovery`] (where one key slot holds an external reserve
    /// recovery keypair rather than a key derived from `derivation_seed`).
    ///
    /// Supports both mid-recovery restarts (`RecoveryPending`: `external_key` supplies `next`)
    /// and post-recovery restarts (`Available`: `external_key` supplies `active`, while `next`
    /// is re-derived from `derivation_seed` at `active_generation + 1`).
    ///
    /// # Errors
    /// Returns [`CustodyError::NonTransferableKey`] if `external_key` is non-transferable,
    /// or [`CustodyError::InvalidCheckpoint`] if public keys, invariants, or ticket MACs mismatch.
    pub fn resume_with_external_key(
        derivation_seed: SecretSeed,
        external_key: SoftwareKeyPair,
        checkpoint: &SoftwareCustodyCheckpoint,
    ) -> Result<Self, CustodyError> {
        if external_key.transferability != KeyTransferability::Transferable {
            return Err(CustodyError::NonTransferableKey);
        }
        validate_checkpoint_invariants(&derivation_seed, checkpoint)?;
        let (active, next) = match (
            checkpoint.active_algorithm,
            &checkpoint.active_verifying_key_qb64,
        ) {
            (None, None) => {
                if external_key.algorithm != checkpoint.next_algorithm
                    || external_key.verifying_key.to_qb64() != checkpoint.next_verifying_key_qb64
                {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                (ActiveKeySlot::RecoveryPending, external_key)
            }
            (Some(active_algo), Some(expected_active_vk)) => {
                if external_key.algorithm != active_algo
                    || &external_key.verifying_key.to_qb64() != expected_active_vk
                {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                let next_gen = checkpoint
                    .active_generation
                    .checked_add(1)
                    .ok_or(CustodyError::GenerationOverflow)?;
                let derived_next = derive_generation_keypair(
                    &derivation_seed,
                    next_gen,
                    checkpoint.next_algorithm,
                )?;
                if derived_next.verifying_key.to_qb64() != checkpoint.next_verifying_key_qb64 {
                    return Err(CustodyError::InvalidCheckpoint);
                }
                (ActiveKeySlot::Available(external_key), derived_next)
            }
            _ => return Err(CustodyError::InvalidCheckpoint),
        };
        let staged = match &checkpoint.staged {
            Some(staged_cp) => Some(resume_staged_slot(
                &derivation_seed,
                checkpoint.active_generation,
                staged_cp,
            )?),
            None => None,
        };
        Ok(Self {
            active,
            next,
            derivation_seed,
            active_generation: checkpoint.active_generation,
            staged,
            last_promoted: checkpoint.last_promoted.clone(),
            last_abandoned: checkpoint.last_abandoned.clone(),
        })
    }

    /// Inspect the currently staged rotation's abandonment metadata and promotion ticket, if any.
    ///
    /// Enables safe recovery via [`crate::abandon_orphaned_rotation`] when a process crashed
    /// or signing was denied before [`crate::PendingRotation`] was persisted.
    #[must_use]
    pub fn staged_abandon_target(&self) -> Option<StagedAbandonTarget> {
        let slot = self.staged.as_ref()?;
        Some(StagedAbandonTarget {
            command_id: slot.command_id,
            aid: ControllerAid::parse(&slot.aid_qb64).ok()?,
            prior_said: EventSaid::parse(&slot.prior_said_qb64).ok()?,
            next_sn: SequenceNo::new(slot.next_sn),
            promotion_ticket: slot.ticket.clone(),
        })
    }

    /// Current active key generation (`0` at inception).
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.active_generation
    }

    /// Current staging phase (`Idle` or `Staged`).
    #[must_use]
    pub const fn phase(&self) -> CustodyPhase {
        match &self.staged {
            None => CustodyPhase::Idle,
            Some(slot) => CustodyPhase::Staged {
                command_id: slot.command_id,
                next_sn: SequenceNo::new(slot.next_sn),
            },
        }
    }

    fn active_keypair(&self) -> Result<&SoftwareKeyPair, CustodyError> {
        match &self.active {
            ActiveKeySlot::Available(pair) => Ok(pair),
            ActiveKeySlot::RecoveryPending => Err(CustodyError::ActiveKeyUnavailable),
        }
    }
}

impl Signer for SoftwareCustody {
    type Error = CustodyError;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        Ok(self.active_keypair()?.verifying_key())
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        self.active_keypair()?.sign_indexed(payload, index, ondex)
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        self.active_keypair()?.sign_unindexed(payload)
    }
}

impl RotationCustody for SoftwareCustody {
    fn next_key_commitment(&self) -> Result<Digest<'static>, Self::Error> {
        self.next.pre_rotation_commitment()
    }

    fn stage_rotation(
        &mut self,
        order: &StageRotationOrder<'_>,
    ) -> Result<StagedKeyMaterial, Self::Error> {
        if let Some(slot) = &self.staged {
            return replay_or_reject_staged(slot, &self.next, order);
        }
        if let Some(promoted) = &self.last_promoted
            && promoted.command_id == order.command_id
        {
            return Err(CustodyError::CommandAlreadyFinalized);
        }
        if let Some(abandoned) = &self.last_abandoned
            && abandoned.command_id == order.command_id
        {
            return Err(CustodyError::CommandAlreadyAbandoned);
        }
        if self.active_generation > MAX_PREPARABLE_GENERATION {
            return Err(CustodyError::GenerationOverflow);
        }
        let next_next_gen = self.active_generation + 2;
        let staged_next_next = derive_generation_keypair(
            &self.derivation_seed,
            next_next_gen,
            order.next_key_algorithm,
        )?;
        let next_key_commitment = staged_next_next.pre_rotation_commitment()?;
        let aid_qb64 = order.aid.to_qb64();
        let prior_said_qb64 = order.prior_said.to_qb64();
        let ticket = compute_promotion_ticket(
            &self.derivation_seed,
            &TicketInputs {
                command_id: order.command_id,
                aid_qb64: &aid_qb64,
                prior_said_qb64: &prior_said_qb64,
                next_sn: order.next_sn.value(),
                active_generation: self.active_generation,
                next_key_algorithm: order.next_key_algorithm,
            },
        )?;
        let material = StagedKeyMaterial::new(
            self.next.verifying_key(),
            next_key_commitment.clone(),
            ticket.clone(),
        )?;
        self.staged = Some(StagedRotationSlot {
            command_id: order.command_id,
            aid_qb64,
            prior_said_qb64,
            next_sn: order.next_sn.value(),
            next_key_algorithm: order.next_key_algorithm,
            staged_next_next,
            next_key_commitment,
            ticket,
            signed_latch: None,
        });
        Ok(material)
    }

    fn sign_staged_rotation(
        &mut self,
        order: &SignStagedOrder<'_>,
    ) -> Result<Siger<'static>, Self::Error> {
        let Some(slot) = self.staged.as_mut() else {
            return Err(CustodyError::NoStagedRotation);
        };
        validate_sign_order_against_slot(slot, order)?;
        let event = KeriEvent::deserialize(order.payload, DEFAULT_CESR_FRAME_LIMITS.json)
            .map_err(|source| CustodyError::InvalidRotationPayload { source })?;
        let rotation = extract_rotation_body(&event)?;
        validate_rotation_body(slot, &self.next.verifying_key, rotation, order)?;

        let said_qb64 = order.rotation_said.to_qb64();
        let payload_digest = *blake3::hash(order.payload).as_bytes();
        if let Some(latched) = &slot.signed_latch
            && !latched.matches(&said_qb64, &payload_digest, order.index, order.ondex)
        {
            return Err(CustodyError::ConflictingRotationPayload);
        }

        let sig = self
            .next
            .sign_indexed(order.payload, order.index, Some(order.ondex))?;
        if slot.signed_latch.is_none() {
            slot.signed_latch = Some(SignedRotationLatch {
                rotation_said_qb64: said_qb64,
                payload_blake3_256: payload_digest,
                index: order.index,
                ondex: order.ondex,
            });
        }
        Ok(sig)
    }

    fn promote_rotation(
        &mut self,
        order: &PromotionOrder<'_>,
    ) -> Result<PromotionReceipt, Self::Error> {
        if let Some(slot) = &self.staged {
            validate_promotion_order(slot, order)?;
            let prior_active_generation = self.active_generation;
            let next_gen = prior_active_generation
                .checked_add(1)
                .ok_or(CustodyError::GenerationOverflow)?;
            let Some(taken) = self.staged.take() else {
                return Err(CustodyError::NoStagedRotation);
            };
            let new_active = core::mem::replace(&mut self.next, taken.staged_next_next);
            self.active = ActiveKeySlot::Available(new_active);
            self.active_generation = next_gen;
            self.last_promoted = Some(PromotedRecord {
                command_id: taken.command_id,
                aid_qb64: taken.aid_qb64,
                prior_said_qb64: taken.prior_said_qb64,
                next_sn: taken.next_sn,
                prior_active_generation,
                next_key_algorithm: taken.next_key_algorithm,
                rotation_said_qb64: order.rotation_said.to_qb64(),
                ticket: taken.ticket,
            });
            return Ok(PromotionReceipt::Promoted);
        }
        if let Some(promoted) = &self.last_promoted
            && promoted.command_id == order.command_id
        {
            if promoted.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if promoted.rotation_said_qb64 != order.rotation_said.to_qb64() {
                return Err(CustodyError::ConflictingRotationPayload);
            }
            if &promoted.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            return Ok(PromotionReceipt::AlreadyPromoted);
        }
        Err(CustodyError::NoStagedRotation)
    }

    fn abandon_rotation(
        &mut self,
        order: &AbandonOrder<'_>,
    ) -> Result<AbandonReceipt, Self::Error> {
        if let Some(slot) = &self.staged {
            if slot.command_id != order.command_id {
                return Err(CustodyError::CommandMismatch);
            }
            if slot.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if &slot.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            let Some(taken) = self.staged.take() else {
                return Err(CustodyError::NoStagedRotation);
            };
            self.last_abandoned = Some(AbandonedRecord {
                command_id: taken.command_id,
                aid_qb64: taken.aid_qb64,
                prior_said_qb64: taken.prior_said_qb64,
                next_sn: taken.next_sn,
                active_generation: self.active_generation,
                next_key_algorithm: taken.next_key_algorithm,
                ticket: taken.ticket,
            });
            return Ok(AbandonReceipt::Abandoned);
        }
        if let Some(abandoned) = &self.last_abandoned
            && abandoned.command_id == order.command_id
        {
            if abandoned.aid_qb64 != order.aid.to_qb64() {
                return Err(CustodyError::AidMismatch);
            }
            if &abandoned.ticket != order.promotion_ticket {
                return Err(CustodyError::TicketMismatch);
            }
            return Ok(AbandonReceipt::AlreadyAbandoned);
        }
        Err(CustodyError::NoStagedRotation)
    }
}

fn replay_or_reject_staged(
    slot: &StagedRotationSlot,
    next_pair: &SoftwareKeyPair,
    order: &StageRotationOrder<'_>,
) -> Result<StagedKeyMaterial, CustodyError> {
    if slot.command_id == order.command_id
        && slot.aid_qb64 == order.aid.to_qb64()
        && slot.prior_said_qb64 == order.prior_said.to_qb64()
        && slot.next_sn == order.next_sn.value()
        && slot.next_key_algorithm == order.next_key_algorithm
    {
        return StagedKeyMaterial::new(
            next_pair.verifying_key(),
            slot.next_key_commitment.clone(),
            slot.ticket.clone(),
        );
    }
    Err(CustodyError::PendingRotationConflict)
}

fn validate_sign_order_against_slot(
    slot: &StagedRotationSlot,
    order: &SignStagedOrder<'_>,
) -> Result<(), CustodyError> {
    if slot.command_id != order.command_id {
        return Err(CustodyError::CommandMismatch);
    }
    if slot.aid_qb64 != order.aid.to_qb64() {
        return Err(CustodyError::AidMismatch);
    }
    if &slot.ticket != order.promotion_ticket {
        return Err(CustodyError::TicketMismatch);
    }
    Ok(())
}

fn extract_rotation_body<'a>(
    event: &'a KeriEvent<'a>,
) -> Result<&'a RotationEvent<'a>, CustodyError> {
    match event {
        KeriEvent::Rotation(rot) => Ok(rot),
        KeriEvent::DelegatedRotation(drt) => Ok(drt.rotation()),
        _ => Err(CustodyError::PayloadKeyMismatch),
    }
}

fn validate_rotation_body(
    slot: &StagedRotationSlot,
    expected_exposed_vk: &VerifyingKey<'_>,
    rotation: &RotationEvent<'_>,
    order: &SignStagedOrder<'_>,
) -> Result<(), CustodyError> {
    if identifier_qb64(rotation.prefix()) != slot.aid_qb64
        || rotation.prior_event_said().to_qb64() != slot.prior_said_qb64
        || rotation.sn().value() != slot.next_sn
        || rotation.said() != order.rotation_said.as_said()
    {
        return Err(CustodyError::PayloadKeyMismatch);
    }
    let Ok(key_idx) = usize::try_from(order.index) else {
        return Err(CustodyError::PayloadKeyMismatch);
    };
    if rotation.keys().get(key_idx) != Some(expected_exposed_vk) {
        return Err(CustodyError::PayloadKeyMismatch);
    }
    validate_rotation_commitments(rotation, &slot.staged_next_next.verifying_key)
}

fn validate_rotation_commitments(
    rotation: &RotationEvent<'_>,
    staged_next_next_vk: &VerifyingKey<'_>,
) -> Result<(), CustodyError> {
    if rotation.next_keys().is_empty() {
        return Err(CustodyError::PayloadCommitmentMismatch);
    }
    let mut contains_staged = false;
    for digest in rotation.next_keys() {
        if *digest.as_matter().code() != DigestCode::Blake3_512 {
            return Err(CustodyError::WeakPreRotationDigest);
        }
        let matched = verify_pre_rotation_commitment(staged_next_next_vk, digest)
            .map_err(|source| CustodyError::DigestComputation { source })?;
        if matched == CommitmentMatch::Matched {
            contains_staged = true;
        }
    }
    if !contains_staged {
        return Err(CustodyError::PayloadCommitmentMismatch);
    }
    Ok(())
}

fn validate_promotion_order(
    slot: &StagedRotationSlot,
    order: &PromotionOrder<'_>,
) -> Result<(), CustodyError> {
    if slot.command_id != order.command_id {
        return Err(CustodyError::CommandMismatch);
    }
    if slot.aid_qb64 != order.aid.to_qb64() {
        return Err(CustodyError::AidMismatch);
    }
    if &slot.ticket != order.promotion_ticket {
        return Err(CustodyError::TicketMismatch);
    }
    let Some(latched) = &slot.signed_latch else {
        return Err(CustodyError::RotationNotSigned);
    };
    if latched.rotation_said_qb64 != order.rotation_said.to_qb64() {
        return Err(CustodyError::ConflictingRotationPayload);
    }
    Ok(())
}

fn validate_checkpoint_invariants(
    derivation_seed: &SecretSeed,
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<(), CustodyError> {
    if checkpoint.active_algorithm.is_none()
        && checkpoint.active_verifying_key_qb64.is_none()
        && checkpoint.active_generation > MAX_PREPARABLE_GENERATION
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let Some(promoted) = &checkpoint.last_promoted {
        validate_promoted_record(derivation_seed, checkpoint.active_generation, promoted)?;
    }
    if let Some(abandoned) = &checkpoint.last_abandoned {
        validate_abandoned_record(derivation_seed, checkpoint.active_generation, abandoned)?;
    }
    validate_disjoint_checkpoint_commands(checkpoint)
}

fn validate_promoted_record(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    promoted: &PromotedRecord,
) -> Result<(), CustodyError> {
    if promoted.prior_active_generation >= active_generation
        || parse_said_qb64(&promoted.rotation_said_qb64).is_none()
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: promoted.command_id,
            aid_qb64: &promoted.aid_qb64,
            prior_said_qb64: &promoted.prior_said_qb64,
            next_sn: promoted.next_sn,
            active_generation: promoted.prior_active_generation,
            next_key_algorithm: promoted.next_key_algorithm,
        },
    )?;
    if expected != promoted.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

fn validate_abandoned_record(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    abandoned: &AbandonedRecord,
) -> Result<(), CustodyError> {
    if abandoned.active_generation > active_generation {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: abandoned.command_id,
            aid_qb64: &abandoned.aid_qb64,
            prior_said_qb64: &abandoned.prior_said_qb64,
            next_sn: abandoned.next_sn,
            active_generation: abandoned.active_generation,
            next_key_algorithm: abandoned.next_key_algorithm,
        },
    )?;
    if expected != abandoned.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

fn validate_disjoint_checkpoint_commands(
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<(), CustodyError> {
    let staged_id = checkpoint.staged.as_ref().map(|s| s.command_id);
    let promoted_id = checkpoint.last_promoted.as_ref().map(|p| p.command_id);
    let abandoned_id = checkpoint.last_abandoned.as_ref().map(|a| a.command_id);
    if let (Some(s), Some(p)) = (staged_id, promoted_id)
        && s == p
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let (Some(s), Some(a)) = (staged_id, abandoned_id)
        && s == a
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    if let (Some(p), Some(a)) = (promoted_id, abandoned_id)
        && p == a
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    Ok(())
}

fn resume_active_slot(
    derivation_seed: &SecretSeed,
    checkpoint: &SoftwareCustodyCheckpoint,
) -> Result<ActiveKeySlot, CustodyError> {
    match (
        &checkpoint.active_algorithm,
        &checkpoint.active_verifying_key_qb64,
    ) {
        (Some(algo), Some(expected_vk)) => {
            let pair =
                derive_generation_keypair(derivation_seed, checkpoint.active_generation, *algo)?;
            if &pair.verifying_key.to_qb64() != expected_vk {
                return Err(CustodyError::InvalidCheckpoint);
            }
            Ok(ActiveKeySlot::Available(pair))
        }
        (None, None) => Ok(ActiveKeySlot::RecoveryPending),
        _ => Err(CustodyError::InvalidCheckpoint),
    }
}

fn resume_staged_slot(
    derivation_seed: &SecretSeed,
    active_generation: u64,
    staged_cp: &StagedCheckpoint,
) -> Result<StagedRotationSlot, CustodyError> {
    if active_generation > MAX_PREPARABLE_GENERATION {
        return Err(CustodyError::GenerationOverflow);
    }
    if let Some(latch) = &staged_cp.signed_latch
        && parse_said_qb64(&latch.rotation_said_qb64).is_none()
    {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let staged_next_next = derive_generation_keypair(
        derivation_seed,
        active_generation + 2,
        staged_cp.next_key_algorithm,
    )?;
    if staged_next_next.verifying_key.to_qb64() != staged_cp.staged_verifying_key_qb64 {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let expected_ticket = compute_promotion_ticket(
        derivation_seed,
        &TicketInputs {
            command_id: staged_cp.command_id,
            aid_qb64: &staged_cp.aid_qb64,
            prior_said_qb64: &staged_cp.prior_said_qb64,
            next_sn: staged_cp.next_sn,
            active_generation,
            next_key_algorithm: staged_cp.next_key_algorithm,
        },
    )?;
    if expected_ticket != staged_cp.ticket {
        return Err(CustodyError::InvalidCheckpoint);
    }
    let next_key_commitment = staged_next_next.pre_rotation_commitment()?;
    Ok(StagedRotationSlot {
        command_id: staged_cp.command_id,
        aid_qb64: staged_cp.aid_qb64.clone(),
        prior_said_qb64: staged_cp.prior_said_qb64.clone(),
        next_sn: staged_cp.next_sn,
        next_key_algorithm: staged_cp.next_key_algorithm,
        staged_next_next,
        next_key_commitment,
        ticket: staged_cp.ticket.clone(),
        signed_latch: staged_cp.signed_latch.clone(),
    })
}

struct TicketInputs<'a> {
    command_id: RotationCommandId,
    aid_qb64: &'a str,
    prior_said_qb64: &'a str,
    next_sn: u128,
    active_generation: u64,
    next_key_algorithm: KeyAlgorithm,
}

fn derive_generation_keypair(
    derivation_seed: &SecretSeed,
    generation: u64,
    algorithm: KeyAlgorithm,
) -> Result<SoftwareKeyPair, CustodyError> {
    for counter in 0..MAX_P256_DERIVATION_ATTEMPTS {
        let mut raw = derive_candidate_seed(derivation_seed, generation, algorithm, counter);
        let Ok(seed) = SecretSeed::from_bytes(&mut raw) else {
            continue;
        };
        match SoftwareKeyPair::from_seed(algorithm, seed) {
            Ok(pair) => return Ok(pair),
            Err(CustodyError::InvalidP256Scalar) => {}
            Err(err) => return Err(err),
        }
    }
    Err(CustodyError::InvalidP256Scalar)
}

fn derive_candidate_seed(
    derivation_seed: &SecretSeed,
    generation: u64,
    algorithm: KeyAlgorithm,
    counter: u32,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(derivation_seed.expose()));
    hasher.update(GEN_DERIVATION_DOMAIN);
    hasher.update(&generation.to_le_bytes());
    hasher.update(&[algorithm.domain_tag()]);
    hasher.update(&counter.to_le_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    Zeroizing::new(hasher.finalize_xof()).fill(&mut *out);
    out
}

fn compute_promotion_ticket(
    derivation_seed: &SecretSeed,
    inputs: &TicketInputs<'_>,
) -> Result<PromotionTicket, CustodyError> {
    let mut key_hasher = Zeroizing::new(blake3::Hasher::new_keyed(derivation_seed.expose()));
    key_hasher.update(TICKET_KEY_DOMAIN);
    let mut ticket_key = Zeroizing::new([0u8; 32]);
    Zeroizing::new(key_hasher.finalize_xof()).fill(&mut *ticket_key);

    let mut mac_hasher = Zeroizing::new(blake3::Hasher::new_keyed(&ticket_key));
    mac_hasher.update(TICKET_MAC_DOMAIN);
    mac_hasher.update(inputs.command_id.as_bytes());
    update_len_prefixed(&mut mac_hasher, inputs.aid_qb64.as_bytes());
    update_len_prefixed(&mut mac_hasher, inputs.prior_said_qb64.as_bytes());
    mac_hasher.update(&inputs.next_sn.to_le_bytes());
    mac_hasher.update(&inputs.active_generation.to_le_bytes());
    mac_hasher.update(&[inputs.next_key_algorithm.domain_tag()]);
    let tag = mac_hasher.finalize();
    PromotionTicket::new(tag.as_bytes().to_vec())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, field: &[u8]) {
    let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(field);
}

#[cfg(test)]
mod tests {
    use super::{KeyAlgorithm, SecretSeed};
    use crate::error::CustodyError;
    use alloc::boxed::Box;
    use cesr::core::indexer::code::IndexedSigCode;
    use secrecy::{ExposeSecret, SecretBox};
    use zeroize::Zeroize;

    struct AlgorithmCodes {
        algorithm: KeyAlgorithm,
        wire_tag: u8,
        current_only: IndexedSigCode,
        wide_current_only: IndexedSigCode,
        narrow: IndexedSigCode,
        wide: IndexedSigCode,
    }

    const ALGORITHM_CODES: [AlgorithmCodes; 7] = [
        AlgorithmCodes {
            algorithm: KeyAlgorithm::Ed25519,
            wire_tag: 1,
            current_only: IndexedSigCode::Ed25519Crt,
            wide_current_only: IndexedSigCode::Ed25519BigCrt,
            narrow: IndexedSigCode::Ed25519,
            wide: IndexedSigCode::Ed25519Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::Secp256r1,
            wire_tag: 2,
            current_only: IndexedSigCode::ECDSA256r1Crt,
            wide_current_only: IndexedSigCode::ECDSA256r1BigCrt,
            narrow: IndexedSigCode::ECDSA256r1,
            wide: IndexedSigCode::ECDSA256r1Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::MlDsa65,
            wire_tag: 3,
            current_only: IndexedSigCode::MlDsa65Crt,
            wide_current_only: IndexedSigCode::MlDsa65BigCrt,
            narrow: IndexedSigCode::MlDsa65,
            wide: IndexedSigCode::MlDsa65Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::MlDsa87,
            wire_tag: 4,
            current_only: IndexedSigCode::MlDsa87Crt,
            wide_current_only: IndexedSigCode::MlDsa87BigCrt,
            narrow: IndexedSigCode::MlDsa87,
            wide: IndexedSigCode::MlDsa87Big,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake128s,
            wire_tag: 5,
            current_only: IndexedSigCode::SlhDsaShake128sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake128sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake128s,
            wide: IndexedSigCode::SlhDsaShake128sBig,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake192s,
            wire_tag: 6,
            current_only: IndexedSigCode::SlhDsaShake192sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake192sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake192s,
            wide: IndexedSigCode::SlhDsaShake192sBig,
        },
        AlgorithmCodes {
            algorithm: KeyAlgorithm::SlhDsaShake256s,
            wire_tag: 7,
            current_only: IndexedSigCode::SlhDsaShake256sCrt,
            wide_current_only: IndexedSigCode::SlhDsaShake256sBigCrt,
            narrow: IndexedSigCode::SlhDsaShake256s,
            wide: IndexedSigCode::SlhDsaShake256sBig,
        },
    ];

    #[test]
    fn every_algorithm_picks_the_indexed_code_its_indices_need() {
        for codes in ALGORITHM_CODES {
            let algorithm = codes.algorithm;
            assert_eq!(algorithm.indexed_sig_code(0, None), codes.current_only);
            assert_eq!(algorithm.indexed_sig_code(63, None), codes.current_only);
            assert_eq!(
                algorithm.indexed_sig_code(64, None),
                codes.wide_current_only
            );
            assert_eq!(algorithm.indexed_sig_code(0, Some(0)), codes.narrow);
            assert_eq!(algorithm.indexed_sig_code(63, Some(63)), codes.narrow);
            assert_eq!(algorithm.indexed_sig_code(64, Some(64)), codes.wide);
            assert_eq!(algorithm.indexed_sig_code(1, Some(0)), codes.wide);
            assert_eq!(algorithm.indexed_sig_code(0, Some(1)), codes.wide);
        }
    }

    #[test]
    fn every_algorithm_keeps_its_wire_tag() {
        for codes in ALGORITHM_CODES {
            assert_eq!(codes.algorithm.domain_tag(), codes.wire_tag);
            assert_eq!(
                KeyAlgorithm::from_domain_tag(codes.wire_tag),
                Some(codes.algorithm)
            );
        }
        for unassigned in [0, 8, u8::MAX] {
            assert_eq!(KeyAlgorithm::from_domain_tag(unassigned), None);
        }
    }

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
