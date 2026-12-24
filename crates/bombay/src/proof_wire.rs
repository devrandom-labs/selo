//! Canonical, domain-separated, length-prefixed binary proof framing for `selo-bombay`.
//!
//! All KERI/CESR identifiers and signatures are validated as exact canonical qualified
//! Base64 bytes (zero `serde_json` re-serialization of KERI payloads, HLD §3.2).

use std::collections::BTreeSet;

use bombay::ports::identity::{
    AdvertisementWithdrawal, AuthorityTime, DelegationGrant, DeploymentId, GrantId, GrantParent,
    NodeAdvertisement, PrincipalAid, ProofPurpose, ProofSubject, RequestBinding, RequestScope,
    TopicPublicationBinding, VerificationEpoch,
};
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, SignatureCode};
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::digest;
use p256::ecdsa::Signature as P256Signature;
use selo_core::Signer;

use crate::identity_error::SeloIdentityError;
use crate::proof_checks::{is_non_transferable_aid, validate_signer_for_aid};
use crate::proof_codec::{
    WireReader, decode_body, decode_signature, decode_signed_grant, encode_body,
    encode_grant_fields, encode_signature, encode_signed_grant, purpose_tag, read_principal_aid,
    wire_err, write_len_str,
};

/// Domain separator for Bombay message proof envelopes.
pub const PROOF_DOMAIN: &[u8] = b"selo.bombay.proof.v1\0";
/// Domain separator for signed delegation grants inside `Request` proofs.
pub const DELEGATION_GRANT_DOMAIN: &[u8] = b"selo.bombay.delegation-grant.v1\0";
/// Wire format version for [`ProofEnvelope`].
pub const PROOF_WIRE_VERSION: u8 = 1;
/// Maximum protected payload size hashed by `proof_signing_transcript` (16 MiB, covers `Forward`).
pub const MAX_PROTECTED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum encoded [`ProofEnvelope`] size (matches Bombay `HIGH_ASSURANCE_MESH_WIRE_LIMITS.proof_bytes`).
pub const MAX_PROOF_ENVELOPE_BYTES: usize = 131_072;
/// Maximum UTF-8 byte length for identity names, topics, and KERI identifiers.
pub const MAX_IDENTITY_STR_BYTES: usize = 256;
/// Maximum qb64 length for a single CESR signature (covers classical Ed25519/P-256 and
/// post-quantum ML-DSA-65/87 and SLH-DSA-SHAKE-128s/192s/256s within `MAX_PROOF_ENVELOPE_BYTES`).
pub(crate) const MAX_SIGNATURE_QB64_BYTES: usize = 70_000;
/// Maximum UTF-8 byte length for `AdvertisementEndpoint` (matches Bombay limit).
pub const MAX_ENDPOINT_STR_BYTES: usize = 1_024;
/// Maximum delegation chain depth encoded in one `Request` proof.
pub const MAX_DELEGATION_DEPTH: usize = 8;
/// Maximum scopes encoded per [`SignedDelegationGrant`].
pub const MAX_SCOPES_PER_GRANT: usize = 64;
/// Maximum protocols encoded in one `NodeAdvertisement`.
pub const MAX_ADV_PROTOCOLS: usize = 64;
/// Maximum endpoints encoded in one `NodeAdvertisement`.
pub const MAX_ADV_ENDPOINTS: usize = 16;

pub(crate) const PURPOSE_REQUEST: u8 = 1;
pub(crate) const PURPOSE_FORWARD: u8 = 2;
pub(crate) const PURPOSE_REPLY: u8 = 3;
pub(crate) const PURPOSE_DENIAL: u8 = 4;
pub(crate) const PURPOSE_NODE_ADVERTISEMENT: u8 = 5;
pub(crate) const PURPOSE_ADVERTISEMENT_WITHDRAWAL: u8 = 6;
pub(crate) const PURPOSE_TOPIC_PUBLICATION: u8 = 7;

pub(crate) const PERM_SEND: u8 = 1;
pub(crate) const PERM_STOP: u8 = 2;
pub(crate) const PERM_ADMINISTER: u8 = 3;
pub(crate) const PERM_PUBLISH: u8 = 4;
pub(crate) const PERM_SUBSCRIBE: u8 = 5;

pub(crate) const OPT_NONE: u8 = 0;
pub(crate) const OPT_SOME: u8 = 1;

pub(crate) const PARENT_ROOT: u8 = 0;
pub(crate) const PARENT_DELEGATED: u8 = 1;

pub(crate) const EPOCH_VOLATILE: u8 = 0;
pub(crate) const EPOCH_FENCED: u8 = 1;

pub(crate) const FWD_DISABLED: u8 = 0;
pub(crate) const FWD_ENABLED: u8 = 1;

pub(crate) const ROUTE_DIRECT: u8 = 1;
pub(crate) const ROUTE_REDIRECT: u8 = 2;

pub(crate) const TOPIC_EPHEMERAL: u8 = 0;
pub(crate) const TOPIC_REPLAYABLE_HISTORY: u8 = 1;

pub(crate) const SIG_UNINDEXED: u8 = 1;
pub(crate) const SIG_INDEXED: u8 = 2;

/// Canonical CESR signature carried inside a proof or delegation grant.
///
/// Any attached `verfer` is stripped from [`ProofSignature::Indexed`] so
/// `decode_proof_envelope(&encode_proof_envelope(&env)?) == env`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProofSignature {
    /// Unindexed `Cigar` (required exclusively for non-transferable basic prefixes).
    Unindexed(Cigar<'static>),
    /// Indexed `Siger` (required exclusively for transferable AIDs; `ondex.is_none()`).
    Indexed(Siger<'static>),
}

impl ProofSignature {
    /// Construct a canonical indexed signature with any attached `verfer` stripped.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::NonCanonicalSignature`] or [`SeloIdentityError::HighSNotAllowed`]
    /// if the code, `ondex`, or P-256 `s` scalar is non-canonical.
    pub fn from_siger(siger: &Siger<'_>) -> Result<Self, SeloIdentityError> {
        validate_canonical_siger(siger)?;
        if matches!(
            siger.code(),
            IndexedSigCode::ECDSA256r1Crt | IndexedSigCode::ECDSA256r1BigCrt
        ) {
            reject_high_s_p256(siger.raw())?;
        }
        let indexer = IndexerBuilder::new()
            .with_code(siger.code())
            .with_index(siger.index())
            .map_err(|source| wire_err(&format!("invalid Siger index: {source}")))?
            .with_raw(siger.raw().to_vec())
            .map_err(|source| wire_err(&format!("invalid Siger raw bytes: {source}")))?;
        Ok(Self::Indexed(Siger::new(indexer)))
    }

    /// Construct a canonical unindexed signature after validating algorithm code and P-256 low-$S$.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::NonCanonicalSignature`] or [`SeloIdentityError::HighSNotAllowed`]
    /// if the code or P-256 `s` scalar is non-canonical.
    pub fn from_cigar(cigar: Cigar<'static>) -> Result<Self, SeloIdentityError> {
        validate_canonical_cigar(&cigar)?;
        if *cigar.code() == SignatureCode::ECDSA256r1Sig {
            reject_high_s_p256(cigar.raw())?;
        }
        Ok(Self::Unindexed(cigar))
    }

    pub(crate) fn validate_for_aid(&self, aid: &PrincipalAid) -> Result<(), SeloIdentityError> {
        let non_transferable = is_non_transferable_aid(aid);
        match self {
            Self::Unindexed(cigar) => {
                if !non_transferable {
                    return Err(SeloIdentityError::NonCanonicalSignature);
                }
                validate_canonical_cigar(cigar)?;
                if *cigar.code() == SignatureCode::ECDSA256r1Sig {
                    reject_high_s_p256(cigar.raw())?;
                }
                Ok(())
            }
            Self::Indexed(siger) => {
                if non_transferable {
                    return Err(SeloIdentityError::NonCanonicalSignature);
                }
                validate_canonical_siger(siger)?;
                if matches!(
                    siger.code(),
                    IndexedSigCode::ECDSA256r1Crt | IndexedSigCode::ECDSA256r1BigCrt
                ) {
                    reject_high_s_p256(siger.raw())?;
                }
                Ok(())
            }
        }
    }
}

/// One delegation grant carrying its issuer's CESR signature over [`DELEGATION_GRANT_DOMAIN`].
#[derive(Debug, Eq, PartialEq)]
pub struct SignedDelegationGrant {
    /// Unique identifier for this grant.
    pub id: GrantId,
    /// Deployment this grant is scoped to.
    pub deployment: DeploymentId,
    /// Parent link (`Root` or parent `GrantId`).
    pub parent: GrantParent,
    /// KERI AID of the grant issuer.
    pub issuer: PrincipalAid,
    /// KERI AID receiving this grant.
    pub subject: PrincipalAid,
    /// Issuer authority revision at issuance time.
    pub issuer_revision: u64,
    /// Exclusive monotonic expiry tick.
    pub expires_at: AuthorityTime,
    /// Non-empty set of authorized request scopes.
    pub scopes: BTreeSet<RequestScope>,
    /// Issuer's canonical CESR signature over `delegation_grant_signing_transcript`.
    pub signature: ProofSignature,
}

impl Clone for SignedDelegationGrant {
    fn clone(&self) -> Self {
        let parent = match &self.parent {
            GrantParent::Root => GrantParent::Root,
            GrantParent::Delegated(id) => GrantParent::Delegated(id.clone()),
        };
        Self {
            id: self.id.clone(),
            deployment: self.deployment.clone(),
            parent,
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            issuer_revision: self.issuer_revision,
            expires_at: self.expires_at,
            scopes: self.scopes.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl SignedDelegationGrant {
    /// Sign a `DelegationGrant` using `issuer_signer`, selecting `Unindexed` vs `Indexed`
    /// from `grant.issuer`'s transferability and normalizing P-256 signatures to low-$S$.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if the signer does not match `grant.issuer` (for
    /// non-transferable basic prefixes), `key_index` conflicts with transferability,
    /// or signing fails.
    pub fn sign<S>(
        grant: DelegationGrant,
        issuer_signer: &S,
        key_index: Option<u32>,
    ) -> Result<Self, SeloIdentityError>
    where
        S: Signer,
        S::Error: Send + Sync + 'static,
    {
        validate_signer_for_aid(&grant.issuer, issuer_signer, key_index)?;
        if grant.scopes.is_empty() {
            return Err(wire_err("delegation grant scopes must be non-empty"));
        }
        let transcript = delegation_grant_signing_transcript(&grant)?;
        let signature =
            sign_canonical_transcript(&grant.issuer, issuer_signer, key_index, &transcript)?;
        Ok(Self {
            id: grant.id,
            deployment: grant.deployment,
            parent: grant.parent,
            issuer: grant.issuer,
            subject: grant.subject,
            issuer_revision: grant.issuer_revision,
            expires_at: grant.expires_at,
            scopes: grant.scopes,
            signature,
        })
    }

    pub(crate) fn into_delegation_grant(self) -> DelegationGrant {
        DelegationGrant {
            id: self.id,
            deployment: self.deployment,
            parent: self.parent,
            issuer: self.issuer,
            subject: self.subject,
            issuer_revision: self.issuer_revision,
            expires_at: self.expires_at,
            scopes: self.scopes,
        }
    }

    /// Encode this signed delegation grant into canonical `selo-bombay` binary wire bytes.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if signature validation fails or exceeds [`MAX_PROOF_ENVELOPE_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, SeloIdentityError> {
        let mut out = Vec::with_capacity(256);
        encode_signed_grant(&mut out, self)?;
        if out.len() > MAX_PROOF_ENVELOPE_BYTES {
            return Err(SeloIdentityError::SizeLimit);
        }
        Ok(out)
    }

    /// Strictly decode one signed delegation grant from canonical `selo-bombay` binary wire bytes.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] on malformed, non-canonical, oversized, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SeloIdentityError> {
        if bytes.len() > MAX_PROOF_ENVELOPE_BYTES {
            return Err(SeloIdentityError::SizeLimit);
        }
        let mut reader = WireReader::new(bytes);
        let grant = decode_signed_grant(&mut reader)?;
        if !reader.is_empty() {
            return Err(SeloIdentityError::TrailingBytes);
        }
        Ok(grant)
    }

    pub(crate) fn as_unsigned_parts(&self) -> GrantView<'_> {
        GrantView {
            id: &self.id,
            deployment: &self.deployment,
            parent: &self.parent,
            issuer: &self.issuer,
            subject: &self.subject,
            issuer_revision: self.issuer_revision,
            expires_at: self.expires_at,
            scopes: &self.scopes,
        }
    }
}

pub(crate) struct GrantView<'a> {
    pub(crate) id: &'a GrantId,
    pub(crate) deployment: &'a DeploymentId,
    pub(crate) parent: &'a GrantParent,
    pub(crate) issuer: &'a PrincipalAid,
    pub(crate) subject: &'a PrincipalAid,
    pub(crate) issuer_revision: u64,
    pub(crate) expires_at: AuthorityTime,
    pub(crate) scopes: &'a BTreeSet<RequestScope>,
}

/// Purpose-typed body carried inside a [`ProofEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProofEnvelopeBody {
    /// Outbound request binding plus signed delegation chain.
    Request {
        /// Bound request metadata.
        binding: RequestBinding,
        /// Signed root-first delegation chain.
        delegation: Vec<SignedDelegationGrant>,
    },
    /// Gateway forwarding attestation (requires `binding.forwarding.is_some()`).
    Forward(RequestBinding),
    /// Host reply attestation.
    Reply(RequestBinding),
    /// Host authorization denial attestation.
    Denial(RequestBinding),
    /// Node discovery advertisement.
    NodeAdvertisement(NodeAdvertisement),
    /// Node discovery withdrawal.
    AdvertisementWithdrawal(AdvertisementWithdrawal),
    /// Topic publication attestation.
    TopicPublication(TopicPublicationBinding),
}

impl ProofEnvelopeBody {
    /// Closed purpose tag for this body.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        match self {
            Self::Request { .. } => ProofPurpose::Request,
            Self::Forward(_) => ProofPurpose::Forward,
            Self::Reply(_) => ProofPurpose::Reply,
            Self::Denial(_) => ProofPurpose::Denial,
            Self::NodeAdvertisement(_) => ProofPurpose::NodeAdvertisement,
            Self::AdvertisementWithdrawal(_) => ProofPurpose::AdvertisementWithdrawal,
            Self::TopicPublication(_) => ProofPurpose::TopicPublication,
        }
    }

    /// Borrow the purpose-typed [`ProofSubject`] represented by this body.
    #[must_use]
    pub const fn as_subject(&self) -> ProofSubject<'_> {
        match self {
            Self::Request { binding, .. } => ProofSubject::Request(binding),
            Self::Forward(binding) => ProofSubject::Forward(binding),
            Self::Reply(binding) => ProofSubject::Reply(binding),
            Self::Denial(binding) => ProofSubject::Denial(binding),
            Self::NodeAdvertisement(advertisement) => {
                ProofSubject::NodeAdvertisement(advertisement)
            }
            Self::AdvertisementWithdrawal(withdrawal) => {
                ProofSubject::AdvertisementWithdrawal(withdrawal)
            }
            Self::TopicPublication(binding) => ProofSubject::TopicPublication(binding),
        }
    }

    /// Earliest expiry carried inside the body, if any: the subject's own for discovery and
    /// topic subjects, and the soonest-expiring delegation grant for a request.
    ///
    /// A proof is never good for longer than the authority it rests on, so a request's
    /// claims expire no later than any grant in its chain.
    #[must_use]
    pub fn inner_expires_at(&self) -> Option<AuthorityTime> {
        match self {
            Self::NodeAdvertisement(advertisement) => Some(advertisement.expires_at()),
            Self::AdvertisementWithdrawal(withdrawal) => Some(withdrawal.expires_at),
            Self::TopicPublication(binding) => Some(binding.expires_at),
            Self::Request { delegation, .. } => {
                delegation.iter().map(|grant| grant.expires_at).min()
            }
            Self::Forward(_) | Self::Reply(_) | Self::Denial(_) => None,
        }
    }
}

/// Canonical proof envelope emitted by `protect` and verified by `verify`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofEnvelope {
    /// Verification epoch in which this proof was issued.
    pub epoch: VerificationEpoch,
    /// Exclusive monotonic expiry tick of this proof envelope.
    pub expires_at: AuthorityTime,
    /// KERI AID of the signer.
    pub signer: PrincipalAid,
    /// Purpose-typed authenticated body.
    pub proof: ProofEnvelopeBody,
    /// Canonical CESR signature over `proof_signing_transcript`.
    pub signature: ProofSignature,
}

/// Sign `transcript` with `signer`, choosing `Unindexed` vs `Indexed` from `signer_aid`
/// transferability and normalizing P-256 signatures to canonical low-$S$.
pub(crate) fn sign_canonical_transcript<S>(
    signer_aid: &PrincipalAid,
    signer: &S,
    key_index: Option<u32>,
    transcript: &[u8],
) -> Result<ProofSignature, SeloIdentityError>
where
    S: Signer,
    S::Error: Send + Sync + 'static,
{
    if is_non_transferable_aid(signer_aid) {
        let cigar = signer.sign_unindexed(transcript).map_err(|source| {
            SeloIdentityError::SignerFailed {
                source: Box::new(source),
            }
        })?;
        let normalized = normalize_cigar_low_s(cigar)?;
        ProofSignature::from_cigar(normalized)
    } else {
        let idx = key_index.unwrap_or(0);
        let indexed_sig = signer
            .sign_indexed(transcript, idx, None)
            .map_err(|source| SeloIdentityError::SignerFailed {
                source: Box::new(source),
            })?;
        let normalized = normalize_siger_low_s(indexed_sig)?;
        ProofSignature::from_siger(&normalized)
    }
}

/// Build the canonical domain-separated transcript for a [`ProofEnvelope`].
///
/// # Errors
/// Returns [`SeloIdentityError`] if hashing or encoding fails.
pub fn proof_signing_transcript(
    epoch: VerificationEpoch,
    expires_at: AuthorityTime,
    signer: &PrincipalAid,
    body: &ProofEnvelopeBody,
    protected: &[u8],
) -> Result<Vec<u8>, SeloIdentityError> {
    if protected.len() > MAX_PROTECTED_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    let protected_digest = digest(DigestCode::Blake3_256, protected)
        .map_err(|source| SeloIdentityError::DigestFailed { source })?;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(PROOF_DOMAIN);
    out.push(PROOF_WIRE_VERSION);
    out.extend_from_slice(&epoch.0.to_be_bytes());
    out.extend_from_slice(&expires_at.0.to_be_bytes());
    out.push(purpose_tag(body.purpose()));
    write_len_str(&mut out, &signer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&(protected.len() as u64).to_be_bytes());
    out.extend_from_slice(protected_digest.raw());
    encode_body(&mut out, body)?;
    Ok(out)
}

/// Build the canonical domain-separated transcript for a [`DelegationGrant`].
///
/// # Errors
/// Returns [`SeloIdentityError`] if encoding fails.
pub fn delegation_grant_signing_transcript(
    grant: &DelegationGrant,
) -> Result<Vec<u8>, SeloIdentityError> {
    delegation_grant_view_transcript(&GrantView {
        id: &grant.id,
        deployment: &grant.deployment,
        parent: &grant.parent,
        issuer: &grant.issuer,
        subject: &grant.subject,
        issuer_revision: grant.issuer_revision,
        expires_at: grant.expires_at,
        scopes: &grant.scopes,
    })
}

pub(crate) fn delegation_grant_view_transcript(
    grant: &GrantView<'_>,
) -> Result<Vec<u8>, SeloIdentityError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(DELEGATION_GRANT_DOMAIN);
    out.push(PROOF_WIRE_VERSION);
    encode_grant_fields(&mut out, grant)?;
    Ok(out)
}

/// Encode a [`ProofEnvelope`] into canonical binary wire bytes bounded by [`MAX_PROOF_ENVELOPE_BYTES`].
///
/// # Errors
/// Returns [`SeloIdentityError`] if encoding fails or exceeds [`MAX_PROOF_ENVELOPE_BYTES`].
pub fn encode_proof_envelope(envelope: &ProofEnvelope) -> Result<Vec<u8>, SeloIdentityError> {
    let mut out = Vec::with_capacity(256);
    out.push(PROOF_WIRE_VERSION);
    out.extend_from_slice(&envelope.epoch.0.to_be_bytes());
    out.extend_from_slice(&envelope.expires_at.0.to_be_bytes());
    write_len_str(&mut out, &envelope.signer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    encode_body(&mut out, &envelope.proof)?;
    envelope.signature.validate_for_aid(&envelope.signer)?;
    encode_signature(&mut out, &envelope.signature)?;
    if out.len() > MAX_PROOF_ENVELOPE_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    Ok(out)
}

/// Strictly decode a [`ProofEnvelope`], enforcing canonical qb64, ascending collections,
/// low-$S$ ECDSA P-256 signatures, size bounds, and zero trailing bytes.
///
/// # Errors
/// Returns [`SeloIdentityError`] on any malformed, non-canonical, oversized, or trailing bytes.
pub fn decode_proof_envelope(bytes: &[u8]) -> Result<ProofEnvelope, SeloIdentityError> {
    if bytes.len() > MAX_PROOF_ENVELOPE_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    let mut reader = WireReader::new(bytes);
    let version = reader.read_u8()?;
    if version != PROOF_WIRE_VERSION {
        return Err(SeloIdentityError::WireDecode {
            reason: format!("unsupported proof wire version {version}"),
        });
    }
    let epoch = VerificationEpoch(reader.read_u64()?);
    let expires_at = AuthorityTime(reader.read_u64()?);
    let signer = read_principal_aid(&mut reader)?;
    let proof = decode_body(&mut reader)?;
    let signature = decode_signature(&mut reader)?;
    signature.validate_for_aid(&signer)?;
    if !reader.is_empty() {
        return Err(SeloIdentityError::TrailingBytes);
    }
    Ok(ProofEnvelope {
        epoch,
        expires_at,
        signer,
        proof,
        signature,
    })
}

pub(crate) fn validate_canonical_cigar(cigar: &Cigar<'_>) -> Result<(), SeloIdentityError> {
    match cigar.code() {
        SignatureCode::Ed25519Sig
        | SignatureCode::ECDSA256r1Sig
        | SignatureCode::MlDsa65Sig
        | SignatureCode::MlDsa87Sig
        | SignatureCode::SlhDsaShake128sSig
        | SignatureCode::SlhDsaShake192sSig
        | SignatureCode::SlhDsaShake256sSig => Ok(()),
        _ => Err(SeloIdentityError::NonCanonicalSignature),
    }
}

pub(crate) fn validate_canonical_siger(siger: &Siger<'_>) -> Result<(), SeloIdentityError> {
    if siger.ondex().is_some() {
        return Err(SeloIdentityError::NonCanonicalSignature);
    }
    let idx = siger.index();
    let expected = match siger.code() {
        IndexedSigCode::Ed25519Crt | IndexedSigCode::Ed25519BigCrt => {
            IndexedSigCode::Ed25519Crt.for_index(idx)
        }
        IndexedSigCode::ECDSA256r1Crt | IndexedSigCode::ECDSA256r1BigCrt => {
            IndexedSigCode::ECDSA256r1Crt.for_index(idx)
        }
        IndexedSigCode::MlDsa65Crt | IndexedSigCode::MlDsa65BigCrt => {
            IndexedSigCode::MlDsa65Crt.for_index(idx)
        }
        IndexedSigCode::MlDsa87Crt | IndexedSigCode::MlDsa87BigCrt => {
            IndexedSigCode::MlDsa87Crt.for_index(idx)
        }
        IndexedSigCode::SlhDsaShake128sCrt | IndexedSigCode::SlhDsaShake128sBigCrt => {
            IndexedSigCode::SlhDsaShake128sCrt.for_index(idx)
        }
        IndexedSigCode::SlhDsaShake192sCrt | IndexedSigCode::SlhDsaShake192sBigCrt => {
            IndexedSigCode::SlhDsaShake192sCrt.for_index(idx)
        }
        IndexedSigCode::SlhDsaShake256sCrt | IndexedSigCode::SlhDsaShake256sBigCrt => {
            IndexedSigCode::SlhDsaShake256sCrt.for_index(idx)
        }
        _ => return Err(SeloIdentityError::NonCanonicalSignature),
    };
    if siger.code() != expected {
        return Err(SeloIdentityError::NonCanonicalSignature);
    }
    Ok(())
}

pub(crate) fn reject_high_s_p256(raw: &[u8]) -> Result<(), SeloIdentityError> {
    let sig =
        P256Signature::from_slice(raw).map_err(|_err| SeloIdentityError::NonCanonicalSignature)?;
    if sig.normalize_s().is_some() {
        return Err(SeloIdentityError::HighSNotAllowed);
    }
    Ok(())
}

pub(crate) fn normalize_cigar_low_s(
    cigar: Cigar<'static>,
) -> Result<Cigar<'static>, SeloIdentityError> {
    if *cigar.code() != SignatureCode::ECDSA256r1Sig {
        return Ok(cigar);
    }
    let sig = P256Signature::from_slice(cigar.raw())
        .map_err(|_err| SeloIdentityError::NonCanonicalSignature)?;
    let Some(normalized) = sig.normalize_s() else {
        return Ok(cigar);
    };
    let matter = MatterBuilder::new()
        .with_code(SignatureCode::ECDSA256r1Sig)
        .with_raw(normalized.to_bytes().to_vec())
        .map_err(|source| wire_err(&format!("failed to encode normalized Cigar raw: {source}")))?
        .build()
        .map_err(|source| wire_err(&format!("failed to encode normalized Cigar: {source}")))?;
    Ok(matter.into_static())
}

pub(crate) fn normalize_siger_low_s(
    siger: Siger<'static>,
) -> Result<Siger<'static>, SeloIdentityError> {
    let is_p256 = matches!(
        siger.code(),
        IndexedSigCode::ECDSA256r1Crt | IndexedSigCode::ECDSA256r1BigCrt
    );
    if !is_p256 {
        return Ok(siger);
    }
    let sig = P256Signature::from_slice(siger.raw())
        .map_err(|_err| SeloIdentityError::NonCanonicalSignature)?;
    let Some(normalized) = sig.normalize_s() else {
        return Ok(siger);
    };
    let indexer = IndexerBuilder::new()
        .with_code(siger.code())
        .with_index(siger.index())
        .map_err(|source| {
            wire_err(&format!(
                "failed to encode normalized Siger index: {source}"
            ))
        })?
        .with_raw(normalized.to_bytes().to_vec())
        .map_err(|source| wire_err(&format!("failed to encode normalized Siger: {source}")))?;
    Ok(Siger::new(indexer))
}
