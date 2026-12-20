//! Canonical, domain-separated, length-prefixed binary proof framing for `selo-bombay`.
//!
//! All KERI/CESR identifiers and signatures are validated as exact canonical qualified
//! Base64 bytes (zero `serde_json` re-serialization of KERI payloads, HLD §3.2).

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use bombay::ports::identity::{
    ActorHost, ActorName, AdvertisedProtocol, AdvertisementEndpoint, AdvertisementLimits,
    AdvertisementRoute, AdvertisementRouteInput, AdvertisementVersion, AdvertisementWithdrawal,
    AuthorityTime, CallerSession, DelegationGrant, DeploymentId, DiscoveryEpoch, ForwardingHop,
    ForwardingLimits, ForwardingProvenance, ForwardingRefusal, ForwardingSupport, GrantId,
    GrantParent, NodeAdvertisement, NodeAdvertisementInput, NodeAid, Operation, OperationName,
    OperationPermission, PrincipalAid, ProofPurpose, ProofSubject, ProtocolName, RequestBinding,
    RequestScope, RuntimeSessionId, ScopedActorId, TenantId, TopicContract, TopicName,
    TopicPublicationBinding, TopicPublisherId, VerificationEpoch,
};
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, SignatureCode};
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::digest;
use p256::ecdsa::Signature as P256Signature;
use selo_core::Signer;

use crate::identity::{SeloIdentityError, is_non_transferable_aid, validate_signer_for_aid};

/// Domain separator for Bombay message proof envelopes.
pub const PROOF_DOMAIN: &[u8] = b"selo.bombay.proof.v1\0";
/// Domain separator for signed delegation grants inside `Request` proofs.
pub const DELEGATION_GRANT_DOMAIN: &[u8] = b"selo.bombay.delegation-grant.v1\0";
/// Wire format version for [`ProofEnvelope`].
pub const PROOF_WIRE_VERSION: u8 = 1;
/// Maximum protected payload size hashed by `proof_signing_transcript` (16 MiB, covers `Forward`).
pub const MAX_PROTECTED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum encoded [`ProofEnvelope`] size (matches Bombay `DEFAULT_MESH_WIRE_LIMITS.proof_bytes`).
pub const MAX_PROOF_ENVELOPE_BYTES: usize = 16_384;
/// Maximum UTF-8 byte length for identity names, topics, and KERI identifiers.
pub const MAX_IDENTITY_STR_BYTES: usize = 256;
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

const PURPOSE_REQUEST: u8 = 1;
const PURPOSE_FORWARD: u8 = 2;
const PURPOSE_REPLY: u8 = 3;
const PURPOSE_DENIAL: u8 = 4;
const PURPOSE_NODE_ADVERTISEMENT: u8 = 5;
const PURPOSE_ADVERTISEMENT_WITHDRAWAL: u8 = 6;
const PURPOSE_TOPIC_PUBLICATION: u8 = 7;

const PERM_SEND: u8 = 1;
const PERM_STOP: u8 = 2;
const PERM_ADMINISTER: u8 = 3;
const PERM_PUBLISH: u8 = 4;
const PERM_SUBSCRIBE: u8 = 5;

const OPT_NONE: u8 = 0;
const OPT_SOME: u8 = 1;

const PARENT_ROOT: u8 = 0;
const PARENT_DELEGATED: u8 = 1;

const EPOCH_VOLATILE: u8 = 0;
const EPOCH_FENCED: u8 = 1;

const FWD_DISABLED: u8 = 0;
const FWD_ENABLED: u8 = 1;

const ROUTE_DIRECT: u8 = 1;
const ROUTE_REDIRECT: u8 = 2;

const TOPIC_EPHEMERAL: u8 = 0;
const TOPIC_REPLAYABLE_HISTORY: u8 = 1;

const SIG_UNINDEXED: u8 = 1;
const SIG_INDEXED: u8 = 2;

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
    id: &'a GrantId,
    deployment: &'a DeploymentId,
    parent: &'a GrantParent,
    issuer: &'a PrincipalAid,
    subject: &'a PrincipalAid,
    issuer_revision: u64,
    expires_at: AuthorityTime,
    scopes: &'a BTreeSet<RequestScope>,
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

    /// Inner expiry carried by discovery and topic subjects, if any.
    #[must_use]
    pub const fn inner_expires_at(&self) -> Option<AuthorityTime> {
        match self {
            Self::NodeAdvertisement(advertisement) => Some(advertisement.expires_at()),
            Self::AdvertisementWithdrawal(withdrawal) => Some(withdrawal.expires_at),
            Self::TopicPublication(binding) => Some(binding.expires_at),
            Self::Request { .. } | Self::Forward(_) | Self::Reply(_) | Self::Denial(_) => None,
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

const fn purpose_tag(purpose: ProofPurpose) -> u8 {
    match purpose {
        ProofPurpose::Request => PURPOSE_REQUEST,
        ProofPurpose::Forward => PURPOSE_FORWARD,
        ProofPurpose::Reply => PURPOSE_REPLY,
        ProofPurpose::Denial => PURPOSE_DENIAL,
        ProofPurpose::NodeAdvertisement => PURPOSE_NODE_ADVERTISEMENT,
        ProofPurpose::AdvertisementWithdrawal => PURPOSE_ADVERTISEMENT_WITHDRAWAL,
        ProofPurpose::TopicPublication => PURPOSE_TOPIC_PUBLICATION,
    }
}

const fn permission_tag(permission: OperationPermission) -> u8 {
    match permission {
        OperationPermission::Send => PERM_SEND,
        OperationPermission::Stop => PERM_STOP,
        OperationPermission::Administer => PERM_ADMINISTER,
        OperationPermission::Publish => PERM_PUBLISH,
        OperationPermission::Subscribe => PERM_SUBSCRIBE,
    }
}

fn decode_permission(tag: u8) -> Result<OperationPermission, SeloIdentityError> {
    match tag {
        PERM_SEND => Ok(OperationPermission::Send),
        PERM_STOP => Ok(OperationPermission::Stop),
        PERM_ADMINISTER => Ok(OperationPermission::Administer),
        PERM_PUBLISH => Ok(OperationPermission::Publish),
        PERM_SUBSCRIBE => Ok(OperationPermission::Subscribe),
        _ => Err(wire_err("unknown OperationPermission tag")),
    }
}

fn encode_body(out: &mut Vec<u8>, body: &ProofEnvelopeBody) -> Result<(), SeloIdentityError> {
    out.push(purpose_tag(body.purpose()));
    match body {
        ProofEnvelopeBody::Request {
            binding,
            delegation,
        } => {
            encode_request_binding(out, binding)?;
            if delegation.len() > MAX_DELEGATION_DEPTH {
                return Err(SeloIdentityError::SizeLimit);
            }
            write_u32(out, delegation.len())?;
            for grant in delegation {
                encode_signed_grant(out, grant)?;
            }
        }
        ProofEnvelopeBody::Forward(binding) => {
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            provenance
                .validate_for_request(binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
            encode_request_binding(out, binding)?;
        }
        ProofEnvelopeBody::Reply(binding) | ProofEnvelopeBody::Denial(binding) => {
            encode_request_binding(out, binding)?;
        }
        ProofEnvelopeBody::NodeAdvertisement(advertisement) => {
            encode_advertisement(out, advertisement)?;
        }
        ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal) => {
            encode_withdrawal(out, withdrawal)?;
        }
        ProofEnvelopeBody::TopicPublication(binding) => {
            encode_topic_binding(out, binding)?;
        }
    }
    Ok(())
}

fn decode_body(reader: &mut WireReader<'_>) -> Result<ProofEnvelopeBody, SeloIdentityError> {
    let tag = reader.read_u8()?;
    match tag {
        PURPOSE_REQUEST => {
            let binding = decode_request_binding(reader)?;
            let count = reader.read_bounded_count(MAX_DELEGATION_DEPTH)?;
            let mut delegation = Vec::with_capacity(count);
            for _ in 0..count {
                delegation.push(decode_signed_grant(reader)?);
            }
            Ok(ProofEnvelopeBody::Request {
                binding,
                delegation,
            })
        }
        PURPOSE_FORWARD => {
            let binding = decode_request_binding(reader)?;
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            provenance
                .validate_for_request(&binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
            Ok(ProofEnvelopeBody::Forward(binding))
        }
        PURPOSE_REPLY => Ok(ProofEnvelopeBody::Reply(decode_request_binding(reader)?)),
        PURPOSE_DENIAL => Ok(ProofEnvelopeBody::Denial(decode_request_binding(reader)?)),
        PURPOSE_NODE_ADVERTISEMENT => Ok(ProofEnvelopeBody::NodeAdvertisement(
            decode_advertisement(reader)?,
        )),
        PURPOSE_ADVERTISEMENT_WITHDRAWAL => Ok(ProofEnvelopeBody::AdvertisementWithdrawal(
            decode_withdrawal(reader)?,
        )),
        PURPOSE_TOPIC_PUBLICATION => Ok(ProofEnvelopeBody::TopicPublication(decode_topic_binding(
            reader,
        )?)),
        _ => Err(wire_err("unknown ProofPurpose tag")),
    }
}

fn encode_request_binding(
    out: &mut Vec<u8>,
    binding: &RequestBinding,
) -> Result<(), SeloIdentityError> {
    write_len_str(
        out,
        &binding.caller.principal.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(out, binding.caller.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_scope(out, &binding.scope)?;
    write_len_str(out, &binding.target.node.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.target.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.target.generation.to_be_bytes());
    out.extend_from_slice(&binding.sequence.to_be_bytes());
    write_len_str(out, &binding.grant_issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.authority_revision.to_be_bytes());
    encode_forwarding(out, binding.forwarding.as_ref())
}

fn decode_request_binding(
    reader: &mut WireReader<'_>,
) -> Result<RequestBinding, SeloIdentityError> {
    let caller_principal = read_principal_aid(reader)?;
    let caller_runtime = read_name::<RuntimeSessionId>(reader)?;
    let deployment = read_name::<DeploymentId>(reader)?;
    let scope = decode_scope(reader)?;
    let target_node = read_node_aid(reader)?;
    let target_runtime = read_name::<RuntimeSessionId>(reader)?;
    let target_generation = reader.read_u64()?;
    let sequence = reader.read_u64()?;
    let grant_issuer = read_principal_aid(reader)?;
    let authority_revision = reader.read_u64()?;
    let forwarding = decode_forwarding(reader)?;
    let binding = RequestBinding {
        caller: CallerSession {
            principal: caller_principal,
            runtime: caller_runtime,
        },
        deployment,
        scope,
        target: ActorHost {
            node: target_node,
            runtime: target_runtime,
            generation: target_generation,
        },
        sequence,
        grant_issuer,
        authority_revision,
        forwarding,
    };
    if let Some(provenance) = &binding.forwarding {
        provenance
            .validate_for_request(&binding, ForwardingLimits::two_hop())
            .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
    }
    Ok(binding)
}

fn encode_scope(out: &mut Vec<u8>, scope: &RequestScope) -> Result<(), SeloIdentityError> {
    write_len_str(out, scope.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_scoped_actor(out, &scope.actor)?;
    write_len_str(out, scope.protocol.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, scope.operation.name.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.push(permission_tag(scope.operation.permission));
    Ok(())
}

fn decode_scope(reader: &mut WireReader<'_>) -> Result<RequestScope, SeloIdentityError> {
    let tenant = read_name::<TenantId>(reader)?;
    let actor = decode_scoped_actor(reader)?;
    let protocol = read_name::<ProtocolName>(reader)?;
    let name = read_name::<OperationName>(reader)?;
    let permission = decode_permission(reader.read_u8()?)?;
    Ok(RequestScope {
        tenant,
        actor,
        protocol,
        operation: Operation { name, permission },
    })
}

fn encode_scoped_actor(out: &mut Vec<u8>, actor: &ScopedActorId) -> Result<(), SeloIdentityError> {
    write_len_str(out, &actor.controller.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, actor.name.as_str(), MAX_IDENTITY_STR_BYTES)
}

fn decode_scoped_actor(reader: &mut WireReader<'_>) -> Result<ScopedActorId, SeloIdentityError> {
    Ok(ScopedActorId {
        controller: read_principal_aid(reader)?,
        name: read_name::<ActorName>(reader)?,
    })
}

fn encode_forwarding(
    out: &mut Vec<u8>,
    forwarding: Option<&ForwardingProvenance>,
) -> Result<(), SeloIdentityError> {
    match forwarding {
        None => out.push(OPT_NONE),
        Some(provenance) => {
            out.push(OPT_SOME);
            let hops = provenance.hops();
            write_u32(out, hops.len())?;
            for hop in hops {
                write_len_str(out, &hop.gateway.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
                write_len_str(out, hop.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
            }
        }
    }
    Ok(())
}

fn decode_forwarding(
    reader: &mut WireReader<'_>,
) -> Result<Option<ForwardingProvenance>, SeloIdentityError> {
    match reader.read_u8()? {
        OPT_NONE => Ok(None),
        OPT_SOME => {
            let limits = ForwardingLimits::two_hop();
            let count = reader.read_bounded_count(limits.max_hops.get())?;
            let mut hops = Vec::with_capacity(count);
            for _ in 0..count {
                hops.push(ForwardingHop {
                    gateway: read_node_aid(reader)?,
                    runtime: read_name::<RuntimeSessionId>(reader)?,
                });
            }
            ForwardingProvenance::new(hops, limits)
                .map(Some)
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })
        }
        _ => Err(wire_err("unknown Option<ForwardingProvenance> tag")),
    }
}

fn encode_grant_fields(out: &mut Vec<u8>, grant: &GrantView<'_>) -> Result<(), SeloIdentityError> {
    write_len_str(out, &grant.id.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, grant.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    match grant.parent {
        GrantParent::Root => out.push(PARENT_ROOT),
        GrantParent::Delegated(parent_id) => {
            out.push(PARENT_DELEGATED);
            write_len_str(out, &parent_id.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
        }
    }
    write_len_str(out, &grant.issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &grant.subject.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&grant.issuer_revision.to_be_bytes());
    out.extend_from_slice(&grant.expires_at.0.to_be_bytes());
    if grant.scopes.is_empty() {
        return Err(wire_err("delegation grant scopes must be non-empty"));
    }
    if grant.scopes.len() > MAX_SCOPES_PER_GRANT {
        return Err(SeloIdentityError::SizeLimit);
    }
    write_u32(out, grant.scopes.len())?;
    for scope in grant.scopes {
        encode_scope(out, scope)?;
    }
    Ok(())
}

fn encode_signed_grant(
    out: &mut Vec<u8>,
    grant: &SignedDelegationGrant,
) -> Result<(), SeloIdentityError> {
    grant.signature.validate_for_aid(&grant.issuer)?;
    encode_grant_fields(out, &grant.as_unsigned_parts())?;
    encode_signature(out, &grant.signature)
}

fn decode_signed_grant(
    reader: &mut WireReader<'_>,
) -> Result<SignedDelegationGrant, SeloIdentityError> {
    let id = read_grant_id(reader)?;
    let deployment = read_name::<DeploymentId>(reader)?;
    let parent = match reader.read_u8()? {
        PARENT_ROOT => GrantParent::Root,
        PARENT_DELEGATED => GrantParent::Delegated(read_grant_id(reader)?),
        _ => return Err(wire_err("unknown GrantParent tag")),
    };
    let issuer = read_principal_aid(reader)?;
    let subject = read_principal_aid(reader)?;
    let issuer_revision = reader.read_u64()?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    let scope_count = reader.read_bounded_count(MAX_SCOPES_PER_GRANT)?;
    if scope_count == 0 {
        return Err(wire_err("delegation grant scopes must be non-empty"));
    }
    let mut scopes = BTreeSet::new();
    let mut previous: Option<RequestScope> = None;
    for _ in 0..scope_count {
        let scope = decode_scope(reader)?;
        if previous.as_ref().is_some_and(|prev| prev >= &scope) {
            return Err(wire_err("delegation scopes must be strictly ascending"));
        }
        previous = Some(scope.clone());
        scopes.insert(scope);
    }
    let signature = decode_signature(reader)?;
    signature.validate_for_aid(&issuer)?;
    Ok(SignedDelegationGrant {
        id,
        deployment,
        parent,
        issuer,
        subject,
        issuer_revision,
        expires_at,
        scopes,
        signature,
    })
}

fn encode_epoch(out: &mut Vec<u8>, epoch: DiscoveryEpoch) {
    match epoch {
        DiscoveryEpoch::Volatile => out.push(EPOCH_VOLATILE),
        DiscoveryEpoch::Fenced(value) => {
            out.push(EPOCH_FENCED);
            out.extend_from_slice(&value.get().to_be_bytes());
        }
    }
}

fn decode_epoch(reader: &mut WireReader<'_>) -> Result<DiscoveryEpoch, SeloIdentityError> {
    match reader.read_u8()? {
        EPOCH_VOLATILE => Ok(DiscoveryEpoch::Volatile),
        EPOCH_FENCED => {
            let value = NonZeroU64::new(reader.read_u64()?)
                .ok_or_else(|| wire_err("fenced DiscoveryEpoch must be nonzero"))?;
            Ok(DiscoveryEpoch::Fenced(value))
        }
        _ => Err(wire_err("unknown DiscoveryEpoch tag")),
    }
}

fn encode_advertisement(
    out: &mut Vec<u8>,
    advertisement: &NodeAdvertisement,
) -> Result<(), SeloIdentityError> {
    write_len_str(
        out,
        advertisement.deployment().as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(out, advertisement.tenant().as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &advertisement.node().to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(
        out,
        advertisement.runtime().as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    encode_epoch(out, advertisement.version().epoch);
    out.extend_from_slice(&advertisement.version().sequence.to_be_bytes());
    out.extend_from_slice(&advertisement.wire_version().get().to_be_bytes());
    match advertisement.route() {
        AdvertisementRoute::Direct(direct) => {
            out.push(ROUTE_DIRECT);
            write_u32(out, direct.endpoints().len())?;
            for endpoint in direct.endpoints() {
                write_len_str(out, endpoint.as_str(), MAX_ENDPOINT_STR_BYTES)?;
            }
            write_u32(out, direct.protocols().len())?;
            for proto in direct.protocols() {
                write_len_str(out, proto.protocol.as_str(), MAX_IDENTITY_STR_BYTES)?;
                out.extend_from_slice(&proto.schema_version.get().to_be_bytes());
            }
            out.push(match direct.forwarding() {
                ForwardingSupport::Disabled => FWD_DISABLED,
                ForwardingSupport::Enabled => FWD_ENABLED,
            });
        }
        AdvertisementRoute::Redirect { target } => {
            out.push(ROUTE_REDIRECT);
            write_len_str(out, &target.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
        }
    }
    out.extend_from_slice(&advertisement.ttl_millis().get().to_be_bytes());
    out.extend_from_slice(&advertisement.expires_at().0.to_be_bytes());
    Ok(())
}

fn decode_advertisement(
    reader: &mut WireReader<'_>,
) -> Result<NodeAdvertisement, SeloIdentityError> {
    let deployment = read_name::<DeploymentId>(reader)?;
    let tenant = read_name::<TenantId>(reader)?;
    let node = read_node_aid(reader)?;
    let runtime = read_name::<RuntimeSessionId>(reader)?;
    let epoch = decode_epoch(reader)?;
    let sequence = reader.read_u64()?;
    let wire_version = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("wire_version must be nonzero"))?;
    let route = decode_route(reader)?;
    let ttl_millis = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("ttl_millis must be nonzero"))?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    NodeAdvertisement::new(
        NodeAdvertisementInput {
            deployment,
            tenant,
            node,
            runtime,
            version: AdvertisementVersion { epoch, sequence },
            wire_version,
            route,
            ttl_millis,
            expires_at,
        },
        AdvertisementLimits::standard(),
    )
    .map_err(|err| wire_err(&format!("invalid NodeAdvertisement: {err:?}")))
}

fn decode_route(reader: &mut WireReader<'_>) -> Result<AdvertisementRouteInput, SeloIdentityError> {
    match reader.read_u8()? {
        ROUTE_DIRECT => {
            let endpoint_count = reader.read_bounded_count(MAX_ADV_ENDPOINTS)?;
            let endpoints = decode_sorted_endpoints(reader, endpoint_count)?;
            let proto_count = reader.read_bounded_count(MAX_ADV_PROTOCOLS)?;
            let protocols = decode_sorted_protocols(reader, proto_count)?;
            let forwarding = match reader.read_u8()? {
                FWD_DISABLED => ForwardingSupport::Disabled,
                FWD_ENABLED => ForwardingSupport::Enabled,
                _ => return Err(wire_err("unknown ForwardingSupport tag")),
            };
            Ok(AdvertisementRouteInput::Direct {
                endpoints,
                protocols,
                forwarding,
            })
        }
        ROUTE_REDIRECT => Ok(AdvertisementRouteInput::Redirect {
            target: read_node_aid(reader)?,
        }),
        _ => Err(wire_err("unknown AdvertisementRoute tag")),
    }
}

fn decode_sorted_endpoints(
    reader: &mut WireReader<'_>,
    count: usize,
) -> Result<Vec<AdvertisementEndpoint>, SeloIdentityError> {
    let mut endpoints = Vec::with_capacity(count);
    let mut previous: Option<AdvertisementEndpoint> = None;
    for _ in 0..count {
        let raw = reader.read_str(MAX_ENDPOINT_STR_BYTES)?;
        let endpoint = AdvertisementEndpoint::try_from(raw)
            .map_err(|err| wire_err(&format!("invalid AdvertisementEndpoint: {err:?}")))?;
        if previous.as_ref().is_some_and(|prev| prev >= &endpoint) {
            return Err(wire_err(
                "advertisement endpoints must be strictly ascending",
            ));
        }
        previous = Some(endpoint.clone());
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

fn decode_sorted_protocols(
    reader: &mut WireReader<'_>,
    count: usize,
) -> Result<Vec<AdvertisedProtocol>, SeloIdentityError> {
    let mut protocols = Vec::with_capacity(count);
    let mut previous: Option<AdvertisedProtocol> = None;
    for _ in 0..count {
        let protocol = read_name::<ProtocolName>(reader)?;
        let schema_version = NonZeroU64::new(reader.read_u64()?)
            .ok_or_else(|| wire_err("schema_version must be nonzero"))?;
        let entry = AdvertisedProtocol {
            protocol,
            schema_version,
        };
        if previous.as_ref().is_some_and(|prev| prev >= &entry) {
            return Err(wire_err(
                "advertisement protocols must be strictly ascending",
            ));
        }
        previous = Some(entry.clone());
        protocols.push(entry);
    }
    Ok(protocols)
}

fn encode_withdrawal(
    out: &mut Vec<u8>,
    withdrawal: &AdvertisementWithdrawal,
) -> Result<(), SeloIdentityError> {
    write_len_str(out, withdrawal.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, withdrawal.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, &withdrawal.node.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, withdrawal.runtime.as_str(), MAX_IDENTITY_STR_BYTES)?;
    encode_epoch(out, withdrawal.version.epoch);
    out.extend_from_slice(&withdrawal.version.sequence.to_be_bytes());
    out.extend_from_slice(&withdrawal.expires_at.0.to_be_bytes());
    Ok(())
}

fn decode_withdrawal(
    reader: &mut WireReader<'_>,
) -> Result<AdvertisementWithdrawal, SeloIdentityError> {
    Ok(AdvertisementWithdrawal {
        deployment: read_name::<DeploymentId>(reader)?,
        tenant: read_name::<TenantId>(reader)?,
        node: read_node_aid(reader)?,
        runtime: read_name::<RuntimeSessionId>(reader)?,
        version: AdvertisementVersion {
            epoch: decode_epoch(reader)?,
            sequence: reader.read_u64()?,
        },
        expires_at: AuthorityTime(reader.read_u64()?),
    })
}

fn encode_topic_binding(
    out: &mut Vec<u8>,
    binding: &TopicPublicationBinding,
) -> Result<(), SeloIdentityError> {
    if binding.sequence == u64::MAX {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    write_len_str(out, binding.deployment.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.tenant.as_str(), MAX_IDENTITY_STR_BYTES)?;
    write_len_str(out, binding.topic.as_str(), MAX_IDENTITY_STR_BYTES)?;
    out.push(match binding.contract {
        TopicContract::Ephemeral => TOPIC_EPHEMERAL,
        TopicContract::ReplayableHistory => TOPIC_REPLAYABLE_HISTORY,
    });
    out.extend_from_slice(&binding.schema_version.get().to_be_bytes());
    write_len_str(
        out,
        &binding.publisher.node.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(
        out,
        &binding.publisher.principal.to_qb64(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    write_len_str(
        out,
        binding.publisher.runtime.as_str(),
        MAX_IDENTITY_STR_BYTES,
    )?;
    encode_scoped_actor(out, &binding.publisher.actor)?;
    encode_epoch(out, binding.epoch);
    out.extend_from_slice(&binding.sequence.to_be_bytes());
    write_len_str(out, &binding.grant_issuer.to_qb64(), MAX_IDENTITY_STR_BYTES)?;
    out.extend_from_slice(&binding.authority_revision.to_be_bytes());
    out.extend_from_slice(&binding.expires_at.0.to_be_bytes());
    Ok(())
}

fn decode_topic_binding(
    reader: &mut WireReader<'_>,
) -> Result<TopicPublicationBinding, SeloIdentityError> {
    let deployment = read_name::<DeploymentId>(reader)?;
    let tenant = read_name::<TenantId>(reader)?;
    let raw_topic = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let topic = TopicName::try_from(raw_topic)
        .map_err(|err| wire_err(&format!("invalid TopicName: {err:?}")))?;
    let contract = match reader.read_u8()? {
        TOPIC_EPHEMERAL => TopicContract::Ephemeral,
        TOPIC_REPLAYABLE_HISTORY => TopicContract::ReplayableHistory,
        _ => return Err(wire_err("unknown TopicContract tag")),
    };
    let schema_version = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| wire_err("topic schema_version must be nonzero"))?;
    let publisher = TopicPublisherId {
        node: read_node_aid(reader)?,
        principal: read_principal_aid(reader)?,
        runtime: read_name::<RuntimeSessionId>(reader)?,
        actor: decode_scoped_actor(reader)?,
    };
    let epoch = decode_epoch(reader)?;
    let sequence = reader.read_u64()?;
    if sequence == u64::MAX {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    let grant_issuer = read_principal_aid(reader)?;
    let authority_revision = reader.read_u64()?;
    let expires_at = AuthorityTime(reader.read_u64()?);
    Ok(TopicPublicationBinding {
        deployment,
        tenant,
        topic,
        contract,
        schema_version,
        publisher,
        epoch,
        sequence,
        grant_issuer,
        authority_revision,
        expires_at,
    })
}

fn encode_signature(
    out: &mut Vec<u8>,
    signature: &ProofSignature,
) -> Result<(), SeloIdentityError> {
    match signature {
        ProofSignature::Unindexed(cigar) => {
            out.push(SIG_UNINDEXED);
            write_len_str(out, &cigar.to_qb64(), MAX_IDENTITY_STR_BYTES)
        }
        ProofSignature::Indexed(siger) => {
            out.push(SIG_INDEXED);
            write_len_str(out, &siger.to_qb64(), MAX_IDENTITY_STR_BYTES)
        }
    }
}

fn decode_signature(reader: &mut WireReader<'_>) -> Result<ProofSignature, SeloIdentityError> {
    match reader.read_u8()? {
        SIG_UNINDEXED => {
            let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
            if !is_cesr_qb64_ascii(raw.as_bytes()) {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let matter = MatterBuilder::new()
                .from_qualified_base64(raw.as_bytes())
                .map_err(|source| wire_err(&format!("invalid Cigar qb64: {source}")))?;
            let narrowed = matter
                .narrow::<SignatureCode>()
                .map_err(|source| wire_err(&format!("invalid Cigar code: {source}")))?;
            let cigar = narrowed.into_static();
            if cigar.to_qb64() != raw {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            ProofSignature::from_cigar(cigar)
        }
        SIG_INDEXED => {
            let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
            if !is_cesr_qb64_ascii(raw.as_bytes()) {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let (indexer, consumed) = IndexerBuilder::new()
                .from_qb64(raw.as_bytes())
                .map_err(|source| wire_err(&format!("invalid Siger qb64: {source}")))?;
            if consumed != raw.len() {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            let siger = Siger::new(indexer);
            if siger.to_qb64() != raw {
                return Err(SeloIdentityError::NonCanonicalSignature);
            }
            ProofSignature::from_siger(&siger)
        }
        _ => Err(wire_err("unknown ProofSignature tag")),
    }
}

fn validate_canonical_cigar(cigar: &Cigar<'_>) -> Result<(), SeloIdentityError> {
    match cigar.code() {
        SignatureCode::Ed25519Sig | SignatureCode::ECDSA256r1Sig => Ok(()),
        _ => Err(SeloIdentityError::NonCanonicalSignature),
    }
}

fn validate_canonical_siger(siger: &Siger<'_>) -> Result<(), SeloIdentityError> {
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
        _ => return Err(SeloIdentityError::NonCanonicalSignature),
    };
    if siger.code() != expected {
        return Err(SeloIdentityError::NonCanonicalSignature);
    }
    Ok(())
}

fn reject_high_s_p256(raw: &[u8]) -> Result<(), SeloIdentityError> {
    let sig =
        P256Signature::from_slice(raw).map_err(|_err| SeloIdentityError::NonCanonicalSignature)?;
    if sig.normalize_s().is_some() {
        return Err(SeloIdentityError::HighSNotAllowed);
    }
    Ok(())
}

fn normalize_cigar_low_s(cigar: Cigar<'static>) -> Result<Cigar<'static>, SeloIdentityError> {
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

fn normalize_siger_low_s(siger: Siger<'static>) -> Result<Siger<'static>, SeloIdentityError> {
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

fn is_cesr_qb64_ascii(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn write_u32(out: &mut Vec<u8>, value: usize) -> Result<(), SeloIdentityError> {
    let encoded = u32::try_from(value).map_err(|_overflow| SeloIdentityError::SizeLimit)?;
    out.extend_from_slice(&encoded.to_be_bytes());
    Ok(())
}

fn write_len_str(
    out: &mut Vec<u8>,
    value: &str,
    max_bytes: usize,
) -> Result<(), SeloIdentityError> {
    if value.len() > max_bytes {
        return Err(SeloIdentityError::SizeLimit);
    }
    write_u32(out, value.len())?;
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_name<Name>(reader: &mut WireReader<'_>) -> Result<Name, SeloIdentityError>
where
    Name: TryFrom<Box<str>, Error = bombay::ports::identity::IdentityNameError>,
{
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    Name::try_from(Box::from(raw))
        .map_err(|err| wire_err(&format!("invalid identity name: {err:?}")))
}

fn read_principal_aid(reader: &mut WireReader<'_>) -> Result<PrincipalAid, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: PrincipalAid = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

fn read_node_aid(reader: &mut WireReader<'_>) -> Result<NodeAid, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: NodeAid = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

fn read_grant_id(reader: &mut WireReader<'_>) -> Result<GrantId, SeloIdentityError> {
    let raw = reader.read_str(MAX_IDENTITY_STR_BYTES)?;
    let parsed: GrantId = raw
        .parse()
        .map_err(|_err| SeloIdentityError::InvalidIdentifier)?;
    if parsed.to_qb64() != raw {
        return Err(SeloIdentityError::InvalidIdentifier);
    }
    Ok(parsed)
}

fn wire_err(reason: &str) -> SeloIdentityError {
    SeloIdentityError::WireDecode {
        reason: reason.to_owned(),
    }
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SeloIdentityError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| wire_err("wire offset overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| wire_err("unexpected end of proof wire bytes"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, SeloIdentityError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, SeloIdentityError> {
        let slice = self.read_exact(4)?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(slice);
        Ok(u32::from_be_bytes(buf))
    }

    fn read_u64(&mut self) -> Result<u64, SeloIdentityError> {
        let slice = self.read_exact(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(slice);
        Ok(u64::from_be_bytes(buf))
    }

    fn read_bounded_count(&mut self, max: usize) -> Result<usize, SeloIdentityError> {
        let raw =
            usize::try_from(self.read_u32()?).map_err(|_overflow| SeloIdentityError::SizeLimit)?;
        if raw > max {
            return Err(SeloIdentityError::SizeLimit);
        }
        Ok(raw)
    }

    fn read_str(&mut self, max_bytes: usize) -> Result<&'a str, SeloIdentityError> {
        let len = self.read_bounded_count(max_bytes)?;
        let slice = self.read_exact(len)?;
        std::str::from_utf8(slice).map_err(|_err| wire_err("invalid UTF-8 in proof string"))
    }
}
