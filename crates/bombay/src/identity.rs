//! Cryptographic `MeshIdentity` and `IdentityPort` adapter backed by KERI (`selo-verify`,
//! `selo-core`, `cesr-rs`, `keri-rs`) with non-transferable infrastructure `NodeAid` bootstrap
//! (HLD §2.3, §10).

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, AuthorizationDenial, AuthorizationRefusal, CallerSession, DelegationChain,
    DelegationGrant, DelegationLimits, DeploymentId, DiscoveryEpoch, EvidenceClaims,
    ForwardingLimits, ForwardingRefusal, GrantRefusal, IdentityAssurance, IdentityPort,
    InvalidEvidence, NodeAid, PrincipalAid, ProofEvidence, ProofSubject, ProtectionInput,
    RequestBinding, TenantId, TopicAuthorityRequest, TopicName, TopicPublicationBinding,
    VerificationEpoch, VerificationFailure, VerificationInput,
};
use bombay::remote::{MeshIdentity, Network, OwnedResponderAuthority, json};
use cesr::crypto::{DigestError, VerificationError, verify};
use keri::{Authority, Rejection};
use keri_events::{BasicPrefix, SigningThresholdError};
use selo_core::{InfraNodeAid, RoleIdentifierError, Signer};

use crate::delegation::DelegationSource;
use crate::key_directory::{InfraTrustStatus, KeyDirectory, KeyLookupError, TopicAuthorityStatus};
use crate::mesh_aid::{PrincipalRole, infra_mesh_node, principal_role};
use crate::proof_checks::{
    build_envelope_body, clamp_expires_at, invalid_proof, map_key_lookup_failure, required_signer,
    validate_context, validate_infra_verkey_code, validate_signer_for_aid,
    validate_subject_invariants, validate_wire_limits,
};
use crate::proof_wire::{
    MAX_DELEGATION_DEPTH, MAX_PROOF_ENVELOPE_BYTES, MAX_PROTECTED_BYTES, MAX_SCOPES_PER_GRANT,
    ProofEnvelope, ProofEnvelopeBody, ProofSignature, SignedDelegationGrant, decode_proof_envelope,
    delegation_grant_view_transcript, encode_proof_envelope, proof_signing_transcript,
    sign_canonical_transcript,
};
use crate::topics::authorize_topic_subscriber;

/// Bootstrap an infrastructure [`InfraNodeAid`] from a non-transferable [`Signer`].
///
/// # Errors
/// Returns [`SeloIdentityError::UnsupportedInfraKey`] if the signer key is transferable or
/// outside `Ed25519N | ECDSA256r1N`, or [`SeloIdentityError::SignerFailed`] on backend error.
pub fn bootstrap_infra_node_aid<S>(signer: &S) -> Result<InfraNodeAid, SeloIdentityError>
where
    S: Signer,
    S::Error: Send + Sync + 'static,
{
    let verifying_key =
        signer
            .current_verifying_key()
            .map_err(|source| SeloIdentityError::SignerFailed {
                source: Box::new(source),
            })?;
    validate_infra_verkey_code(*verifying_key.code())?;
    InfraNodeAid::new(BasicPrefix::from_matter(verifying_key.as_matter().clone())).map_err(
        |source| match source {
            RoleIdentifierError::TransferableInfraPrefix => SeloIdentityError::UnsupportedInfraKey,
            RoleIdentifierError::Malformed => SeloIdentityError::InvalidIdentifier,
        },
    )
}

/// Fail closed unless `trusted_roots` is non-empty and pins `node_aid` (HLD §2.3).
///
/// # Errors
/// Returns [`SeloIdentityError::UntrustedDeploymentRoot`] when `trusted_roots` is empty or
/// does not contain `node_aid`.
pub fn verify_deployment_roots(
    node_aid: &InfraNodeAid,
    trusted_roots: &BTreeSet<InfraNodeAid>,
) -> Result<(), SeloIdentityError> {
    if trusted_roots.is_empty() || !trusted_roots.contains(node_aid) {
        return Err(SeloIdentityError::UntrustedDeploymentRoot);
    }
    Ok(())
}

/// Authoritative error returned by [`SeloIdentityProvider`] and [`SeloMeshIdentity`].
#[derive(Debug, thiserror::Error)]
pub enum SeloIdentityError {
    /// Infrastructure `NodeAid` is transferable or outside `Ed25519N | ECDSA256r1N`.
    #[error("infrastructure NodeAid must use Ed25519N (B...) or ECDSA256r1N (1AAI...)")]
    UnsupportedInfraKey,
    /// Transferable signer key uses an unsupported algorithm or non-transferable code.
    #[error("transferable signer must use Ed25519 (D...) or ECDSA256r1 (1AAJ...)")]
    UnsupportedTransferableKey,
    /// Identifier encoding is malformed or non-canonical.
    #[error("invalid identifier encoding")]
    InvalidIdentifier,
    /// Configured signer key does not match a non-transferable basic-prefix AID.
    #[error("signer verifying key does not match configured non-transferable AID")]
    SignerKeyMismatch,
    /// Infrastructure `NodeAid` is not pinned in `trusted_infra_roots`.
    #[error("infrastructure NodeAid is not trusted by trusted_infra_roots")]
    UntrustedDeploymentRoot,
    /// Custody signer backend returned an error.
    #[error("signer backend failed: {source}")]
    SignerFailed {
        /// Underlying signer error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    /// CESR digest computation failed.
    #[error("cryptographic digest computation failed: {source}")]
    DigestFailed {
        /// Underlying digest error.
        #[source]
        source: DigestError,
    },
    /// Proof wire decoding failed.
    #[error("proof wire decoding failed: {reason}")]
    WireDecode {
        /// Specific decoding failure reason.
        reason: String,
    },
    /// Payload or encoded proof exceeded size limits.
    #[error("proof exceeds maximum allowed size")]
    SizeLimit,
    /// Encoded proof contained trailing bytes after the envelope.
    #[error("proof contains trailing bytes")]
    TrailingBytes,
    /// Proof signer does not match the required role for the subject.
    #[error("proof signer does not match expected role")]
    SignerRoleMismatch,
    /// Signature framing is non-canonical for the signer class or algorithm.
    #[error("signature framing is non-canonical for signer class")]
    NonCanonicalSignature,
    /// ECDSA P-256 signature used high-$S$.
    #[error("ECDSA P-256 signature must use canonical low-S")]
    HighSNotAllowed,
    /// CESR single-signature verification failed.
    #[error("signature verification failed: {source}")]
    SignatureVerification {
        /// Underlying verification error.
        #[source]
        source: VerificationError,
    },
    /// KERI threshold verification failed.
    #[error("threshold verification failed: {source}")]
    ThresholdVerification {
        /// Underlying `keri-rs` rejection.
        #[source]
        source: Rejection,
    },
    /// Malformed signing threshold (`well_formed()` rejected).
    #[error("malformed signing threshold: {source}")]
    MalformedThreshold {
        /// Underlying threshold error.
        #[source]
        source: SigningThresholdError,
    },
    /// Delegation chain structure failed Bombay validation.
    #[error("delegation chain is structurally invalid: {refusal:?}")]
    InvalidDelegation {
        /// Bombay `GrantRefusal`.
        refusal: GrantRefusal,
    },
    /// Delegation source failed to supply grants.
    #[error("delegation source failed: {reason}")]
    DelegationUnavailable {
        /// Human-readable cause.
        reason: String,
    },
    /// Proof epoch mismatch or exclusive expiry reached.
    #[error("proof epoch or expiry is stale")]
    ProofStale,
    /// Authority clock overflowed while computing proof expiry.
    #[error("authority clock overflow when computing proof expiry")]
    ClockOverflow,
    /// `Forward` proof lacked valid non-empty forwarding provenance.
    #[error("forward proof requires valid non-empty forwarding provenance: {refusal:?}")]
    InvalidForwardingProvenance {
        /// Typed Bombay forwarding refusal.
        refusal: ForwardingRefusal,
    },
    /// `TopicPublicationBinding.sequence` was `u64::MAX`.
    #[error("topic publication sequence u64::MAX is forbidden")]
    InvalidTopicSequence,
    /// Key directory resolution failed.
    #[error("key directory lookup failed: {source}")]
    KeyLookup {
        /// Underlying lookup error.
        #[source]
        source: KeyLookupError,
    },
}

/// Live hosting, inbound delegation, forwarding, and topic authority backing [`SeloMeshIdentity`].
///
/// Every default hook fails closed (`None`, `AuthorizationDenial::Forbidden`,
/// `ForwardingRefusal::PolicyDenied`, `AuthorizationRefusal::Hosting`).
pub trait MeshAuthority: Send + Sync + 'static {
    /// Caller-side live hosting authority for verifying replies (`None` refuses pre-send).
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority>;

    /// Server-side inbound request authorization evaluated after cryptographic & freshness checks.
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to refuse execution.
    fn authorize_inbound(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial>;

    /// Server-side inbound topic publication authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to drop the publication.
    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }

    /// Gateway forwarding policy check (default fails closed with `PolicyDenied`).
    ///
    /// # Errors
    /// Returns [`ForwardingRefusal`] to drop the relay.
    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Err(ForwardingRefusal::PolicyDenied)
    }

    /// Local topic publish/subscribe authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationRefusal`] to refuse the topic handle.
    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Err(AuthorizationRefusal::Hosting)
    }
}

/// Pure cryptographic Bombay [`IdentityPort`] reporting [`IdentityAssurance::Cryptographic`].
pub struct SeloIdentityProvider<S, D, G> {
    signer_aid: PrincipalAid,
    signer: S,
    key_index: Option<u32>,
    directory: D,
    delegations: G,
    proof_ttl_ticks: NonZeroU64,
}

impl<S, D, G> SeloIdentityProvider<S, D, G>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    G: DelegationSource,
{
    /// Construct a cryptographic provider, checking signer/AID consistency for non-transferable
    /// basic prefixes while allowing rotated transferable basic prefixes (`D...`/`1AAJ...`).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if the signer key or `key_index` does not match `signer_aid`.
    pub fn new(
        signer_aid: PrincipalAid,
        signer: S,
        key_index: Option<u32>,
        directory: D,
        delegations: G,
        proof_ttl_ticks: NonZeroU64,
    ) -> Result<Self, SeloIdentityError> {
        validate_signer_for_aid(&signer_aid, &signer, key_index)?;
        Ok(Self {
            signer_aid,
            signer,
            key_index,
            directory,
            delegations,
            proof_ttl_ticks,
        })
    }

    /// Borrow this provider's signing AID.
    #[must_use]
    pub const fn signer_aid(&self) -> &PrincipalAid {
        &self.signer_aid
    }

    /// Borrow the underlying [`KeyDirectory`].
    #[must_use]
    pub const fn directory(&self) -> &D {
        &self.directory
    }

    /// Return the configured proof TTL in authority clock ticks.
    #[must_use]
    pub const fn proof_ttl_ticks(&self) -> NonZeroU64 {
        self.proof_ttl_ticks
    }

    fn protect_sync(&self, input: ProtectionInput<'_>) -> Result<Box<[u8]>, SeloIdentityError> {
        if input.protected.len() > MAX_PROTECTED_BYTES {
            return Err(SeloIdentityError::SizeLimit);
        }
        validate_subject_invariants(input.subject)?;
        let expected_signer = required_signer(input.subject)?;
        if expected_signer != self.signer_aid {
            return Err(SeloIdentityError::SignerRoleMismatch);
        }

        let epoch = self
            .directory
            .current_epoch()
            .map_err(|source| SeloIdentityError::KeyLookup { source })?;
        let now = self
            .directory
            .current_time()
            .map_err(|source| SeloIdentityError::KeyLookup { source })?;
        let raw_expires = now
            .0
            .checked_add(self.proof_ttl_ticks.get())
            .ok_or(SeloIdentityError::ClockOverflow)?;
        let body = build_envelope_body(input.subject, &self.delegations)?;
        let effective_expires = clamp_expires_at(AuthorityTime(raw_expires), &body);
        if now >= effective_expires {
            return Err(SeloIdentityError::ProofStale);
        }

        let transcript = proof_signing_transcript(
            epoch,
            effective_expires,
            &self.signer_aid,
            &body,
            input.protected,
        )?;
        let signature =
            sign_canonical_transcript(&self.signer_aid, &self.signer, self.key_index, &transcript)?;
        let envelope = ProofEnvelope {
            epoch,
            expires_at: effective_expires,
            signer: self.signer_aid.clone(),
            proof: body,
            signature,
        };
        let encoded = encode_proof_envelope(&envelope)?;
        Ok(encoded.into_boxed_slice())
    }

    fn verify_sync(
        &self,
        input: VerificationInput<'_>,
    ) -> Result<Arc<EvidenceClaims>, VerificationFailure<SeloIdentityError>> {
        if input.protected.len() > MAX_PROTECTED_BYTES
            || input.proof.len() > MAX_PROOF_ENVELOPE_BYTES
        {
            return Err(invalid_proof(SeloIdentityError::SizeLimit));
        }
        let current_epoch = self
            .directory
            .current_epoch()
            .map_err(map_key_lookup_failure)?;
        let current_time = self
            .directory
            .current_time()
            .map_err(map_key_lookup_failure)?;

        let envelope = decode_proof_envelope(input.proof).map_err(invalid_proof)?;
        validate_context(input.context, &envelope.proof)?;
        let expected_signer =
            required_signer(envelope.proof.as_subject()).map_err(invalid_proof)?;
        if envelope.signer != expected_signer {
            return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
        }

        let transcript = proof_signing_transcript(
            envelope.epoch,
            envelope.expires_at,
            &envelope.signer,
            &envelope.proof,
            input.protected,
        )
        .map_err(invalid_proof)?;
        self.verify_aid_signature(&envelope.signer, &transcript, &envelope.signature)?;

        let effective_expires = clamp_expires_at(envelope.expires_at, &envelope.proof);
        let proof_evidence = self.verify_and_build_evidence(
            envelope.proof,
            envelope.epoch,
            current_epoch,
            current_time,
            effective_expires,
        )?;
        Ok(Arc::new(EvidenceClaims {
            epoch: envelope.epoch,
            expires_at: effective_expires,
            proof: proof_evidence,
        }))
    }

    fn verify_aid_signature(
        &self,
        aid: &PrincipalAid,
        transcript: &[u8],
        signature: &ProofSignature,
    ) -> Result<(), VerificationFailure<SeloIdentityError>> {
        let role = principal_role(aid)
            .map_err(|_source| invalid_proof(SeloIdentityError::InvalidIdentifier))?;
        if let PrincipalRole::Infra(infra) = role {
            validate_infra_verkey_code(*infra.as_basic_prefix().code()).map_err(invalid_proof)?;
            let trust = self
                .directory
                .infra_trust(&infra)
                .map_err(map_key_lookup_failure)?;
            if trust != InfraTrustStatus::Trusted {
                return Err(invalid_proof(SeloIdentityError::UntrustedDeploymentRoot));
            }
            let ProofSignature::Unindexed(cigar) = signature else {
                return Err(invalid_proof(SeloIdentityError::NonCanonicalSignature));
            };
            let vk = infra.verifying_key();
            verify(vk.as_matter(), transcript, cigar).map_err(|source| {
                invalid_proof(SeloIdentityError::SignatureVerification { source })
            })
        } else {
            let ProofSignature::Indexed(siger) = signature else {
                return Err(invalid_proof(SeloIdentityError::NonCanonicalSignature));
            };
            let authority = self
                .directory
                .lookup_key_authority(aid)
                .map_err(map_key_lookup_failure)?;
            let verifier = Authority::new(authority.keys(), authority.threshold());
            verifier.well_formed().map_err(|source| {
                invalid_proof(SeloIdentityError::MalformedThreshold { source })
            })?;
            let sig_slice = [siger.clone()];
            let _verified = verifier.verify(transcript, &sig_slice).map_err(|source| {
                invalid_proof(SeloIdentityError::ThresholdVerification { source })
            })?;
            Ok(())
        }
    }

    fn verify_and_build_evidence(
        &self,
        body: ProofEnvelopeBody,
        proof_epoch: VerificationEpoch,
        current_epoch: VerificationEpoch,
        current_time: AuthorityTime,
        effective_expires: AuthorityTime,
    ) -> Result<ProofEvidence, VerificationFailure<SeloIdentityError>> {
        let evidence = match body {
            ProofEnvelopeBody::Request {
                binding,
                delegation,
            } => {
                let chain = self.verify_delegation_chain(&binding, delegation)?;
                ProofEvidence::Request {
                    binding,
                    delegation: chain,
                }
            }
            ProofEnvelopeBody::Forward(binding) => ProofEvidence::Forward(binding),
            ProofEnvelopeBody::Reply(binding) => ProofEvidence::Reply(binding),
            ProofEnvelopeBody::Denial(binding) => ProofEvidence::Denial(binding),
            ProofEnvelopeBody::NodeAdvertisement(advertisement) => {
                ProofEvidence::NodeAdvertisement(advertisement)
            }
            ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal) => {
                ProofEvidence::AdvertisementWithdrawal(withdrawal)
            }
            ProofEnvelopeBody::TopicPublication(binding) => {
                if proof_epoch != current_epoch || current_time >= effective_expires {
                    return Err(VerificationFailure::Stale(Some(
                        SeloIdentityError::ProofStale,
                    )));
                }
                match self
                    .directory
                    .topic_authority(&binding)
                    .map_err(map_key_lookup_failure)?
                {
                    TopicAuthorityStatus::Active => ProofEvidence::TopicPublication(binding),
                    TopicAuthorityStatus::Expired => {
                        return Err(VerificationFailure::Stale(Some(
                            SeloIdentityError::ProofStale,
                        )));
                    }
                    TopicAuthorityStatus::Denied => {
                        return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
                    }
                }
            }
        };
        if proof_epoch != current_epoch || current_time >= effective_expires {
            return Err(VerificationFailure::Stale(Some(
                SeloIdentityError::ProofStale,
            )));
        }
        Ok(evidence)
    }

    fn verify_delegation_chain(
        &self,
        binding: &RequestBinding,
        signed_grants: Vec<SignedDelegationGrant>,
    ) -> Result<DelegationChain, VerificationFailure<SeloIdentityError>> {
        let Some(first) = signed_grants.first() else {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::Empty,
            }));
        };
        let Some(leaf) = signed_grants.last() else {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::Empty,
            }));
        };
        if signed_grants.len() > MAX_DELEGATION_DEPTH {
            return Err(invalid_proof(SeloIdentityError::InvalidDelegation {
                refusal: GrantRefusal::TooDeep,
            }));
        }
        if first.deployment != binding.deployment
            || leaf.subject != binding.caller.principal
            || leaf.issuer != binding.grant_issuer
            || leaf.issuer_revision != binding.authority_revision
        {
            return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
        }
        let mut grants: Vec<DelegationGrant> = Vec::with_capacity(signed_grants.len());
        for signed in signed_grants {
            let transcript = delegation_grant_view_transcript(&signed.as_unsigned_parts())
                .map_err(invalid_proof)?;
            self.verify_aid_signature(&signed.issuer, &transcript, &signed.signature)?;
            grants.push(signed.into_delegation_grant());
        }
        let limits = DelegationLimits {
            depth: std::num::NonZeroUsize::new(MAX_DELEGATION_DEPTH)
                .ok_or_else(|| invalid_proof(SeloIdentityError::SizeLimit))?,
            scopes_per_grant: std::num::NonZeroUsize::new(MAX_SCOPES_PER_GRANT)
                .ok_or_else(|| invalid_proof(SeloIdentityError::SizeLimit))?,
        };
        DelegationChain::new(grants, limits)
            .map_err(|refusal| invalid_proof(SeloIdentityError::InvalidDelegation { refusal }))
    }
}

impl<S, D, G> IdentityPort for SeloIdentityProvider<S, D, G>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    G: DelegationSource,
{
    type Error = SeloIdentityError;

    fn assurance(&self) -> IdentityAssurance {
        IdentityAssurance::Cryptographic
    }

    fn verify<'a>(
        &'a self,
        input: VerificationInput<'a>,
    ) -> impl std::future::Future<
        Output = Result<Arc<EvidenceClaims>, VerificationFailure<Self::Error>>,
    > + 'a {
        std::future::ready(self.verify_sync(input))
    }

    fn protect<'a>(
        &'a self,
        input: ProtectionInput<'a>,
    ) -> impl std::future::Future<Output = Result<Box<[u8]>, Self::Error>> + 'a {
        std::future::ready(self.protect_sync(input))
    }

    fn authorize_topic_subscribe(
        &self,
        subscriber: &CallerSession,
        topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        authorize_topic_subscriber(&self.directory, subscriber, topic)
    }
}

/// Configuration for [`SeloMeshIdentity`] beyond cryptographic identity and authority ports.
pub struct SeloMeshConfig {
    /// Deployment ID every peer belongs to.
    pub deployment: DeploymentId,
    /// Tenant ID for outgoing calls.
    pub tenant: TenantId,
    /// mTLS Zenoh network configuration (X.509 `deployment_roots` distinct from KERI roots).
    pub network: Network,
    /// Discovery epoch published in advertisements and withdrawals.
    pub discovery_epoch: DiscoveryEpoch,
    /// Hint TTL in milliseconds for advertisements.
    pub discovery_ttl_millis: NonZeroU64,
    /// Non-zero proof TTL in authority clock ticks.
    pub proof_ttl_ticks: NonZeroU64,
    /// Wire size and JSON depth bounds enforced on mesh messages.
    ///
    /// Selo nodes use [`crate::HIGH_ASSURANCE_MESH_WIRE_LIMITS`]; any configuration
    /// whose proof or input bound exceeds it is refused at construction.
    pub wire_limits: json::Limits,
}

/// Full `bombay::remote::MeshIdentity` adapter wrapping [`SeloIdentityProvider`] and [`MeshAuthority`].
pub struct SeloMeshIdentity<S, D, G, A> {
    node_aid: NodeAid,
    provider: SeloIdentityProvider<S, D, G>,
    authority: A,
    config: SeloMeshConfig,
}

impl<S, D, G, A> SeloMeshIdentity<S, D, G, A>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    G: DelegationSource,
    A: MeshAuthority,
{
    /// Bootstrap an infrastructure mesh identity enforcing `Ed25519N` / `ECDSA256r1N` and
    /// non-empty `trusted_infra_roots` membership (HLD §2.3).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if the signer is transferable, untrusted, or misconfigured.
    pub fn bootstrap_infra(
        signer: S,
        directory: D,
        delegations: G,
        authority: A,
        config: SeloMeshConfig,
        trusted_infra_roots: &BTreeSet<InfraNodeAid>,
    ) -> Result<Self, SeloIdentityError> {
        validate_wire_limits(config.wire_limits)?;
        let infra = bootstrap_infra_node_aid(&signer)?;
        verify_deployment_roots(&infra, trusted_infra_roots)?;
        let node_aid =
            infra_mesh_node(&infra).map_err(|_source| SeloIdentityError::InvalidIdentifier)?;
        let principal = PrincipalAid::from(node_aid.clone());
        let provider = SeloIdentityProvider::new(
            principal,
            signer,
            None,
            directory,
            delegations,
            config.proof_ttl_ticks,
        )?;
        Ok(Self {
            node_aid,
            provider,
            authority,
            config,
        })
    }

    /// Construct a mesh identity for any validated [`NodeAid`] (e.g., transferable controller/agent).
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if signer/AID validation fails.
    pub fn new(
        node_aid: NodeAid,
        signer: S,
        key_index: Option<u32>,
        directory: D,
        delegations: G,
        authority: A,
        config: SeloMeshConfig,
    ) -> Result<Self, SeloIdentityError> {
        validate_wire_limits(config.wire_limits)?;
        let principal = PrincipalAid::from(node_aid.clone());
        let provider = SeloIdentityProvider::new(
            principal,
            signer,
            key_index,
            directory,
            delegations,
            config.proof_ttl_ticks,
        )?;
        Ok(Self {
            node_aid,
            provider,
            authority,
            config,
        })
    }

    /// Borrow the inner [`SeloIdentityProvider`].
    #[must_use]
    pub const fn provider(&self) -> &SeloIdentityProvider<S, D, G> {
        &self.provider
    }

    fn claims_are_fresh(&self, claims: &EvidenceClaims) -> bool {
        let Ok(epoch) = self.provider.directory.current_epoch() else {
            return false;
        };
        let Ok(now) = self.provider.directory.current_time() else {
            return false;
        };
        claims.epoch == epoch && now < claims.expires_at
    }
}

impl<S, D, G, A> MeshIdentity for SeloMeshIdentity<S, D, G, A>
where
    S: Signer + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    D: KeyDirectory,
    G: DelegationSource,
    A: MeshAuthority,
{
    type Error = SeloIdentityError;

    fn node_aid(&self) -> &NodeAid {
        &self.node_aid
    }

    fn grant_issuer(&self, target: &NodeAid) -> PrincipalAid {
        self.provider
            .delegations
            .grant_issuer(target)
            .unwrap_or_else(|| self.principal())
    }

    fn authority_revision(&self, target: &NodeAid) -> u64 {
        self.provider
            .delegations
            .authority_revision(target)
            .unwrap_or(0)
    }

    fn deployment(&self) -> &DeploymentId {
        &self.config.deployment
    }

    fn tenant(&self) -> &TenantId {
        &self.config.tenant
    }

    fn network(&self) -> &Network {
        &self.config.network
    }

    fn assurance(&self) -> IdentityAssurance {
        IdentityAssurance::Cryptographic
    }

    fn wire_limits(&self) -> json::Limits {
        self.config.wire_limits
    }

    fn protect<'a>(
        &'a self,
        input: ProtectionInput<'a>,
    ) -> impl std::future::Future<Output = Result<Box<[u8]>, Self::Error>> + Send + 'a {
        std::future::ready(self.provider.protect_sync(input))
    }

    fn verify<'a>(
        &'a self,
        input: VerificationInput<'a>,
    ) -> impl std::future::Future<
        Output = Result<Arc<EvidenceClaims>, VerificationFailure<Self::Error>>,
    > + Send
    + 'a {
        std::future::ready(self.provider.verify_sync(input))
    }

    fn authorize_inbound(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial> {
        if request.deployment != self.config.deployment
            || claims.subject() != ProofSubject::Request(request)
            || !self.claims_are_fresh(claims)
        {
            return Err(AuthorizationDenial::Forbidden);
        }
        self.authority.authorize_inbound(claims, request)
    }

    fn authorize_forwarding(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        if request.deployment != self.config.deployment
            || claims.subject() != ProofSubject::Request(request)
            || !self.claims_are_fresh(claims)
        {
            return Err(ForwardingRefusal::PolicyDenied);
        }
        let Some(provenance) = &request.forwarding else {
            return Err(ForwardingRefusal::Empty);
        };
        provenance.validate_for_request(request, ForwardingLimits::two_hop())?;
        if provenance.first_hop().gateway != self.node_aid {
            return Err(ForwardingRefusal::UnexpectedGateway);
        }
        self.authority.authorize_forwarding(claims, request)
    }

    fn discovery_epoch(&self) -> DiscoveryEpoch {
        self.config.discovery_epoch
    }

    fn discovery_ttl_millis(&self) -> NonZeroU64 {
        self.config.discovery_ttl_millis
    }

    fn authority_time(&self) -> AuthorityTime {
        self.provider
            .directory
            .current_time()
            .unwrap_or(AuthorityTime(u64::MAX))
    }

    fn advertisement_expires_at(&self) -> AuthorityTime {
        let Ok(now) = self.provider.directory.current_time() else {
            return AuthorityTime(0);
        };
        now.0
            .checked_add(self.config.proof_ttl_ticks.get())
            .map_or(AuthorityTime(0), AuthorityTime)
    }

    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority> {
        self.authority.responder_authority(request)
    }

    fn authorize_topic(&self, request: &TopicAuthorityRequest) -> Result<(), AuthorizationRefusal> {
        self.authority.authorize_topic(request)
    }

    fn authorize_topic_subscribe(
        &self,
        subscriber: &CallerSession,
        topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        authorize_topic_subscriber(&self.provider.directory, subscriber, topic)
    }

    fn authorize_inbound_publication(
        &self,
        claims: &EvidenceClaims,
        binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        if binding.deployment != self.config.deployment
            || claims.subject() != ProofSubject::TopicPublication(binding)
            || !self.claims_are_fresh(claims)
        {
            return Err(AuthorizationDenial::Forbidden);
        }
        self.authority
            .authorize_inbound_publication(claims, binding)
    }

    fn topic_grant_issuer(&self, topic: &TopicName) -> PrincipalAid {
        self.provider
            .delegations
            .topic_grant_issuer(topic)
            .unwrap_or_else(|| self.principal())
    }

    fn topic_authority_revision(&self, topic: &TopicName) -> u64 {
        self.provider
            .delegations
            .topic_authority_revision(topic)
            .unwrap_or(0)
    }

    fn topic_publication_expires_at(&self, topic: &TopicName) -> AuthorityTime {
        let base = self.advertisement_expires_at();
        match self
            .provider
            .delegations
            .topic_publication_expires_at(topic)
        {
            Some(cap) => base.min(cap),
            None => base,
        }
    }
}
