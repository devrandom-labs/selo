//! Signer, subject, and verification-context checks applied to every mesh proof.

use bombay::ports::identity::{
    AuthorityTime, DeploymentId, ForwardingLimits, ForwardingRefusal, GrantRefusal,
    InvalidEvidence, NodeAdvertisement, NodeAid, PrincipalAid, ProofPurpose, ProofSubject,
    VerificationContext, VerificationFailure,
};
use bombay::remote::{HIGH_ASSURANCE_MESH_WIRE_LIMITS, json};
use cesr::core::matter::code::VerKeyCode;
use selo_core::Signer;

use crate::delegation::DelegationSource;
use crate::identity::SeloIdentityError;
use crate::key_directory::KeyLookupError;
use crate::mesh_aid::{PrincipalRole, principal_role};
use crate::proof_wire::{MAX_DELEGATION_DEPTH, MAX_PROTECTED_BYTES, ProofEnvelopeBody};

pub(crate) fn is_non_transferable_aid(aid: &PrincipalAid) -> bool {
    matches!(principal_role(aid), Ok(PrincipalRole::Infra(_)))
}

pub(crate) fn validate_signer_for_aid<S>(
    aid: &PrincipalAid,
    signer: &S,
    key_index: Option<u32>,
) -> Result<(), SeloIdentityError>
where
    S: Signer,
    S::Error: Send + Sync + 'static,
{
    let vk = signer
        .current_verifying_key()
        .map_err(|source| SeloIdentityError::SignerFailed {
            source: Box::new(source),
        })?;
    let role = principal_role(aid).map_err(|_source| SeloIdentityError::InvalidIdentifier)?;
    if let PrincipalRole::Infra(infra) = role {
        let prefix = infra.as_basic_prefix();
        validate_infra_verkey_code(*prefix.code())?;
        if key_index.is_some() {
            return Err(SeloIdentityError::NonCanonicalSignature);
        }
        if prefix.as_matter() != vk.as_matter() {
            return Err(SeloIdentityError::SignerKeyMismatch);
        }
    } else if !matches!(vk.code(), VerKeyCode::Ed25519 | VerKeyCode::ECDSA256r1) {
        return Err(SeloIdentityError::UnsupportedTransferableKey);
    }
    Ok(())
}

pub(crate) fn validate_wire_limits(limits: json::Limits) -> Result<(), SeloIdentityError> {
    const MIN_PROOF_BYTES: usize = 512;
    const FORWARD_OVERHEAD_BYTES: usize = 26;
    if limits.proof_bytes.get() < MIN_PROOF_BYTES
        || limits.proof_bytes > HIGH_ASSURANCE_MESH_WIRE_LIMITS.proof_bytes
        || limits.input_bytes > HIGH_ASSURANCE_MESH_WIRE_LIMITS.input_bytes
    {
        return Err(SeloIdentityError::SizeLimit);
    }
    let forward_total = FORWARD_OVERHEAD_BYTES
        .checked_add(limits.input_bytes.get())
        .and_then(|sum| sum.checked_add(limits.proof_bytes.get()))
        .ok_or(SeloIdentityError::SizeLimit)?;
    if forward_total > MAX_PROTECTED_BYTES {
        return Err(SeloIdentityError::SizeLimit);
    }
    Ok(())
}

/// Mesh proofs carry `Ed25519` or `ECDSA P-256` signatures only, so every other
/// verifying-key code, post-quantum codes included, is refused here.
pub(crate) fn validate_infra_verkey_code(code: VerKeyCode) -> Result<(), SeloIdentityError> {
    if matches!(code, VerKeyCode::Ed25519N | VerKeyCode::ECDSA256r1N) {
        Ok(())
    } else {
        Err(SeloIdentityError::UnsupportedInfraKey)
    }
}

pub(crate) fn required_signer(
    subject: ProofSubject<'_>,
) -> Result<PrincipalAid, SeloIdentityError> {
    match subject {
        ProofSubject::Request(binding) => Ok(binding.caller.principal.clone()),
        ProofSubject::Forward(binding) => {
            let Some(provenance) = &binding.forwarding else {
                return Err(SeloIdentityError::InvalidForwardingProvenance {
                    refusal: ForwardingRefusal::Empty,
                });
            };
            Ok(PrincipalAid::from(provenance.last_hop().gateway.clone()))
        }
        ProofSubject::Reply(binding) | ProofSubject::Denial(binding) => {
            Ok(PrincipalAid::from(binding.target.node.clone()))
        }
        ProofSubject::NodeAdvertisement(advertisement) => {
            Ok(PrincipalAid::from(advertisement.node().clone()))
        }
        ProofSubject::AdvertisementWithdrawal(withdrawal) => {
            Ok(PrincipalAid::from(withdrawal.node.clone()))
        }
        ProofSubject::TopicPublication(binding) => {
            Ok(PrincipalAid::from(binding.publisher.node.clone()))
        }
    }
}

pub(crate) fn validate_subject_invariants(
    subject: ProofSubject<'_>,
) -> Result<(), SeloIdentityError> {
    if let Some(binding) = subject.request() {
        if let Some(provenance) = &binding.forwarding {
            provenance
                .validate_for_request(binding, ForwardingLimits::two_hop())
                .map_err(|refusal| SeloIdentityError::InvalidForwardingProvenance { refusal })?;
        } else if matches!(subject, ProofSubject::Forward(_)) {
            return Err(SeloIdentityError::InvalidForwardingProvenance {
                refusal: ForwardingRefusal::Empty,
            });
        }
    }
    if let ProofSubject::TopicPublication(binding) = subject
        && binding.sequence == u64::MAX
    {
        return Err(SeloIdentityError::InvalidTopicSequence);
    }
    Ok(())
}

pub(crate) fn build_envelope_body<G: DelegationSource>(
    subject: ProofSubject<'_>,
    delegations: &G,
) -> Result<ProofEnvelopeBody, SeloIdentityError> {
    match subject {
        ProofSubject::Request(binding) => {
            let grants = delegations.delegation_for(binding)?;
            if grants.is_empty() {
                return Err(SeloIdentityError::InvalidDelegation {
                    refusal: GrantRefusal::Empty,
                });
            }
            if grants.len() > MAX_DELEGATION_DEPTH {
                return Err(SeloIdentityError::InvalidDelegation {
                    refusal: GrantRefusal::TooDeep,
                });
            }
            Ok(ProofEnvelopeBody::Request {
                binding: binding.clone(),
                delegation: grants,
            })
        }
        ProofSubject::Forward(binding) => Ok(ProofEnvelopeBody::Forward(binding.clone())),
        ProofSubject::Reply(binding) => Ok(ProofEnvelopeBody::Reply(binding.clone())),
        ProofSubject::Denial(binding) => Ok(ProofEnvelopeBody::Denial(binding.clone())),
        ProofSubject::NodeAdvertisement(advertisement) => {
            Ok(ProofEnvelopeBody::NodeAdvertisement(advertisement.clone()))
        }
        ProofSubject::AdvertisementWithdrawal(withdrawal) => Ok(
            ProofEnvelopeBody::AdvertisementWithdrawal(withdrawal.clone()),
        ),
        ProofSubject::TopicPublication(binding) => {
            Ok(ProofEnvelopeBody::TopicPublication(binding.clone()))
        }
    }
}

pub(crate) fn clamp_expires_at(
    envelope_expires: AuthorityTime,
    body: &ProofEnvelopeBody,
) -> AuthorityTime {
    match body.inner_expires_at() {
        Some(inner) => envelope_expires.min(inner),
        None => envelope_expires,
    }
}

pub(crate) fn validate_context(
    context: VerificationContext<'_>,
    body: &ProofEnvelopeBody,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    validate_subject_invariants(body.as_subject()).map_err(invalid_proof)?;
    let subject = body.as_subject();
    match context {
        VerificationContext::InboundRequest { deployment } => {
            check_purpose(subject.purpose(), ProofPurpose::Request)?;
            check_deployment(subject.deployment(), deployment)
        }
        VerificationContext::InboundAdvertisement {
            deployment,
            expected_node,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::NodeAdvertisement)?;
            check_deployment(subject.deployment(), deployment)?;
            check_expected_node(
                subject.advertisement().map(NodeAdvertisement::node),
                expected_node,
            )
        }
        VerificationContext::InboundWithdrawal {
            deployment,
            expected_node,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::AdvertisementWithdrawal)?;
            check_deployment(subject.deployment(), deployment)?;
            check_expected_node(subject.withdrawal().map(|w| &w.node), expected_node)
        }
        VerificationContext::InboundTopicPublication {
            deployment,
            tenant,
            topic,
        } => {
            check_purpose(subject.purpose(), ProofPurpose::TopicPublication)?;
            check_deployment(subject.deployment(), deployment)?;
            let Some(binding) = subject.topic_publication() else {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Purpose));
            };
            if &binding.tenant != tenant || &binding.topic != topic {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
            }
            Ok(())
        }
        VerificationContext::Expected(expected) => {
            check_purpose(subject.purpose(), expected.purpose())?;
            if subject != expected {
                return Err(VerificationFailure::Invalid(InvalidEvidence::Binding));
            }
            Ok(())
        }
    }
}

fn check_purpose(
    actual: ProofPurpose,
    expected: ProofPurpose,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if actual == expected {
        Ok(())
    } else {
        Err(VerificationFailure::Invalid(InvalidEvidence::Purpose))
    }
}

fn check_deployment(
    actual: &DeploymentId,
    expected: &DeploymentId,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if actual == expected {
        Ok(())
    } else {
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    }
}

fn check_expected_node(
    actual: Option<&NodeAid>,
    expected: Option<&NodeAid>,
) -> Result<(), VerificationFailure<SeloIdentityError>> {
    if expected.is_some_and(|node| actual != Some(node)) {
        Err(VerificationFailure::Invalid(InvalidEvidence::Binding))
    } else {
        Ok(())
    }
}

pub(crate) fn invalid_proof(source: SeloIdentityError) -> VerificationFailure<SeloIdentityError> {
    VerificationFailure::Invalid(InvalidEvidence::Proof(Some(source)))
}

pub(crate) fn map_key_lookup_failure(
    source: KeyLookupError,
) -> VerificationFailure<SeloIdentityError> {
    match source {
        KeyLookupError::Unavailable { .. } => {
            VerificationFailure::Unavailable(Some(SeloIdentityError::KeyLookup { source }))
        }
        KeyLookupError::Stale { .. } => {
            VerificationFailure::Stale(Some(SeloIdentityError::KeyLookup { source }))
        }
        KeyLookupError::UnknownAid
        | KeyLookupError::InvalidKel { .. }
        | KeyLookupError::InvalidIdentifier { .. }
        | KeyLookupError::TransferablePrefixRequiresKel
        | KeyLookupError::NonTransferablePrefixRequiresInfraRoot
        | KeyLookupError::UnsupportedMultisigThreshold
        | KeyLookupError::MalformedThreshold { .. }
        | KeyLookupError::KelRollback { .. }
        | KeyLookupError::KelDuplicity { .. }
        | KeyLookupError::EpochOverflow => VerificationFailure::Invalid(InvalidEvidence::Proof(
            Some(SeloIdentityError::KeyLookup { source }),
        )),
    }
}
