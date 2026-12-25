//! Transaction event log registry events (`vcp`, `iss`, `rev`) folded against
//! an issuer key event log this crate verified.
//!
//! A registry event carries a `-G` source couple naming the issuer key event
//! that authorizes it. Here that coordinate is resolved in a [`VerifiedKel`],
//! so the anchor the registry fold checks is a cryptographically verified
//! issuer event rather than a host assertion.

use alloc::boxed::Box;

use keri::{CredentialState, RegistryRejection, RegistryState, SignedTel, TelEvidence};
use keri_codec::TelMessage;
use keri_events::KeriEvent;

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::kel::{VerifiedEvent, VerifiedKel};
use crate::signature_budget::SignatureBudget;
use crate::stream_bounds::check_frame_size;

/// Parse `signed` as exactly one registry event message and charge its
/// attached signatures against the policy's verification budget.
fn parse_single_registry_event(
    policy: VerificationPolicy,
    signed: &[u8],
) -> Result<TelMessage<'_>, VerifyError> {
    check_frame_size(policy, signed)?;
    let (message, rest) =
        TelMessage::parse_with_genus(signed, policy.frame_limits(), policy.genus())
            .map_err(VerifyError::CredentialRegistryWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    let limit = policy.max_signature_verification_count();
    let attached = message
        .sigs()
        .len()
        .checked_add(message.backer_sigs().len())
        .ok_or(VerifyError::SignatureVerificationLimitExceeded { limit })?;
    SignatureBudget::new(limit).consume(attached)?;
    Ok(message)
}

/// The verified `issuer` event at the sequence number `message`'s source
/// couple names. The fold compares its SAID and sole seal with the message.
fn sourced_event<'k>(
    issuer: &'k VerifiedKel,
    message: &TelMessage<'_>,
) -> Option<&'k KeriEvent<'static>> {
    message
        .source()
        .and_then(|source| issuer.event_at(source.sn().value()))
        .map(VerifiedEvent::event)
}

fn anchored<'m>(message: &'m TelMessage<'m>, issuer: &'m VerifiedKel) -> SignedTel<'m> {
    sourced_event(issuer, message).into_iter().fold(
        SignedTel::from(message),
        SignedTel::with_host_accepted_anchor,
    )
}

fn rejected(source: RegistryRejection) -> VerifyError {
    VerifyError::CredentialRegistry(Box::new(source))
}

/// Seed a registry from its parsed inception message.
pub(crate) fn incept_registry(
    message: &TelMessage<'_>,
    issuer: &VerifiedKel,
) -> Result<RegistryState, VerifyError> {
    RegistryState::incept(&anchored(message, issuer), &issuer.state()).map_err(rejected)
}

/// Seed a credential's state from its parsed issuance message.
pub(crate) fn incept_credential(
    registry: &RegistryState,
    message: &TelMessage<'_>,
    issuer: &VerifiedKel,
) -> Result<CredentialState, VerifyError> {
    let state = issuer.state();
    let evidence = TelEvidence::Issuer {
        state: &state,
        anchor: None,
    };
    CredentialState::incept(registry, &anchored(message, issuer), &evidence).map_err(rejected)
}

/// The state that follows `credential` once `message` is accepted.
pub(crate) fn extend_credential(
    registry: &RegistryState,
    credential: &CredentialState,
    message: &TelMessage<'_>,
    issuer: &VerifiedKel,
) -> Result<CredentialState, VerifyError> {
    let state = issuer.state();
    let evidence = TelEvidence::Issuer {
        state: &state,
        anchor: None,
    };
    let mut extended = credential.clone();
    extended
        .ingest_mut(registry, &anchored(message, issuer), &evidence)
        .map_err(rejected)?;
    Ok(extended)
}

pub(crate) fn incept(
    policy: VerificationPolicy,
    signed_inception: &[u8],
    issuer: &VerifiedKel,
) -> Result<RegistryState, VerifyError> {
    issuer.require_witness_floor(policy)?;
    let message = parse_single_registry_event(policy, signed_inception)?;
    incept_registry(&message, issuer)
}

pub(crate) fn issue(
    policy: VerificationPolicy,
    registry: &RegistryState,
    signed_issuance: &[u8],
    issuer: &VerifiedKel,
) -> Result<CredentialState, VerifyError> {
    issuer.require_witness_floor(policy)?;
    let message = parse_single_registry_event(policy, signed_issuance)?;
    incept_credential(registry, &message, issuer)
}

pub(crate) fn revoke(
    policy: VerificationPolicy,
    registry: &RegistryState,
    credential: &CredentialState,
    signed_revocation: &[u8],
    issuer: &VerifiedKel,
) -> Result<CredentialState, VerifyError> {
    issuer.require_witness_floor(policy)?;
    let message = parse_single_registry_event(policy, signed_revocation)?;
    extend_credential(registry, credential, &message, issuer)
}
