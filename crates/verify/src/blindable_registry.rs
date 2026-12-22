//! Blindable transaction-state registry events (`rip`, `bup`, `upd`) folded
//! against an issuer key event log this crate verified.
//!
//! A registry event carries no signature of its own: the issuer authorizes it
//! by sealing its `(registry, sn, SAID)` in a key event. Here that key event
//! is looked up in a [`VerifiedKel`], so an accepted registry state is bound
//! to a cryptographically verified issuer log rather than to a host assertion.

use alloc::boxed::Box;

use keri::BlindableRegistryState;
use keri_codec::Deserialize;
use keri_events::{BlindableTelEvent, Identifier, KeriEvent, Seal};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::kel::{VerifiedEvent, VerifiedKel};
use crate::stream_bounds::check_body_size;

fn parse_registry_event(
    policy: VerificationPolicy,
    registry_event: &[u8],
) -> Result<BlindableTelEvent<'static>, VerifyError> {
    check_body_size(policy, registry_event)?;
    BlindableTelEvent::deserialize(registry_event, policy.frame_limits().json)
        .map_err(|source| VerifyError::RegistryWire(Box::new(source)))
}

/// The first event of `issuer` that seals `event`'s `(registry, sn, SAID)`.
fn sealing_event<'k>(
    issuer: &'k VerifiedKel,
    event: &BlindableTelEvent<'_>,
) -> Option<&'k KeriEvent<'static>> {
    issuer
        .events()
        .iter()
        .map(VerifiedEvent::event)
        .find(|accepted| {
            accepted.anchors().iter().any(|seal| {
                matches!(
                    seal,
                    Seal::Event { i: Identifier::SelfAddressing(registry), s, d }
                        if registry == event.registry()
                            && s.value() == event.sn().value()
                            && d == event.said()
                )
            })
        })
}

pub(crate) fn incept(
    policy: VerificationPolicy,
    registry_event: &[u8],
    issuer: &VerifiedKel,
) -> Result<BlindableRegistryState, VerifyError> {
    issuer.require_witness_floor(policy)?;
    let event = parse_registry_event(policy, registry_event)?;
    BlindableRegistryState::incept(&event, sealing_event(issuer, &event))
        .map_err(|source| VerifyError::BlindableRegistry(Box::new(source)))
}

pub(crate) fn advance(
    policy: VerificationPolicy,
    registry: &BlindableRegistryState,
    registry_event: &[u8],
    issuer: &VerifiedKel,
) -> Result<BlindableRegistryState, VerifyError> {
    issuer.require_witness_floor(policy)?;
    let event = parse_registry_event(policy, registry_event)?;
    registry
        .ingest(&event, sealing_event(issuer, &event))
        .map_err(|source| VerifyError::BlindableRegistry(Box::new(source)))
}
