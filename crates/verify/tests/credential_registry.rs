//! Transaction event log registries (`vcp`, `iss`, `rev`) folded against a verified
//! issuer key event log.
//!
//! A registry event is authorized by the issuer key event its `-G` source couple names:
//! that event must exist in the verified log and carry, as its sole seal, the registry
//! event's `(identifier, sn, SAID)`.

mod kel_fixtures;

use std::borrow::Cow;

use bytes::BytesMut;
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, NumberCode};
use cesr::core::primitives::{Noncer, Number};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::version::{CesrEncode, V1};
use keri::{
    CredentialState, CredentialStatus, RegistryRejection, RegistryState, RegistryStructuralError,
};
use keri_codec::{IssueBuilder, RegistryInceptionBuilder, RevokeBuilder, SerializedEvent};
use keri_events::{ConfigTrait, Identifier, Said, Seal};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier, VerifyError};

use kel_fixtures::{FixtureError, ed25519_key, inception, interaction, sign_frame, stream};

type TestOutcome = Result<(), FixtureError>;

const ISSUED_AT: &str = "2026-10-01T00:00:00.000000+00:00";
const REVOKED_AT: &str = "2026-10-02T00:00:00.000000+00:00";

/// One issuer's key event log sealing a backerless registry inception at `sn` 1, a
/// credential issuance at `sn` 2, and its revocation at `sn` 3.
struct IssuedCredential {
    issuer: Identifier<'static>,
    issuer_frames: Vec<Vec<u8>>,
    anchor_saids: Vec<Said<'static>>,
    vcp: SerializedEvent,
    iss: SerializedEvent,
    rev: SerializedEvent,
    credential: Said<'static>,
}

impl IssuedCredential {
    /// The issuer's log through its first `frames` frames, verified.
    fn issuer_kel(&self, frames: usize) -> Result<VerifiedKel, FixtureError> {
        let wire = stream(
            &self
                .issuer_frames
                .iter()
                .take(frames)
                .map(Vec::as_slice)
                .collect::<Vec<_>>(),
        );
        Ok(verifier().verify_kel_stream(&wire)?)
    }

    /// SAID of the issuer key event at `sn`.
    fn anchor_said(&self, sn: u16) -> Result<&Said<'static>, FixtureError> {
        self.anchor_saids
            .get(usize::from(sn))
            .ok_or_else(|| "no issuer event at that sn".into())
    }

    /// `event` framed with the source couple naming the issuer key event at `sn`.
    fn sourced(&self, event: &SerializedEvent, sn: u16) -> Result<Vec<u8>, FixtureError> {
        source_frame(event, sn, self.anchor_said(sn)?)
    }

    fn registry(&self) -> &Said<'static> {
        self.vcp.said()
    }
}

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

/// One bare `-G` source couple group `(anchor_sn, anchor_said)`.
fn source_couple(anchor_sn: u16, anchor_said: &Said<'_>) -> Result<Vec<u8>, FixtureError> {
    let seqner = MatterBuilder::new()
        .with_code(NumberCode::Short)
        .with_raw(anchor_sn.to_be_bytes().to_vec())?
        .build()?;
    let mut couple = CounterCodeV1::SealSourceCouples.encode_count_auto(1)?;
    couple.extend_from_slice(&seqner.to_qb64b());
    couple.extend_from_slice(&anchor_said.to_qb64b());
    Ok(couple)
}

/// `event` followed by one attachment group wrapping `attachments`.
fn attachment_frame(event: &SerializedEvent, attachments: &[u8]) -> Result<Vec<u8>, FixtureError> {
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = event.as_bytes().to_vec();
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(attachments);
    Ok(wire)
}

/// `event` followed by an attachment group holding its source couple.
fn source_frame(
    event: &SerializedEvent,
    anchor_sn: u16,
    anchor_said: &Said<'_>,
) -> Result<Vec<u8>, FixtureError> {
    attachment_frame(event, &source_couple(anchor_sn, anchor_said)?)
}

/// The sole seal an issuer key event carries to authorize one registry event.
fn registry_seal(identifier: &Said<'static>, sn: u128, event: &SerializedEvent) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(identifier.clone()),
        s: Number::new(sn),
        d: event.said().clone(),
    }
}

fn registry_inception(
    issuer: &Identifier<'static>,
    nonce_byte: u8,
) -> Result<SerializedEvent, FixtureError> {
    let nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(Cow::<[u8]>::Owned(vec![nonce_byte; 16]))?
        .build()?;
    Ok(RegistryInceptionBuilder::new(issuer.clone(), nonce)
        .config(vec![ConfigTrait::NoBackers])
        .build()?)
}

fn issued_credential(seed: u8) -> Result<IssuedCredential, FixtureError> {
    let current = ed25519_key(seed)?;
    let next = ed25519_key(seed.wrapping_add(1))?;
    let icp = inception(&current, &next)?;
    let issuer = icp.identifier().ok_or("inception has no identifier")?;

    let credential = Said::from_matter(digest(DigestCode::Blake3_256, &[b'a', b'c', seed])?);
    let vcp = registry_inception(&issuer, seed)?;
    let registry = vcp.said().clone();
    let iss = IssueBuilder::new(credential.clone(), registry.clone(), ISSUED_AT).build()?;
    let rev = RevokeBuilder::new(
        credential.clone(),
        registry.clone(),
        iss.said().clone(),
        REVOKED_AT,
    )
    .build()?;

    let ixn_1 = interaction(
        &issuer,
        icp.said(),
        1,
        vec![registry_seal(&registry, 0, &vcp)],
    )?;
    let ixn_2 = interaction(
        &issuer,
        ixn_1.said(),
        2,
        vec![registry_seal(&credential, 0, &iss)],
    )?;
    let ixn_3 = interaction(
        &issuer,
        ixn_2.said(),
        3,
        vec![registry_seal(&credential, 1, &rev)],
    )?;

    Ok(IssuedCredential {
        issuer,
        issuer_frames: vec![
            sign_frame(&icp, &current)?,
            sign_frame(&ixn_1, &current)?,
            sign_frame(&ixn_2, &current)?,
            sign_frame(&ixn_3, &current)?,
        ],
        anchor_saids: vec![
            icp.said().clone(),
            ixn_1.said().clone(),
            ixn_2.said().clone(),
            ixn_3.said().clone(),
        ],
        vcp,
        iss,
        rev,
        credential,
    })
}

fn rejection<T: core::fmt::Debug>(
    outcome: Result<T, VerifyError>,
) -> Result<RegistryRejection, FixtureError> {
    match outcome {
        Err(VerifyError::CredentialRegistry(rejection)) => Ok(*rejection),
        other => Err(format!("expected a registry rejection, got {other:?}").into()),
    }
}

/// The registry and issued credential state of `issued`, folded against its full log.
fn accepted(
    issued: &IssuedCredential,
    kel: &VerifiedKel,
) -> Result<(RegistryState, CredentialState), FixtureError> {
    let registry = verifier().incept_credential_registry(&issued.sourced(&issued.vcp, 1)?, kel)?;
    let credential =
        verifier().issue_credential(&registry, &issued.sourced(&issued.iss, 2)?, kel)?;
    Ok((registry, credential))
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_inception_sealed_by_its_issuer_seeds_a_backerless_registry() -> TestOutcome {
    let issued = issued_credential(0x30)?;
    let kel = issued.issuer_kel(4)?;

    let registry = verifier().incept_credential_registry(&issued.sourced(&issued.vcp, 1)?, &kel)?;
    assert_eq!(registry.id(), issued.registry());
    assert_eq!(registry.issuer(), &issued.issuer);
    assert_eq!(registry.sn().value(), 0);
    assert_eq!(registry.latest(), issued.registry());
    assert_eq!(registry.config(), [ConfigTrait::NoBackers].as_slice());
    assert_eq!(registry.backers(), [].as_slice());
    Ok(())
}

#[test]
fn issuance_and_revocation_sealed_by_the_issuer_advance_the_credential() -> TestOutcome {
    let issued = issued_credential(0x31)?;
    let kel = issued.issuer_kel(4)?;
    let (registry, credential) = accepted(&issued, &kel)?;
    assert_eq!(credential.registry(), issued.registry());
    assert_eq!(credential.credential(), &issued.credential);
    assert_eq!(credential.sn().value(), 0);
    assert_eq!(credential.head(), issued.iss.said());
    assert_eq!(credential.status(), CredentialStatus::Issued);

    let revoked = verifier().revoke_credential(
        &registry,
        &credential,
        &issued.sourced(&issued.rev, 3)?,
        &kel,
    )?;
    assert_eq!(revoked.credential(), &issued.credential);
    assert_eq!(revoked.sn().value(), 1);
    assert_eq!(revoked.head(), issued.rev.said());
    assert_eq!(revoked.status(), CredentialStatus::Revoked);
    assert_eq!(credential.status(), CredentialStatus::Issued);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_inception_waits_until_the_issuer_log_reaches_its_source_coordinate() -> TestOutcome {
    let issued = issued_credential(0x32)?;
    let inception_only = issued.issuer_kel(1)?;

    let outcome =
        verifier().incept_credential_registry(&issued.sourced(&issued.vcp, 1)?, &inception_only);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::MissingAnchor
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_inception_without_a_source_couple_has_no_anchor() -> TestOutcome {
    let issued = issued_credential(0x34)?;
    let kel = issued.issuer_kel(4)?;

    let outcome = verifier().incept_credential_registry(issued.vcp.as_bytes(), &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::MissingAnchor
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn source_couple_naming_an_event_that_seals_something_else_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x36)?;
    let kel = issued.issuer_kel(4)?;

    let outcome = verifier().incept_credential_registry(&issued.sourced(&issued.vcp, 2)?, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentAnchor
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn source_couple_whose_said_differs_from_the_verified_event_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x38)?;
    let kel = issued.issuer_kel(4)?;
    let forged = source_frame(&issued.vcp, 1, issued.anchor_said(2)?)?;

    let outcome = verifier().incept_credential_registry(&forged, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentAnchor
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_inception_under_another_identifiers_log_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x3a)?;
    let stranger = issued_credential(0x50)?;
    let stranger_kel = stranger.issuer_kel(4)?;

    let outcome =
        verifier().incept_credential_registry(&issued.sourced(&issued.vcp, 1)?, &stranger_kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentIssuer
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn issuance_into_another_registry_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x3c)?;
    let kel = issued.issuer_kel(4)?;
    let (registry, _) = accepted(&issued, &kel)?;
    let elsewhere = registry_inception(&issued.issuer, 0xee)?;
    let misrouted = IssueBuilder::new(
        issued.credential.clone(),
        elsewhere.said().clone(),
        ISSUED_AT,
    )
    .build()?;

    let outcome = verifier().issue_credential(&registry, &issued.sourced(&misrouted, 2)?, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentRegistry
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn issuance_the_issuer_never_sealed_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x3e)?;
    let kel = issued.issuer_kel(4)?;
    let (registry, _) = accepted(&issued, &kel)?;
    let unsealed = IssueBuilder::new(
        Said::from_matter(digest(DigestCode::Blake3_256, b"never sealed")?),
        issued.registry().clone(),
        ISSUED_AT,
    )
    .build()?;

    let outcome = verifier().issue_credential(&registry, &issued.sourced(&unsealed, 2)?, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentAnchor
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn revocation_replayed_onto_a_revoked_credential_is_out_of_order() -> TestOutcome {
    let issued = issued_credential(0x40)?;
    let kel = issued.issuer_kel(4)?;
    let (registry, credential) = accepted(&issued, &kel)?;
    let revocation = issued.sourced(&issued.rev, 3)?;
    let revoked = verifier().revoke_credential(&registry, &credential, &revocation, &kel)?;

    let outcome = verifier().revoke_credential(&registry, &revoked, &revocation, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::OutOfOrder {
            expected: 2,
            actual: 1
        }
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn revocation_of_another_credential_is_rejected() -> TestOutcome {
    let issued = issued_credential(0x42)?;
    let other = issued_credential(0x60)?;
    let kel = issued.issuer_kel(4)?;
    let other_kel = other.issuer_kel(4)?;
    let (registry, _) = accepted(&issued, &kel)?;
    let (_, other_credential) = accepted(&other, &other_kel)?;

    let outcome = verifier().revoke_credential(
        &registry,
        &other_credential,
        &issued.sourced(&issued.rev, 3)?,
        &kel,
    );
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::InconsistentRegistry
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn issuance_event_is_not_a_registry_inception() -> TestOutcome {
    let issued = issued_credential(0x44)?;
    let kel = issued.issuer_kel(4)?;

    let outcome = verifier().incept_credential_registry(&issued.sourced(&issued.iss, 2)?, &kel);
    assert!(matches!(
        rejection(outcome)?,
        RegistryRejection::Structural(RegistryStructuralError::NotRegistryInception)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn bytes_after_the_registry_frame_are_rejected() -> TestOutcome {
    let issued = issued_credential(0x46)?;
    let kel = issued.issuer_kel(4)?;
    let mut trailing = issued.sourced(&issued.vcp, 1)?;
    trailing.extend_from_slice(issued.iss.as_bytes());

    let outcome = verifier().incept_credential_registry(&trailing, &kel);
    assert!(matches!(outcome, Err(VerifyError::TrailingBytes)));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn empty_registry_frame_is_rejected_before_parsing() -> TestOutcome {
    let issued = issued_credential(0x48)?;
    let kel = issued.issuer_kel(4)?;

    let outcome = verifier().incept_credential_registry(b"", &kel);
    assert!(matches!(outcome, Err(VerifyError::FrameSize)));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn attached_signatures_are_charged_against_the_verification_budget() -> TestOutcome {
    let issued = issued_credential(0x4a)?;
    let kel = issued.issuer_kel(4)?;
    let first = ed25519_key(0x4a)?;
    let second = ed25519_key(0x4b)?;
    let body = issued.vcp.as_bytes();
    let sigs = ControllerIdxSigs::from_indexed_signatures(&[
        first.signing.sign_indexed(body, 0, IndexMode::Both)?,
        second.signing.sign_indexed(body, 1, IndexMode::Both)?,
    ])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&sigs, &mut attachments)?;
    attachments.extend_from_slice(&source_couple(1, issued.anchor_said(1)?)?);
    let signed = attachment_frame(&issued.vcp, &attachments)?;

    let one_signature =
        Verifier::new(VerificationPolicy::standard().max_signature_verifications(1));
    let over_budget = one_signature.incept_credential_registry(&signed, &kel);
    assert!(
        matches!(
            over_budget,
            Err(VerifyError::SignatureVerificationLimitExceeded { limit: 1 })
        ),
        "{over_budget:?}"
    );

    let two_signatures =
        Verifier::new(VerificationPolicy::standard().max_signature_verifications(2));
    let registry = two_signatures.incept_credential_registry(&signed, &kel)?;
    assert_eq!(registry.id(), issued.registry());
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_under_an_issuer_log_below_the_witness_floor_is_refused() -> TestOutcome {
    let issued = issued_credential(0x4c)?;
    let unwitnessed = issued.issuer_kel(4)?;
    assert_eq!(unwitnessed.min_verified_toad(), 0);
    let (registry, credential) = accepted(&issued, &unwitnessed)?;
    let one_witness = Verifier::new(VerificationPolicy::standard().min_witnesses(1));

    let inception =
        one_witness.incept_credential_registry(&issued.sourced(&issued.vcp, 1)?, &unwitnessed);
    assert!(
        matches!(inception, Err(VerifyError::InsufficientWitnessPolicy)),
        "{inception:?}"
    );

    let issuance =
        one_witness.issue_credential(&registry, &issued.sourced(&issued.iss, 2)?, &unwitnessed);
    assert!(
        matches!(issuance, Err(VerifyError::InsufficientWitnessPolicy)),
        "{issuance:?}"
    );

    let revocation = one_witness.revoke_credential(
        &registry,
        &credential,
        &issued.sourced(&issued.rev, 3)?,
        &unwitnessed,
    );
    assert!(
        matches!(revocation, Err(VerifyError::InsufficientWitnessPolicy)),
        "{revocation:?}"
    );
    Ok(())
}
