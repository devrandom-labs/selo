//! Blindable transaction-state registries (`rip`, `bup`, `upd`) folded against a
//! verified issuer key event log, and BLID reveal of a blinded head.
//!
//! The registry nonce, blinding salt, and ACDC SAID are the keripy vectors of
//! `keri-codec`'s `keripy_blindable_tel.json` (`regcept`, `Blinder.makeUUID`).

mod kel_fixtures;

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Noncer, Number};
use cesr::crypto::Salt;
use keri::{BlindableRegistryRejection, BlindableRegistryState, RegistryHeadState};
use keri_codec::error::{BlidError, CodecError, SaidError};
use keri_codec::{BlidCommitment, BlindingSalt, Serialize};
use keri_events::{
    BlidAttributeBlock, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate,
    Identifier, RegistryUpdateHeader, Said, Seal, StateUpdate, TransactionDisclosure,
    TransactionState,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier, VerifyError};

use kel_fixtures::{FixtureError, ed25519_key, inception, interaction, sign_frame, stream};

type TestOutcome = Result<(), FixtureError>;

const REGISTRY_NONCE: &str = "aHJlZ2lzdHJ5bm9uY2UwMDByZWdpc3RyeW5vbmNlMDAw";
const BLINDING_SALT: &str = "0ABibGluZHNhbHQwMDAwMDAx";
const ACDC: &str = "EGFf_NlB9g_yQ5rqHr_jTOJSZo3nMBVzpRRmo9g3Qj6A";
const PLACEHOLDER_SAID: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// `BLINDING_SALT` with its last raw bit flipped.
const OTHER_BLINDING_SALT: &str = "0ABibGluZHNhbHQwMDAwMDAw";

/// One issuer's key event log sealing a registry inception, a blinded update,
/// and a disclosed update, in that order.
struct IssuedRegistry {
    issuer: Identifier<'static>,
    issuer_frames: Vec<Vec<u8>>,
    rip: Vec<u8>,
    bup: Vec<u8>,
    upd: Vec<u8>,
    registry: Said<'static>,
    bup_said: Said<'static>,
    upd_said: Said<'static>,
    blinded: BlidAttributeBlock<'static>,
    signer_seed: u8,
    blinded_update_seal: Said<'static>,
}

impl IssuedRegistry {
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

    /// The issuer's log through the blinded update, then one interaction that
    /// seals `sealed` as this registry's event at sequence number 2.
    fn issuer_kel_sealing(&self, sealed: &Said<'static>) -> Result<VerifiedKel, FixtureError> {
        let ixn_3 = interaction(
            &self.issuer,
            &self.blinded_update_seal,
            3,
            vec![registry_seal(&self.registry, 2, sealed)],
        )?;
        let mut frames: Vec<&[u8]> = self
            .issuer_frames
            .iter()
            .take(3)
            .map(Vec::as_slice)
            .collect();
        let resealed = sign_frame(&ixn_3, &ed25519_key(self.signer_seed)?)?;
        frames.push(&resealed);
        Ok(verifier().verify_kel_stream(&stream(&frames))?)
    }
}

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn said(qb64: &str) -> Result<Said<'static>, FixtureError> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes().to_vec())?
            .narrow()?,
    ))
}

fn revoked() -> Result<TransactionDisclosure<'static>, FixtureError> {
    Ok(TransactionDisclosure {
        acdc: Some(said(ACDC)?),
        state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
    })
}

fn update_header(
    registry: &Said<'static>,
    sn: u128,
    prior: &Said<'static>,
) -> Result<RegistryUpdateHeader<'static>, FixtureError> {
    Ok(RegistryUpdateHeader {
        said: said(PLACEHOLDER_SAID)?,
        registry: registry.clone(),
        sn: Number::new(sn),
        prior: prior.clone(),
        datetime: Cow::Owned(format!("2026-10-01T00:00:0{sn}.000000+00:00")),
    })
}

fn registry_seal(registry: &Said<'static>, sn: u128, event: &Said<'static>) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(registry.clone()),
        s: Number::new(sn),
        d: event.clone(),
    }
}

fn issued_registry(seed: u8) -> Result<IssuedRegistry, FixtureError> {
    let current = ed25519_key(seed)?;
    let next = ed25519_key(seed.wrapping_add(1))?;
    let icp = inception(&current, &next)?;
    let issuer = icp.identifier().ok_or("inception has no identifier")?;

    let nonce: Noncer<'static> = MatterBuilder::new()
        .from_qualified_base64(REGISTRY_NONCE.as_bytes().to_vec())?
        .narrow()?;
    let rip = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        said(PLACEHOLDER_SAID)?,
        nonce,
        issuer.clone(),
        Cow::Borrowed("2026-10-01T00:00:00.000000+00:00"),
    ))
    .serialize()?;
    let registry = rip.said().clone();

    let blinded = BlindingSalt::new(&Salt::from_qb64(BLINDING_SALT)?).blind(
        Number::new(1),
        revoked()?,
        None,
    )?;
    let bup = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
        update_header(&registry, 1, &registry)?,
        blinded.blid(DigestCode::Blake3_256)?,
    )?)
    .serialize()?;
    let upd = BlindableTelEvent::Update(StateUpdate::new(
        update_header(&registry, 2, bup.said())?,
        revoked()?,
    )?)
    .serialize()?;

    let ixn_1 = interaction(
        &issuer,
        icp.said(),
        1,
        vec![registry_seal(&registry, 0, &registry)],
    )?;
    let ixn_2 = interaction(
        &issuer,
        ixn_1.said(),
        2,
        vec![registry_seal(&registry, 1, bup.said())],
    )?;
    let ixn_3 = interaction(
        &issuer,
        ixn_2.said(),
        3,
        vec![registry_seal(&registry, 2, upd.said())],
    )?;

    Ok(IssuedRegistry {
        issuer,
        issuer_frames: vec![
            sign_frame(&icp, &current)?,
            sign_frame(&ixn_1, &current)?,
            sign_frame(&ixn_2, &current)?,
            sign_frame(&ixn_3, &current)?,
        ],
        rip: rip.as_bytes().to_vec(),
        bup: bup.as_bytes().to_vec(),
        upd: upd.as_bytes().to_vec(),
        registry,
        bup_said: bup.said().clone(),
        upd_said: upd.said().clone(),
        blinded,
        signer_seed: seed,
        blinded_update_seal: ixn_2.said().clone(),
    })
}

fn rejection(
    outcome: Result<BlindableRegistryState, VerifyError>,
) -> Result<BlindableRegistryRejection, FixtureError> {
    match outcome {
        Err(VerifyError::BlindableRegistry(rejection)) => Ok(*rejection),
        other => Err(format!("expected a registry rejection, got {other:?}").into()),
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_folds_inception_blinded_update_and_disclosure_sealed_by_its_issuer() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel(4)?;

    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    assert_eq!(incepted.id(), &issued.registry);
    assert_eq!(incepted.issuer(), &issued.issuer);
    assert_eq!(incepted.sn().value(), 0);
    assert_eq!(incepted.latest(), &issued.registry);
    assert_eq!(incepted.head(), &RegistryHeadState::Incepted);

    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;
    assert_eq!(blinded.sn().value(), 1);
    assert_eq!(blinded.latest(), &issued.bup_said);
    assert_eq!(
        blinded.head(),
        &RegistryHeadState::Blinded {
            blid: issued.blinded.blid(DigestCode::Blake3_256)?,
        }
    );

    let disclosed = verifier().advance_blindable_registry(&blinded, &issued.upd, &kel)?;
    assert_eq!(disclosed.id(), &issued.registry);
    assert_eq!(disclosed.sn().value(), 2);
    assert_eq!(disclosed.latest(), &issued.upd_said);
    assert_eq!(disclosed.head(), &RegistryHeadState::Disclosed(revoked()?));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_event_not_yet_sealed_in_the_verified_issuer_kel_awaits_its_anchor() -> TestOutcome {
    let issued = issued_registry(0x10)?;

    let unsealed_inception =
        rejection(verifier().incept_blindable_registry(&issued.rip, &issued.issuer_kel(1)?))?;
    assert!(
        matches!(
            unsealed_inception,
            BlindableRegistryRejection::MissingAnchor
        ),
        "{unsealed_inception:?}"
    );

    let incepted = verifier().incept_blindable_registry(&issued.rip, &issued.issuer_kel(2)?)?;
    let unsealed_update = rejection(verifier().advance_blindable_registry(
        &incepted,
        &issued.bup,
        &issued.issuer_kel(2)?,
    ))?;
    assert!(
        matches!(unsealed_update, BlindableRegistryRejection::MissingAnchor),
        "{unsealed_update:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_event_sealed_only_by_another_controller_is_rejected() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let stranger_signer = ed25519_key(0x70)?;
    let stranger_icp = inception(&stranger_signer, &ed25519_key(0x71)?)?;
    let stranger = stranger_icp
        .identifier()
        .ok_or("inception has no identifier")?;
    let stranger_ixn = interaction(
        &stranger,
        stranger_icp.said(),
        1,
        vec![registry_seal(&issued.registry, 0, &issued.registry)],
    )?;
    let stranger_kel = verifier().verify_kel_stream(&stream(&[
        &sign_frame(&stranger_icp, &stranger_signer)?,
        &sign_frame(&stranger_ixn, &stranger_signer)?,
    ]))?;

    let outcome = rejection(verifier().incept_blindable_registry(&issued.rip, &stranger_kel))?;

    assert!(
        matches!(
            &outcome,
            BlindableRegistryRejection::AnchorIssuerMismatch { found } if *found == stranger
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_updates_must_arrive_once_and_in_order() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel(4)?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;

    let skipped = rejection(verifier().advance_blindable_registry(&incepted, &issued.upd, &kel))?;
    assert!(
        matches!(
            skipped,
            BlindableRegistryRejection::Gap { expected, found }
                if expected.value() == 1 && found.value() == 2
        ),
        "{skipped:?}"
    );

    let replayed = rejection(verifier().advance_blindable_registry(&blinded, &issued.bup, &kel))?;
    assert!(
        matches!(
            replayed,
            BlindableRegistryRejection::Stale { head, found }
                if head.value() == 1 && found.value() == 1
        ),
        "{replayed:?}"
    );

    let reincepted = rejection(verifier().advance_blindable_registry(&blinded, &issued.rip, &kel))?;
    assert!(
        matches!(reincepted, BlindableRegistryRejection::DuplicateInception),
        "{reincepted:?}"
    );

    let update_first = rejection(verifier().incept_blindable_registry(&issued.bup, &kel))?;
    assert!(
        matches!(update_first, BlindableRegistryRejection::NotInception),
        "{update_first:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn update_of_another_registry_is_rejected() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let other = issued_registry(0x40)?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &issued.issuer_kel(4)?)?;

    let outcome = rejection(verifier().advance_blindable_registry(
        &incepted,
        &other.bup,
        &other.issuer_kel(4)?,
    ))?;

    assert!(
        matches!(
            &outcome,
            BlindableRegistryRejection::WrongRegistry { expected, found }
                if *expected == issued.registry && *found == other.registry
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn blinded_head_reveals_only_through_the_block_it_commits_to() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel(4)?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;

    assert_eq!(blinded.reveal(&issued.blinded)?, &revoked()?);

    let mut other_state = issued.blinded.clone();
    other_state.disclosure.state = Some(TransactionState::new(Cow::Borrowed("issued"))?);
    let wrong_state = blinded.reveal(&other_state);
    assert!(
        matches!(
            wrong_state,
            Err(BlindableRegistryRejection::Blid(BlidError::Mismatch { .. }))
        ),
        "{wrong_state:?}"
    );

    let mut other_credential = issued.blinded.clone();
    other_credential.disclosure.acdc = Some(issued.registry.clone());
    let wrong_credential = blinded.reveal(&other_credential);
    assert!(
        matches!(
            wrong_credential,
            Err(BlindableRegistryRejection::Blid(BlidError::Mismatch { .. }))
        ),
        "{wrong_credential:?}"
    );

    let unblinded = incepted.reveal(&issued.blinded);
    assert!(
        matches!(unblinded, Err(BlindableRegistryRejection::NotBlinded)),
        "{unblinded:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn tampered_or_oversized_registry_body_is_refused_before_folding() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel(4)?;
    let tampered = String::from_utf8(issued.rip.clone())?.replacen("00:00:00", "00:00:09", 1);

    let said_mismatch = verifier().incept_blindable_registry(tampered.as_bytes(), &kel);
    assert!(
        matches!(
            &said_mismatch,
            Err(VerifyError::RegistryWire(source))
                if matches!(
                    &**source,
                    CodecError::Said(SaidError::SaidMismatch { expected, computed })
                        if *expected == issued.registry.to_qb64() && computed != expected
                )
        ),
        "{said_mismatch:?}"
    );

    let empty = verifier().incept_blindable_registry(&[], &kel);
    assert!(matches!(empty, Err(VerifyError::FrameSize)), "{empty:?}");

    let mut tight = VerificationPolicy::standard().frame_limits();
    tight.work.max_body_bytes = u32::try_from(issued.rip.len())? - 1;
    let oversized = Verifier::new(VerificationPolicy::standard().with_frame_limits(tight))
        .incept_blindable_registry(&issued.rip, &kel);
    assert!(
        matches!(oversized, Err(VerifyError::FrameSize)),
        "{oversized:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn registry_under_an_issuer_log_below_the_witness_floor_is_refused() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let unwitnessed = issued.issuer_kel(4)?;
    assert_eq!(unwitnessed.min_verified_toad(), 0);
    let one_witness = Verifier::new(VerificationPolicy::standard().min_witnesses(1));

    let inception = one_witness.incept_blindable_registry(&issued.rip, &unwitnessed);
    assert!(
        matches!(inception, Err(VerifyError::InsufficientWitnessPolicy)),
        "{inception:?}"
    );

    let incepted = verifier().incept_blindable_registry(&issued.rip, &unwitnessed)?;
    let update = one_witness.advance_blindable_registry(&incepted, &issued.bup, &unwitnessed);
    assert!(
        matches!(update, Err(VerifyError::InsufficientWitnessPolicy)),
        "{update:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn update_that_does_not_chain_to_the_registry_head_is_rejected() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let unchained = BlindableTelEvent::Update(StateUpdate::new(
        update_header(&issued.registry, 2, &issued.registry)?,
        revoked()?,
    )?)
    .serialize()?;
    let kel = issued.issuer_kel_sealing(unchained.said())?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;

    let outcome =
        rejection(verifier().advance_blindable_registry(&blinded, unchained.as_bytes(), &kel))?;

    assert!(
        matches!(
            &outcome,
            BlindableRegistryRejection::PriorMismatch { expected, found }
                if *expected == issued.bup_said && *found == issued.registry
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn issuer_seal_naming_another_event_at_the_same_coordinate_does_not_anchor_the_update()
-> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel_sealing(&said(ACDC)?)?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;

    let outcome = rejection(verifier().advance_blindable_registry(&blinded, &issued.upd, &kel))?;

    assert!(
        matches!(outcome, BlindableRegistryRejection::MissingAnchor),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn blinded_head_does_not_reveal_under_another_salt_or_sequence_number() -> TestOutcome {
    let issued = issued_registry(0x10)?;
    let kel = issued.issuer_kel(4)?;
    let incepted = verifier().incept_blindable_registry(&issued.rip, &kel)?;
    let blinded = verifier().advance_blindable_registry(&incepted, &issued.bup, &kel)?;
    let committed = issued.blinded.blid(DigestCode::Blake3_256)?.to_qb64();
    let salt_matter = Salt::from_qb64(BLINDING_SALT)?;
    let other_salt_matter = Salt::from_qb64(OTHER_BLINDING_SALT)?;
    let salt = BlindingSalt::new(&salt_matter);
    let other_salt = BlindingSalt::new(&other_salt_matter);

    assert_eq!(
        salt.blind(Number::new(1), revoked()?, None)?,
        issued.blinded
    );
    for block in [
        other_salt.blind(Number::new(1), revoked()?, None)?,
        salt.blind(Number::new(2), revoked()?, None)?,
    ] {
        let recomputed = block.blid(DigestCode::Blake3_256)?.to_qb64();
        let outcome = blinded.reveal(&block);
        assert!(
            matches!(
                &outcome,
                Err(BlindableRegistryRejection::Blid(BlidError::Mismatch { claimed, computed }))
                    if *claimed == committed && *computed == recomputed && recomputed != committed
            ),
            "{outcome:?}"
        );
    }
    Ok(())
}
