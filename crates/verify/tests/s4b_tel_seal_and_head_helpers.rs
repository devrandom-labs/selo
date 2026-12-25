//! Direct `selo-verify` package tests for `opens_blindable_tel_frame`,
//! `VerifiedKel::latest_sealed_after`, and `VerifiedKel::replacement_seal_at_or_after`.

mod kel_fixtures;

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::{Noncer, Number};
use cesr::crypto::{Salt, digest};
use keri_codec::{
    AcdcBuilder, BlidCommitment, BlindingSalt, IssueBuilder, RegistryInceptionBuilder, Serialize,
};
use keri_events::{
    BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate, ConfigTrait, Identifier,
    RegistryUpdateHeader, Said, Seal, StateUpdate, TransactionDisclosure, TransactionState,
};
use selo_verify::{
    EventCoordinate, GLEIF_QVI_SCHEMA_SAID, VerificationPolicy, VerifiedKel, Verifier,
    opens_blindable_tel_frame,
};

use kel_fixtures::{
    FixtureError, ed25519_key, inception, interaction, rotation, sign_frame, stream,
};

type TestOutcome = Result<(), FixtureError>;

const REGISTRY_NONCE: &str = "aHJlZ2lzdHJ5bm9uY2UwMDByZWdpc3RyeW5vbmNlMDAw";
const BLINDING_SALT: &str = "0ABibGluZHNhbHQwMDAwMDAx";
const PLACEHOLDER_SAID: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SAMPLE_DT: &str = "2026-10-01T00:00:00.000000+00:00";

fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn parse_said(qb64: &str) -> Result<Said<'static>, FixtureError> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes().to_vec())?
            .narrow()?,
    ))
}

fn sample_said(seed_byte: u8) -> Result<Said<'static>, FixtureError> {
    Ok(Said::from_matter(digest(
        DigestCode::Blake3_256,
        &[b's', b'4', b'b', seed_byte],
    )?))
}

fn coord(aid: &Identifier<'static>, sn: u128, said: &Said<'static>) -> EventCoordinate {
    EventCoordinate::from_seal(aid, Number::new(sn), said)
}

fn seal(aid: &Identifier<'static>, sn: u128, said: &Said<'static>) -> Seal<'static> {
    Seal::Event {
        i: aid.clone(),
        s: Number::new(sn),
        d: said.clone(),
    }
}

/// Four distinct self-addressing target identifiers ordered strictly by `EventCoordinate::Ord`.
struct OrderedTargetAids {
    small: Identifier<'static>,
    mid: Identifier<'static>,
    unsealed: Identifier<'static>,
    large: Identifier<'static>,
}

fn ordered_target_aids() -> Result<OrderedTargetAids, FixtureError> {
    let placeholder = parse_said(PLACEHOLDER_SAID)?;
    let mut coords = [0x11_u8, 0x22, 0x33, 0x44]
        .into_iter()
        .map(|tag| {
            let aid = Identifier::SelfAddressing(sample_said(tag)?);
            Ok(coord(&aid, 0, &placeholder))
        })
        .collect::<Result<Vec<_>, FixtureError>>()?;
    coords.sort();
    let [c0, c1, c2, c3]: [EventCoordinate; 4] = coords
        .try_into()
        .map_err(|_unmatched| "expected four sorted target coordinates")?;
    Ok(OrderedTargetAids {
        small: c0.aid().clone(),
        mid: c1.aid().clone(),
        unsealed: c2.aid().clone(),
        large: c3.aid().clone(),
    })
}

/// Five distinct event SAIDs ordered strictly by `EventCoordinate::Ord`.
struct OrderedSaids {
    s0: Said<'static>,
    lower: Said<'static>,
    higher: Said<'static>,
    s3: Said<'static>,
    large: Said<'static>,
}

fn ordered_saids(aid: &Identifier<'static>) -> Result<OrderedSaids, FixtureError> {
    let mut coords = [0x61_u8, 0x62, 0x63, 0x64, 0x65]
        .into_iter()
        .map(|tag| Ok(coord(aid, 0, &sample_said(tag)?)))
        .collect::<Result<Vec<_>, FixtureError>>()?;
    coords.sort();
    let [c0, c1, c2, c3, c4]: [EventCoordinate; 5] = coords
        .try_into()
        .map_err(|_unmatched| "expected five sorted SAID coordinates")?;
    Ok(OrderedSaids {
        s0: c0.said().clone(),
        lower: c1.said().clone(),
        higher: c2.said().clone(),
        s3: c3.said().clone(),
        large: c4.said().clone(),
    })
}

fn kel_with_single_ixn_seals(
    seed: u8,
    seals: Vec<Seal<'static>>,
) -> Result<VerifiedKel, FixtureError> {
    let k0 = ed25519_key(seed)?;
    let k1 = ed25519_key(seed.wrapping_add(1))?;
    let icp = inception(&k0, &k1)?;
    let prefix = icp.identifier().ok_or("inception missing identifier")?;
    let ixn = interaction(&prefix, icp.said(), 1, seals)?;
    let f0 = sign_frame(&icp, &k0)?;
    let f1 = sign_frame(&ixn, &k0)?;
    Ok(verifier().verify_kel_stream(&stream(&[&f0, &f1]))?)
}

#[test]
#[cfg_attr(
    miri,
    ignore = "heavy Ed25519 + BlindingSalt crypto verified under native nextest"
)]
fn opens_blindable_tel_frame_discriminates_acdc20_events_from_v1_tel_kel_and_acdc10() -> TestOutcome
{
    let k0 = ed25519_key(0x10)?;
    let k1 = ed25519_key(0x11)?;
    let icp = inception(&k0, &k1)?;
    let issuer = icp.identifier().ok_or("inception missing identifier")?;
    let signed_icp = sign_frame(&icp, &k0)?;

    let blind_nonce: Noncer<'static> = MatterBuilder::new()
        .from_qualified_base64(REGISTRY_NONCE.as_bytes().to_vec())?
        .narrow()?;
    let rip = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        parse_said(PLACEHOLDER_SAID)?,
        blind_nonce,
        issuer.clone(),
        Cow::Borrowed(SAMPLE_DT),
    ))
    .serialize()?;

    let disclosure = TransactionDisclosure {
        acdc: Some(sample_said(0x90)?),
        state: Some(TransactionState::new(Cow::Borrowed("revoked"))?),
    };
    let blinded = BlindingSalt::new(&Salt::from_qb64(BLINDING_SALT)?).blind(
        Number::new(1),
        disclosure.clone(),
        None,
    )?;
    let bup = BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(
        RegistryUpdateHeader {
            said: parse_said(PLACEHOLDER_SAID)?,
            registry: rip.said().clone(),
            sn: Number::new(1),
            prior: rip.said().clone(),
            datetime: Cow::Borrowed("2026-10-01T00:00:01.000000+00:00"),
        },
        blinded.blid(DigestCode::Blake3_256)?,
    )?)
    .serialize()?;
    let upd = BlindableTelEvent::Update(StateUpdate::new(
        RegistryUpdateHeader {
            said: parse_said(PLACEHOLDER_SAID)?,
            registry: rip.said().clone(),
            sn: Number::new(2),
            prior: bup.said().clone(),
            datetime: Cow::Borrowed("2026-10-01T00:00:02.000000+00:00"),
        },
        disclosure,
    )?)
    .serialize()?;

    assert!(opens_blindable_tel_frame(rip.as_bytes()));
    assert!(opens_blindable_tel_frame(bup.as_bytes()));
    assert!(opens_blindable_tel_frame(upd.as_bytes()));

    let v1_nonce: Noncer<'static> = MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(Cow::<[u8]>::Owned(vec![0x42; 16]))?
        .build()?;
    let vcp = RegistryInceptionBuilder::new(issuer.clone(), v1_nonce)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let iss = IssueBuilder::new(sample_said(0x91)?, vcp.said().clone(), SAMPLE_DT).build()?;
    let acdc_v1 = AcdcBuilder::with_schema_said(issuer, parse_said(GLEIF_QVI_SCHEMA_SAID)?)
        .untargeted_attributes(r#"{"dt":"2026-10-01T00:00:00.000000+00:00"}"#)?
        .build()?;

    assert!(!opens_blindable_tel_frame(vcp.as_bytes()));
    assert!(!opens_blindable_tel_frame(iss.as_bytes()));
    assert!(!opens_blindable_tel_frame(&signed_icp));
    assert!(!opens_blindable_tel_frame(acdc_v1.as_bytes()));
    assert!(!opens_blindable_tel_frame(b""));
    Ok(())
}

#[test]
#[cfg_attr(
    miri,
    ignore = "heavy Ed25519 + BlindingSalt crypto verified under native nextest"
)]
fn latest_sealed_after_returns_highest_later_sn_for_matching_aid_only() -> TestOutcome {
    let aids = ordered_target_aids()?;
    let saids = ordered_saids(&aids.mid)?;

    let kel = kel_with_single_ixn_seals(
        0x20,
        vec![
            seal(&aids.small, 9, &saids.large),
            seal(&aids.mid, 0, &saids.s0),
            seal(&aids.mid, 1, &saids.lower),
            seal(&aids.mid, 3, &saids.s3),
            seal(&aids.large, 9, &saids.large),
        ],
    )?;

    let expected_sn3 = coord(&aids.mid, 3, &saids.s3);
    assert_eq!(
        kel.latest_sealed_after(&coord(&aids.mid, 0, &saids.s0)),
        Some(&expected_sn3)
    );
    assert_eq!(
        kel.latest_sealed_after(&coord(&aids.mid, 1, &saids.lower)),
        Some(&expected_sn3)
    );
    assert_eq!(kel.latest_sealed_after(&expected_sn3), None);
    assert_eq!(
        kel.latest_sealed_after(&coord(&aids.unsealed, 0, &saids.s0)),
        None
    );

    // Same-`sn` seal with a higher lexical SAID is NOT a higher sequence number (`sn > head.sn`).
    let same_sn_kel = kel_with_single_ixn_seals(
        0x24,
        vec![
            seal(&aids.mid, 3, &saids.lower),
            seal(&aids.mid, 3, &saids.higher),
            seal(&aids.large, 9, &saids.large),
        ],
    )?;
    assert_eq!(
        same_sn_kel.latest_sealed_after(&coord(&aids.mid, 3, &saids.lower)),
        None
    );

    // `u128::MAX` ceiling path (`said_higher > said_lower` at `sn == u128::MAX`).
    let max_sn_kel = kel_with_single_ixn_seals(
        0x28,
        vec![
            seal(&aids.mid, 1, &saids.lower),
            seal(&aids.mid, u128::MAX, &saids.higher),
            seal(&aids.large, 9, &saids.large),
        ],
    )?;
    let expected_max = coord(&aids.mid, u128::MAX, &saids.higher);
    assert_eq!(
        max_sn_kel.latest_sealed_after(&coord(&aids.mid, 1, &saids.lower)),
        Some(&expected_max)
    );
    Ok(())
}

#[test]
#[cfg_attr(
    miri,
    ignore = "heavy Ed25519 + BlindingSalt crypto verified under native nextest"
)]
fn latest_sealed_after_and_replacement_seal_ignore_superseded_kel_events() -> TestOutcome {
    let aids = ordered_target_aids()?;
    let saids = ordered_saids(&aids.mid)?;

    let k0 = ed25519_key(0x30)?;
    let k1 = ed25519_key(0x31)?;
    let k2 = ed25519_key(0x32)?;
    let icp = inception(&k0, &k1)?;
    let prefix = icp.identifier().ok_or("inception missing identifier")?;

    let ixn_1 = interaction(
        &prefix,
        icp.said(),
        1,
        vec![
            seal(&aids.mid, 0, &saids.s0),
            seal(&aids.mid, 1, &saids.lower),
        ],
    )?;
    let ixn_2 = interaction(
        &prefix,
        ixn_1.said(),
        2,
        vec![
            seal(&aids.mid, 1, &saids.higher),
            seal(&aids.mid, 3, &saids.s3),
        ],
    )?;
    let recovery_rot_2 = rotation(&prefix, ixn_1.said(), 2, &k1, &k2)?;

    let f_icp = sign_frame(&icp, &k0)?;
    let f_ixn_1 = sign_frame(&ixn_1, &k0)?;
    let f_ixn_2 = sign_frame(&ixn_2, &k0)?;
    let f_rot_2 = sign_frame(&recovery_rot_2, &k1)?;

    let pre_recovery = verifier().verify_kel_stream(&stream(&[&f_icp, &f_ixn_1, &f_ixn_2]))?;
    assert_eq!(
        pre_recovery.latest_sealed_after(&coord(&aids.mid, 0, &saids.s0)),
        Some(&coord(&aids.mid, 3, &saids.s3))
    );

    let recovered =
        verifier().verify_kel_stream(&stream(&[&f_icp, &f_ixn_1, &f_ixn_2, &f_rot_2]))?;
    let surviving_sn1 = coord(&aids.mid, 1, &saids.lower);
    assert_eq!(
        recovered.latest_sealed_after(&coord(&aids.mid, 0, &saids.s0)),
        Some(&surviving_sn1)
    );
    assert_eq!(recovered.latest_sealed_after(&surviving_sn1), None);
    assert_eq!(recovered.replacement_seal_at_or_after(&surviving_sn1), None);
    Ok(())
}

#[test]
#[cfg_attr(
    miri,
    ignore = "heavy Ed25519 + BlindingSalt crypto verified under native nextest"
)]
fn replacement_seal_at_or_after_handles_standing_same_sn_both_directions_and_neighbor_aids()
-> TestOutcome {
    let aids = ordered_target_aids()?;
    let saids = ordered_saids(&aids.mid)?;

    // 1. Standing seal `(aid_mid, 1, lower)` with `(aid_mid, 0, s0)` below and `(aid_large, 5)` above.
    let standing_kel = kel_with_single_ixn_seals(
        0x40,
        vec![
            seal(&aids.small, 1, &saids.s0),
            seal(&aids.mid, 0, &saids.s0),
            seal(&aids.mid, 1, &saids.lower),
            seal(&aids.large, 5, &saids.large),
        ],
    )?;
    let mid_sn1_lower = coord(&aids.mid, 1, &saids.lower);
    assert_eq!(
        standing_kel.replacement_seal_at_or_after(&mid_sn1_lower),
        None
    );
    assert_eq!(
        standing_kel.replacement_seal_at_or_after(&coord(&aids.mid, 0, &saids.s0)),
        Some(&mid_sn1_lower)
    );

    // 2. Unsealed `aid_unsealed` at `sn = 1` whose immediate `anchor_index` predecessor is
    //    `(aid_small, 1, lower)` (`aid != head.aid()` while `sn == head.sn()`).
    let neighbor_sn_kel = kel_with_single_ixn_seals(
        0x44,
        vec![
            seal(&aids.small, 1, &saids.lower),
            seal(&aids.large, 1, &saids.higher),
        ],
    )?;
    assert_eq!(
        neighbor_sn_kel.replacement_seal_at_or_after(&coord(&aids.unsealed, 1, &saids.higher)),
        None
    );

    // 3a. Same-`sn` replacement sorting AFTER query (`said_higher > said_lower`).
    let forward_same_sn_kel = kel_with_single_ixn_seals(
        0x48,
        vec![
            seal(&aids.mid, 0, &saids.s0),
            seal(&aids.mid, 1, &saids.higher),
            seal(&aids.large, 5, &saids.large),
        ],
    )?;
    let mid_sn1_higher = coord(&aids.mid, 1, &saids.higher);
    assert_eq!(
        forward_same_sn_kel.replacement_seal_at_or_after(&mid_sn1_lower),
        Some(&mid_sn1_higher)
    );

    // 3b. Same-`sn` replacement sorting BEFORE query (`said_lower < said_higher`, no `sn > 1`).
    let backward_same_sn_kel = kel_with_single_ixn_seals(
        0x4c,
        vec![
            seal(&aids.mid, 0, &saids.s0),
            seal(&aids.mid, 1, &saids.lower),
            seal(&aids.large, 5, &saids.large),
        ],
    )?;
    assert_eq!(
        backward_same_sn_kel.replacement_seal_at_or_after(&mid_sn1_higher),
        Some(&mid_sn1_lower)
    );
    Ok(())
}
