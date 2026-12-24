//! A root salt is stretched exactly once, into the seed custody keeps. That seed is the
//! key keripy derives from the same salt and path, and nothing custody does afterwards
//! needs the salt again.
//!
//! The known answers are the `low` cost row for path `000` of cesr-rs 0.13.0
//! `tests/fixtures/keripy_salt_vectors.json`, generated from keripy's `Salter`.

use selo_core::{
    InceptionConfig, KeyAlgorithm, PathConvention, RotationCustody, Salt, SaltyStretcher,
    SecretSeed, Signer, SoftwareCustody, SoftwareKeyPair, Tier, incept,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

const KERIPY_SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";
const KERIPY_FIRST_KEY_PATH: &str = "000";
const KERIPY_LOW_TIER_SEED: [u8; 32] = [
    0xf3, 0x09, 0x7b, 0x49, 0x70, 0x3a, 0x9c, 0x27, 0x5f, 0xd3, 0xe4, 0xbd, 0x7d, 0x66, 0x87, 0x6e,
    0xaf, 0x97, 0x31, 0x98, 0x97, 0xa4, 0x56, 0x81, 0x61, 0x9c, 0x95, 0xcf, 0x02, 0x01, 0x02, 0x7d,
];
const KERIPY_LOW_TIER_VERKEY: &str = "DMZy6qbgnKzvCE594tQ4SPs6pIECXTYQBH7BkC4hNY3E";

#[test]
#[cfg_attr(miri, ignore)]
fn a_stretched_seed_is_the_key_keripy_derives_from_the_same_salt_and_path() -> TestOutcome {
    let salt = Salt::from_qb64(KERIPY_SALT)?;

    let seed = SecretSeed::stretch(&salt, KERIPY_FIRST_KEY_PATH, Tier::Low)?;

    let pair = SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, seed)?;
    assert_eq!(pair.verifying_key().to_qb64(), KERIPY_LOW_TIER_VERKEY);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_stretched_seed_is_the_key_the_stretch_policy_holds_at_the_same_path() -> TestOutcome {
    let policy = SaltyStretcher::new(
        Salt::from_qb64(KERIPY_SALT)?,
        Tier::Low,
        PathConvention::Signify,
    );
    let path = policy.derivation_path(3, 1);
    assert_eq!(path, "signify:aid31");

    for algorithm in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::Secp256r1,
        KeyAlgorithm::MlDsa65,
    ] {
        let held = policy.stretch(3, 1, algorithm.signature_algorithm())?;
        let seed = SecretSeed::stretch(&Salt::from_qb64(KERIPY_SALT)?, &path, Tier::Low)?;

        let pair = SoftwareKeyPair::from_seed(algorithm, seed)?;

        assert_eq!(
            pair.verifying_key(),
            held.verifying_key(algorithm.signature_algorithm().verkey_code())?,
            "{algorithm:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_custody_rooted_in_a_stretched_seed_never_needs_the_salt_again() -> TestOutcome {
    let salt = Salt::from_qb64(KERIPY_SALT)?;
    let stretched = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::stretch(&salt, KERIPY_FIRST_KEY_PATH, Tier::Low)?,
    )?;
    drop(salt);
    let mut keripy_seed = KERIPY_LOW_TIER_SEED;
    let unstretched = SoftwareCustody::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut keripy_seed)?,
    )?;

    assert_eq!(
        stretched.current_verifying_key()?,
        unstretched.current_verifying_key()?
    );
    assert_eq!(
        stretched.next_key_commitment()?,
        unstretched.next_key_commitment()?
    );
    assert_eq!(
        stretched.sign_unindexed(b"signed after the salt is gone")?,
        unstretched.sign_unindexed(b"signed after the salt is gone")?
    );
    let incepted = incept(&stretched, &InceptionConfig::from_custody(&stretched)?)?;
    let kel = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(incepted.inception_frame.as_bytes())?;
    assert_eq!(kel.state().prefix(), incepted.aid.as_identifier());
    Ok(())
}
