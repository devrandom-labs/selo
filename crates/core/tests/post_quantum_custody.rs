//! Software custody signs with the post-quantum algorithms the verifier accepts
//! (FIPS 204 ML-DSA-65/87, FIPS 205 SLH-DSA-SHAKE-128s/192s/256s): it incepts, rotates,
//! interacts, resumes and prints a recovery card under each, and an Ed25519 identity
//! rotates into a post-quantum key without changing its identifier.

use cesr::core::matter::code::{SignatureCode, VerKeyCode};
use cesr::crypto::{SignatureError, VerificationError, verify};
use selo_core::{
    ControllerLedger, CustodyError, InceptionConfig, KeyAlgorithm, KeyTransferability,
    RecoveryCard, RotationCommandId, RotationCustody, RotationPlan, RotationTransitionError,
    SecretSeed, SequenceNo, Signer, SoftwareCustody, SoftwareKeyPair, finalize_rotation, incept,
    interact, prepare_rotation,
};
use selo_verify::{VerificationPolicy, Verifier};

type TestOutcome = Result<(), Box<dyn core::error::Error>>;

/// The CESR codes of one post-quantum algorithm and its key and signature sizes:
/// FIPS 204 Table 2 for ML-DSA, FIPS 205 Table 2 for SLH-DSA.
#[derive(Clone, Copy)]
struct PostQuantumParameters {
    algorithm: KeyAlgorithm,
    verifying_key_code: VerKeyCode,
    infrastructure_key_code: VerKeyCode,
    signature_code: SignatureCode,
    public_key_bytes: usize,
    signature_bytes: usize,
}

const ML_DSA_65: PostQuantumParameters = PostQuantumParameters {
    algorithm: KeyAlgorithm::MlDsa65,
    verifying_key_code: VerKeyCode::MlDsa65,
    infrastructure_key_code: VerKeyCode::MlDsa65N,
    signature_code: SignatureCode::MlDsa65Sig,
    public_key_bytes: 1_952,
    signature_bytes: 3_309,
};
const ML_DSA_87: PostQuantumParameters = PostQuantumParameters {
    algorithm: KeyAlgorithm::MlDsa87,
    verifying_key_code: VerKeyCode::MlDsa87,
    infrastructure_key_code: VerKeyCode::MlDsa87N,
    signature_code: SignatureCode::MlDsa87Sig,
    public_key_bytes: 2_592,
    signature_bytes: 4_627,
};
const SLH_DSA_SHAKE_128S: PostQuantumParameters = PostQuantumParameters {
    algorithm: KeyAlgorithm::SlhDsaShake128s,
    verifying_key_code: VerKeyCode::SlhDsaShake128s,
    infrastructure_key_code: VerKeyCode::SlhDsaShake128sN,
    signature_code: SignatureCode::SlhDsaShake128sSig,
    public_key_bytes: 32,
    signature_bytes: 7_856,
};
const SLH_DSA_SHAKE_192S: PostQuantumParameters = PostQuantumParameters {
    algorithm: KeyAlgorithm::SlhDsaShake192s,
    verifying_key_code: VerKeyCode::SlhDsaShake192s,
    infrastructure_key_code: VerKeyCode::SlhDsaShake192sN,
    signature_code: SignatureCode::SlhDsaShake192sSig,
    public_key_bytes: 48,
    signature_bytes: 16_224,
};
const SLH_DSA_SHAKE_256S: PostQuantumParameters = PostQuantumParameters {
    algorithm: KeyAlgorithm::SlhDsaShake256s,
    verifying_key_code: VerKeyCode::SlhDsaShake256s,
    infrastructure_key_code: VerKeyCode::SlhDsaShake256sN,
    signature_code: SignatureCode::SlhDsaShake256sSig,
    public_key_bytes: 64,
    signature_bytes: 29_792,
};

const POST_QUANTUM: [PostQuantumParameters; 5] = [
    ML_DSA_65,
    ML_DSA_87,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_256S,
];

// Regression pins of this crate's own derivation: the SLH-DSA key each parameter set
// derives from the root seed `seed_from_byte(131)`.
const SLH_DSA_KEYS_OF_ONE_ROOT_SEED: [(KeyAlgorithm, &str); 3] = [
    (
        KeyAlgorithm::SlhDsaShake128s,
        "2AAJABvit7aYWntMbTpOS1Q5zGnzYrNqDqDfl3NNihR80IJC",
    ),
    (
        KeyAlgorithm::SlhDsaShake192s,
        "1AAn4R8No-pQydWKWxyqE9fkQIpa2ZJLZ46IO5qNzxUqyzV49QsZcpT5LOArbPc9a7b1",
    ),
    (
        KeyAlgorithm::SlhDsaShake256s,
        "3AAGAADLuTJTLTzouHmbLkfPzjfv2FPH2EfuwShluIPNkqRuLLtw1QWh0zUapG4pKkAtDI8IFn5KZl6Lom2qCzuBLmOD",
    ),
];

fn seed_from_byte(tag: u8) -> Result<SecretSeed, CustodyError> {
    let mut raw = [tag; 32];
    raw[0] = tag.wrapping_add(1);
    raw[31] = tag.wrapping_mul(3).wrapping_add(7);
    SecretSeed::from_bytes(&mut raw)
}

fn command(tag: u8) -> Result<RotationCommandId, RotationTransitionError> {
    let mut raw = [0u8; 16];
    raw[0] = tag;
    RotationCommandId::new(raw)
}

const fn verifier() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

struct RotatingController {
    custody: SoftwareCustody,
    ledger: ControllerLedger,
    stream: Vec<u8>,
}

impl RotatingController {
    fn rotate(
        &mut self,
        command_tag: u8,
        next_key_algorithm: KeyAlgorithm,
    ) -> Result<(), Box<dyn core::error::Error>> {
        let kel = verifier().verify_kel_stream(&self.stream)?;
        let command_id = command(command_tag)?;
        let pending = prepare_rotation(
            &mut self.ledger,
            &mut self.custody,
            &kel,
            &RotationPlan::new(command_id, next_key_algorithm),
        )?;
        self.stream
            .extend_from_slice(pending.rotation_frame().as_bytes());
        let rotated = verifier().verify_kel_stream(&self.stream)?;
        finalize_rotation(&mut self.ledger, &mut self.custody, &rotated, command_id)?;
        Ok(())
    }
}

fn incepted_controller(
    algorithm: KeyAlgorithm,
    seed: u8,
) -> Result<RotatingController, Box<dyn core::error::Error>> {
    let custody = SoftwareCustody::from_seed(algorithm, seed_from_byte(seed)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    Ok(RotatingController {
        custody,
        ledger: incepted.controller,
        stream: incepted.inception_frame.as_bytes().to_vec(),
    })
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_post_quantum_algorithm_incepts_an_identifier_the_verifier_accepts() -> TestOutcome {
    for (seed, expected) in (71u8..).zip(POST_QUANTUM) {
        let controller = incepted_controller(expected.algorithm, seed)?;

        let kel = verifier().verify_kel_stream(&controller.stream)?;

        let key = controller.custody.current_verifying_key()?;
        assert_eq!(
            kel.state().keys(),
            core::slice::from_ref(&key),
            "{:?}",
            expected.algorithm
        );
        assert_eq!(*key.as_matter().code(), expected.verifying_key_code);
        assert_eq!(key.as_matter().raw().len(), expected.public_key_bytes);
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_post_quantum_controller_rotates_and_interacts_under_the_verifier() -> TestOutcome {
    for (seed, algorithm) in (81u8..).zip([KeyAlgorithm::MlDsa87, KeyAlgorithm::SlhDsaShake128s]) {
        let mut controller = incepted_controller(algorithm, seed)?;
        let incepted_key = controller.custody.current_verifying_key()?;

        controller.rotate(1, algorithm)?;
        let rotated = verifier().verify_kel_stream(&controller.stream)?;
        let anchored = interact(
            &mut controller.ledger,
            &controller.custody,
            &rotated,
            Vec::new(),
        )?;
        controller
            .stream
            .extend_from_slice(anchored.interaction_frame.as_bytes());

        let kel = verifier().verify_kel_stream(&controller.stream)?;
        let rotated_key = controller.custody.current_verifying_key()?;
        assert_ne!(rotated_key, incepted_key, "{algorithm:?}");
        assert_eq!(kel.state().keys(), [rotated_key]);
        assert_eq!(
            kel.state().latest_said(),
            anchored.interaction_said.as_said()
        );
        assert_eq!(anchored.sn, SequenceNo::new(2));
        assert_eq!(controller.custody.active_generation(), 1);
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn an_ed25519_identity_rotates_into_ml_dsa_without_changing_its_identifier() -> TestOutcome {
    let mut controller = incepted_controller(KeyAlgorithm::Ed25519, 91)?;
    let incepted = verifier().verify_kel_stream(&controller.stream)?;
    let identifier = incepted.state().prefix().clone();
    assert_eq!(
        *controller
            .custody
            .current_verifying_key()?
            .as_matter()
            .code(),
        VerKeyCode::Ed25519
    );

    controller.rotate(1, KeyAlgorithm::MlDsa65)?;
    assert_eq!(
        *controller
            .custody
            .current_verifying_key()?
            .as_matter()
            .code(),
        VerKeyCode::Ed25519
    );
    controller.rotate(2, KeyAlgorithm::MlDsa65)?;

    let rotated = verifier().verify_kel_stream(&controller.stream)?;
    let key = controller.custody.current_verifying_key()?;
    assert_eq!(*key.as_matter().code(), VerKeyCode::MlDsa65);
    assert_eq!(rotated.state().keys(), [key]);
    assert_eq!(rotated.state().prefix(), &identifier);
    let anchored = interact(
        &mut controller.ledger,
        &controller.custody,
        &rotated,
        Vec::new(),
    )?;
    controller
        .stream
        .extend_from_slice(anchored.interaction_frame.as_bytes());
    let kel = verifier().verify_kel_stream(&controller.stream)?;
    assert_eq!(kel.state().prefix(), &identifier);
    assert_eq!(anchored.sn, SequenceNo::new(3));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_post_quantum_infrastructure_key_signs_a_proof_only_its_own_key_accepts() -> TestOutcome {
    for (seed, expected) in (101u8..).zip(POST_QUANTUM) {
        let signer = SoftwareKeyPair::from_seed_with_transferability(
            expected.algorithm,
            KeyTransferability::NonTransferable,
            seed_from_byte(seed)?,
        )?;
        let stranger = SoftwareKeyPair::from_seed_with_transferability(
            expected.algorithm,
            KeyTransferability::NonTransferable,
            seed_from_byte(seed.wrapping_add(40))?,
        )?;

        let proof = signer.sign_unindexed(b"receipted event")?;

        let key = signer.verifying_key();
        assert_eq!(
            *key.as_matter().code(),
            expected.infrastructure_key_code,
            "{:?}",
            expected.algorithm
        );
        assert_eq!(key.as_matter().raw().len(), expected.public_key_bytes);
        assert_eq!(*proof.code(), expected.signature_code);
        assert_eq!(proof.raw().len(), expected.signature_bytes);
        verify(key.as_matter(), b"receipted event", &proof)?;
        assert!(matches!(
            verify(key.as_matter(), b"another event", &proof),
            Err(VerificationError::Signature(SignatureError::Invalid))
        ));
        assert!(matches!(
            verify(
                stranger.verifying_key().as_matter(),
                b"receipted event",
                &proof
            ),
            Err(VerificationError::Signature(SignatureError::Invalid))
        ));
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_post_quantum_custody_resumes_from_its_stored_checkpoint() -> TestOutcome {
    let custody = SoftwareCustody::from_seed(KeyAlgorithm::MlDsa87, seed_from_byte(111)?)?;
    let stored = serde_json::to_string(&custody.checkpoint())?;

    let resumed = SoftwareCustody::resume(seed_from_byte(111)?, &serde_json::from_str(&stored)?)?;

    let key = custody.current_verifying_key()?;
    assert_eq!(resumed.current_verifying_key()?, key);
    assert_eq!(
        resumed.next_key_commitment()?,
        custody.next_key_commitment()?
    );
    let proof = resumed.sign_unindexed(b"signed after a restart")?;
    verify(key.as_matter(), b"signed after a restart", &proof)?;
    assert!(matches!(
        SoftwareCustody::resume(seed_from_byte(112)?, &serde_json::from_str(&stored)?),
        Err(CustodyError::InvalidCheckpoint)
    ));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_post_quantum_recovery_card_survives_its_printed_form() -> TestOutcome {
    for (seed, expected) in (121u8..).zip(POST_QUANTUM) {
        let card = RecoveryCard::from_seed(expected.algorithm, seed_from_byte(seed)?)?;

        let printed = card.to_bech32m();
        let reread = RecoveryCard::from_bech32m(&printed)?;

        assert_eq!(printed.len(), 69, "{:?}", expected.algorithm);
        assert_eq!(reread.key_algorithm(), expected.algorithm);
        assert_eq!(
            *reread.verifying_key().as_matter().code(),
            expected.verifying_key_code
        );
        assert_eq!(reread.verifying_key(), card.verifying_key());
        assert_eq!(
            reread.pre_rotation_commitment(),
            card.pre_rotation_commitment()
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn slh_dsa_keys_keep_their_derivation_from_one_root_seed() -> TestOutcome {
    for (algorithm, verifying_key) in SLH_DSA_KEYS_OF_ONE_ROOT_SEED {
        let pair = SoftwareKeyPair::from_seed(algorithm, seed_from_byte(131)?)?;

        assert_eq!(pair.verifying_key().to_qb64(), verifying_key);
    }
    Ok(())
}

#[test]
fn every_key_algorithm_keeps_its_stored_name() -> TestOutcome {
    for (algorithm, stored) in [
        (KeyAlgorithm::Ed25519, "\"Ed25519\""),
        (KeyAlgorithm::Secp256r1, "\"Secp256r1\""),
        (KeyAlgorithm::MlDsa65, "\"MlDsa65\""),
        (KeyAlgorithm::MlDsa87, "\"MlDsa87\""),
        (KeyAlgorithm::SlhDsaShake128s, "\"SlhDsaShake128s\""),
        (KeyAlgorithm::SlhDsaShake192s, "\"SlhDsaShake192s\""),
        (KeyAlgorithm::SlhDsaShake256s, "\"SlhDsaShake256s\""),
    ] {
        assert_eq!(serde_json::to_string(&algorithm)?, stored);
        assert_eq!(serde_json::from_str::<KeyAlgorithm>(stored)?, algorithm);
    }
    Ok(())
}
