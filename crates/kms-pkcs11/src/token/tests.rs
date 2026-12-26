//! The signer over a token made of memory: `SoftHSM` implements PKCS#11 v2.40, so ML-DSA-65,
//! which PKCS#11 v3.2 adds, and the loss of a session are exercised here.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::VerKeyCode;
use cesr::crypto::{MaterialLengthError, MlDsaParameterSet, MlDsaSigningKey, SignatureAlgorithm};
use cryptoki::context::Function;
use cryptoki::error::{Error as TokenError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{
    Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ParameterSetType,
};
use selo_core::{KmsSignatureAlgorithm, KmsWireReply, KmsWireRequest};

use super::TokenSigner;
use crate::Pkcs11SidecarError;
use crate::key_material::{KeyMaterialRefusal, TokenPublicKey};
use crate::refusal::TokenRefusal;
use crate::session::{TokenLogin, TokenSession};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

const LABEL: &str = "witness-ml-dsa-65";
const SEED: [u8; 32] = [7; 32];
const PAYLOAD: &[u8] = b"an event body signed as it is, not a digest of it";
const ML_DSA_65: SignatureAlgorithm = SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65);

/// How the token treats the signatures it makes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Signatures {
    Sound,
    Corrupted,
}

/// A token holding one ML-DSA key pair, shared by every session opened on it.
struct TokenInMemory {
    key: MlDsaSigningKey,
    public_attributes: Vec<Attribute>,
    signatures: Signatures,
    logins: Cell<u32>,
    /// What the next logins fail with; a login succeeds once none is left.
    refused_logins: RefCell<VecDeque<RvError>>,
    /// What the next operations fail with; an operation is served once none is left.
    failures: RefCell<VecDeque<RvError>>,
}

impl TokenInMemory {
    fn holding(parameter_set: MlDsaParameterSetType, public_key: Vec<u8>) -> Self {
        Self {
            key: MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &SEED),
            public_attributes: vec![
                Attribute::KeyType(KeyType::ML_DSA),
                Attribute::ParameterSet(ParameterSetType::from(parameter_set)),
                Attribute::Value(public_key),
            ],
            signatures: Signatures::Sound,
            logins: Cell::new(0),
            refused_logins: RefCell::default(),
            failures: RefCell::default(),
        }
    }

    fn ml_dsa_65() -> Self {
        Self::holding(MlDsaParameterSetType::ML_DSA_65, public_key())
    }

    fn served(&self) -> Result<(), TokenError> {
        match self.failures.borrow_mut().pop_front() {
            Some(failure) => Err(TokenError::Pkcs11(failure, Function::FindObjectsInit)),
            None => Ok(()),
        }
    }
}

fn public_key() -> Vec<u8> {
    MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &SEED)
        .verifying_key()
        .as_bytes()
        .to_vec()
}

#[derive(Clone)]
struct LoginInMemory {
    token: Rc<TokenInMemory>,
}

struct SessionInMemory {
    token: Rc<TokenInMemory>,
}

impl TokenLogin for LoginInMemory {
    type Session = SessionInMemory;

    fn log_in(&self) -> Result<SessionInMemory, TokenError> {
        self.token
            .logins
            .set(self.token.logins.get().wrapping_add(1));
        match self.token.refused_logins.borrow_mut().pop_front() {
            Some(refused) => Err(TokenError::Pkcs11(refused, Function::Login)),
            None => Ok(SessionInMemory {
                token: Rc::clone(&self.token),
            }),
        }
    }

    fn slot_description(&self) -> &'static str {
        "a token in memory"
    }
}

impl TokenSession for SessionInMemory {
    type Object = ObjectClass;

    fn find(&self, class: ObjectClass, label: &str) -> Result<Option<ObjectClass>, TokenError> {
        self.token.served()?;
        Ok((label == LABEL).then_some(class))
    }

    /// Fails for an attribute the key's type has not, as strict tokens do.
    fn attributes(
        &self,
        object: ObjectClass,
        wanted: &[AttributeType],
    ) -> Result<Vec<Attribute>, TokenError> {
        assert_eq!(object, ObjectClass::PUBLIC_KEY);
        wanted
            .iter()
            .map(|wanted| {
                self.token
                    .public_attributes
                    .iter()
                    .find(|held| held.attribute_type() == *wanted)
                    .cloned()
                    .ok_or(TokenError::Pkcs11(
                        RvError::AttributeTypeInvalid,
                        Function::GetAttributeValue,
                    ))
            })
            .collect()
    }

    fn sign(
        &self,
        mechanism: &Mechanism<'_>,
        key: ObjectClass,
        message: &[u8],
    ) -> Result<Vec<u8>, TokenError> {
        assert_eq!(key, ObjectClass::PRIVATE_KEY);
        let refused = |error| TokenError::Pkcs11(error, Function::Sign);
        let Mechanism::MlDsa(context) = mechanism else {
            return Err(refused(RvError::MechanismInvalid));
        };
        if context.inner().is_some() {
            return Err(refused(RvError::MechanismParamInvalid));
        }
        let mut signature = self
            .token
            .key
            .sign(message)
            .map_err(|_unsigned| refused(RvError::FunctionFailed))?
            .as_bytes()
            .to_vec();
        if self.token.signatures == Signatures::Corrupted
            && let Some(first) = signature.first_mut()
        {
            *first ^= 0x01;
        }
        Ok(signature)
    }

    fn check_logged_in(&self) -> Result<(), TokenError> {
        self.token.served()
    }
}

/// A signer over `token`, which stays in reach of the test.
struct Opened {
    signer: TokenSigner<LoginInMemory>,
    token: Rc<TokenInMemory>,
}

impl Opened {
    fn over(token: TokenInMemory) -> Result<Self, Pkcs11SidecarError> {
        let token = Rc::new(token);
        let login = LoginInMemory {
            token: Rc::clone(&token),
        };
        TokenSigner::open(login, vec![LABEL.to_owned()]).map(|signer| Self { signer, token })
    }

    fn fail_next(&self, failures: impl IntoIterator<Item = RvError>) {
        self.token.failures.borrow_mut().extend(failures);
    }

    fn sign(&self) -> KmsWireReply {
        self.signer.answer(&KmsWireRequest::Sign {
            key_label: LABEL.to_owned(),
            payload: PAYLOAD.to_vec(),
        })
    }

    fn logins(&self) -> u32 {
        self.token.logins.get()
    }
}

/// Check that `reply` carries the ML-DSA-65 signature of [`PAYLOAD`].
fn assert_signed(reply: KmsWireReply) -> TestOutcome {
    let KmsWireReply::Signed {
        algorithm,
        raw_signature,
    } = reply
    else {
        return Err(format!("expected a signature, got {reply:?}").into());
    };
    assert_eq!(algorithm, KmsSignatureAlgorithm::MlDsa65);
    ML_DSA_65.verify(&public_key(), PAYLOAD, &raw_signature)?;
    Ok(())
}

fn refused(reason: &str) -> KmsWireReply {
    KmsWireReply::Refused {
        reason: reason.to_owned(),
    }
}

#[test]
fn an_ml_dsa_65_public_key_reads_from_its_parameter_set_and_value() -> TestOutcome {
    assert_eq!(
        TokenPublicKey::attributes_of(KeyType::ML_DSA)?,
        [AttributeType::ParameterSet, AttributeType::Value]
    );
    let raw = public_key();
    assert_eq!(raw.len(), 1_952);
    let read = TokenPublicKey::read(
        KeyType::ML_DSA,
        &[
            Attribute::ParameterSet(ParameterSetType::from(MlDsaParameterSetType::ML_DSA_65)),
            Attribute::Value(raw.clone()),
        ],
    )?;
    assert_eq!(
        read,
        TokenPublicKey {
            algorithm: KmsSignatureAlgorithm::MlDsa65,
            raw,
        }
    );
    Ok(())
}

#[test]
fn an_ml_dsa_key_of_another_parameter_set_is_refused() {
    for other in [
        MlDsaParameterSetType::ML_DSA_44,
        MlDsaParameterSetType::ML_DSA_87,
    ] {
        let read = TokenPublicKey::read(
            KeyType::ML_DSA,
            &[
                Attribute::ParameterSet(ParameterSetType::from(other)),
                Attribute::Value(public_key()),
            ],
        );
        assert!(
            matches!(
                &read,
                Err(KeyMaterialRefusal::UnsupportedParameterSet { parameter_set })
                    if *parameter_set == other
            ),
            "{other}: {read:?}"
        );
    }
}

#[test]
fn an_ml_dsa_65_public_key_of_another_length_is_refused() {
    for length in [0, 32, 1_951, 1_953, 2_592] {
        let read = TokenPublicKey::read(
            KeyType::ML_DSA,
            &[
                Attribute::ParameterSet(ParameterSetType::from(MlDsaParameterSetType::ML_DSA_65)),
                Attribute::Value(vec![0x5A; length]),
            ],
        );
        assert!(
            matches!(
                &read,
                Err(KeyMaterialRefusal::KeyLength(MaterialLengthError {
                    expected: 1_952,
                    actual,
                    ..
                })) if *actual == length
            ),
            "{length} bytes: {read:?}"
        );
    }
}

#[test]
fn an_ml_dsa_key_without_its_attributes_and_a_key_of_another_type_are_refused() {
    assert!(matches!(
        TokenPublicKey::read(KeyType::ML_DSA, &[Attribute::Value(public_key())]),
        Err(KeyMaterialRefusal::MissingAttribute {
            attribute: AttributeType::ParameterSet
        })
    ));
    assert!(matches!(
        TokenPublicKey::attributes_of(KeyType::RSA),
        Err(KeyMaterialRefusal::UnsupportedKeyType {
            key_type: KeyType::RSA
        })
    ));
}

#[test]
fn an_ml_dsa_65_key_is_named_and_signs_the_payload_itself() -> TestOutcome {
    let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
    let named = opened.signer.answer(&KmsWireRequest::PublicKey {
        key_label: LABEL.to_owned(),
    });
    let KmsWireReply::PublicKey {
        algorithm,
        verifying_key_qb64,
    } = named
    else {
        return Err(format!("expected a public key, got {named:?}").into());
    };
    assert_eq!(algorithm, KmsSignatureAlgorithm::MlDsa65);
    let named = MatterBuilder::new()
        .from_qualified_base64(verifying_key_qb64.as_bytes())?
        .narrow::<VerKeyCode>()?;
    assert_eq!(*named.code(), VerKeyCode::MlDsa65N);
    assert_eq!(named.raw(), public_key());

    assert_signed(opened.sign())?;
    assert_eq!(
        opened.signer.answer(&KmsWireRequest::HealthCheck {
            key_label: LABEL.to_owned(),
        }),
        KmsWireReply::Healthy {
            algorithm: KmsSignatureAlgorithm::MlDsa65,
            slot_description: "a token in memory".to_owned(),
        }
    );
    assert_eq!(opened.logins(), 1);
    Ok(())
}

#[test]
fn a_corrupted_ml_dsa_65_signature_is_refused() -> TestOutcome {
    let opened = Opened::over(TokenInMemory {
        signatures: Signatures::Corrupted,
        ..TokenInMemory::ml_dsa_65()
    })?;
    assert_eq!(
        opened.sign(),
        refused(
            "the token's signature does not verify: \
             signature is invalid: does not match key and data"
        )
    );
    assert_eq!(opened.logins(), 1, "a wrong signature loses no session");
    Ok(())
}

#[test]
fn a_configured_label_the_token_does_not_sign_with_fails_the_start() {
    let login = |token| LoginInMemory {
        token: Rc::new(token),
    };
    let missing = TokenSigner::open(
        login(TokenInMemory::ml_dsa_65()),
        vec![LABEL.to_owned(), "absent".to_owned()],
    );
    assert!(matches!(
        missing.err(),
        Some(Pkcs11SidecarError::KeyLabel {
            label,
            source: TokenRefusal::NoPrivateKey { label: named },
        }) if label == "absent" && named == "absent"
    ));

    let unsupported = Opened::over(TokenInMemory::holding(
        MlDsaParameterSetType::ML_DSA_87,
        vec![0; 2_592],
    ));
    assert!(matches!(
        unsupported.err(),
        Some(Pkcs11SidecarError::KeyLabel {
            source: TokenRefusal::UnusableKey {
                source: KeyMaterialRefusal::UnsupportedParameterSet { .. },
                ..
            },
            ..
        })
    ));
}

#[test]
fn a_lost_session_is_opened_again_once_and_the_request_is_served() -> TestOutcome {
    for lost in [
        RvError::SessionClosed,
        RvError::SessionHandleInvalid,
        RvError::UserNotLoggedIn,
        RvError::DeviceRemoved,
        RvError::DeviceError,
        RvError::TokenNotPresent,
    ] {
        let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
        opened.fail_next([lost]);
        assert_signed(opened.sign())?;
        assert_eq!(opened.logins(), 2, "{lost:?} must log in once more");
        assert_signed(opened.sign())?;
        assert_eq!(opened.logins(), 2, "the new session must be kept");
    }
    Ok(())
}

#[test]
fn a_session_lost_twice_in_one_request_is_refused_and_the_next_request_recovers() -> TestOutcome {
    let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
    opened.fail_next([RvError::SessionClosed, RvError::SessionClosed]);
    let KmsWireReply::Refused { reason } = opened.sign() else {
        return Err("a request must be tried again only once".into());
    };
    assert!(
        reason.starts_with("the token failed while it was searched for a key: "),
        "{reason}"
    );
    assert_eq!(opened.logins(), 2);
    assert_signed(opened.sign())?;
    assert_eq!(opened.logins(), 3);
    Ok(())
}

#[test]
fn a_failure_that_loses_no_session_is_refused_without_a_login() -> TestOutcome {
    let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
    opened.fail_next([RvError::FunctionFailed]);
    assert!(matches!(opened.sign(), KmsWireReply::Refused { .. }));
    assert_eq!(opened.logins(), 1);
    assert_signed(opened.sign())?;
    assert_eq!(opened.logins(), 1);
    Ok(())
}

#[test]
fn a_token_that_is_away_is_logged_in_to_again_by_a_later_request() -> TestOutcome {
    let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
    opened.fail_next([RvError::DeviceRemoved]);
    opened
        .token
        .refused_logins
        .borrow_mut()
        .push_back(RvError::TokenNotPresent);
    assert!(matches!(opened.sign(), KmsWireReply::Refused { .. }));
    assert_eq!(opened.logins(), 2);
    assert_signed(opened.sign())?;
    assert_eq!(opened.logins(), 3);
    Ok(())
}

#[test]
fn a_refused_pin_is_not_tried_again() -> TestOutcome {
    let opened = Opened::over(TokenInMemory::ml_dsa_65())?;
    opened.fail_next([RvError::SessionClosed]);
    opened
        .token
        .refused_logins
        .borrow_mut()
        .push_back(RvError::PinIncorrect);
    assert!(matches!(opened.sign(), KmsWireReply::Refused { .. }));
    assert_eq!(opened.logins(), 2);
    for _ in 0..3 {
        assert_eq!(
            opened.sign(),
            refused("the token refused the PIN, and is not asked again")
        );
    }
    assert_eq!(
        opened.logins(),
        2,
        "each refused PIN brings a lockout closer"
    );
    Ok(())
}
