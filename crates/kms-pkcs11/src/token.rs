//! The logged-in session the sidecar signs through, and the answer it gives to each request.

use std::borrow::Cow;
use std::cell::RefCell;

use cesr::core::matter::builder::MatterBuilder;
use cesr::crypto::Secp256r1;
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use selo_core::{KmsSignatureAlgorithm, KmsWireReply, KmsWireRequest};
use sha2::{Digest, Sha256};

use crate::Pkcs11SidecarError;
use crate::key_material::{KeyMaterialRefusal, TokenPublicKey};
use crate::refusal::{TokenRefusal, refuses_pin, with_causes};
use crate::session::{TokenLogin, TokenSession};

const SEARCHING: &str = "it was searched for a key";
const READING: &str = "a public key was read";
const SIGNING: &str = "it signed";
const CHECKING: &str = "its session was checked";

/// A key the session found under a label, with its public half.
struct LabelledKey<Object> {
    private: Object,
    public: TokenPublicKey,
}

/// What the sidecar holds of its session.
enum SessionHold<Session> {
    /// A session the user is logged in to, as far as the last request found.
    Open(Session),
    /// The session was lost, and is opened again for the next request.
    Lost,
    /// The token refused the PIN, so the user is not logged in again.
    PinRefused,
}

/// The logged-in session, how to open it again, and the labels it may sign with.
///
/// One task serves every peer, and no request is answered across an await, so the session is
/// never borrowed twice.
pub(crate) struct TokenSigner<Login: TokenLogin> {
    login: Login,
    session: RefCell<SessionHold<Login::Session>>,
    key_labels: Vec<String>,
}

impl<Login: TokenLogin> TokenSigner<Login> {
    /// Log the user in, and check that the token signs with every key of `key_labels`.
    ///
    /// # Errors
    /// Returns [`Pkcs11SidecarError::Module`] if the user is not logged in, and
    /// [`Pkcs11SidecarError::KeyLabel`] for a label whose key is missing or of a kind the
    /// sidecar does not sign with.
    pub(crate) fn open(login: Login, key_labels: Vec<String>) -> Result<Self, Pkcs11SidecarError> {
        let session = RefCell::new(SessionHold::Open(login.log_in()?));
        let signer = Self {
            login,
            session,
            key_labels,
        };
        signer.key_labels.iter().try_for_each(|label| {
            signer
                .through_session(|session| find_key(session, label).map(drop))
                .map_err(|source| Pkcs11SidecarError::KeyLabel {
                    label: label.clone(),
                    source,
                })
        })?;
        Ok(signer)
    }

    /// The answer to `request`. A request the sidecar does not serve is refused with its
    /// reason; nothing a peer asks ends the sidecar.
    pub(crate) fn answer(&self, request: &KmsWireRequest) -> KmsWireReply {
        let answered = match request {
            KmsWireRequest::PublicKey { key_label } => self.public_key(key_label),
            KmsWireRequest::Sign { key_label, payload } => self.sign(key_label, payload),
            KmsWireRequest::HealthCheck { key_label } => self.health(key_label),
        };
        answered.unwrap_or_else(|refusal| KmsWireReply::Refused {
            reason: with_causes(&refusal),
        })
    }

    fn public_key(&self, label: &str) -> Result<KmsWireReply, TokenRefusal> {
        self.check_listed(label)?;
        let public = self
            .through_session(|session| find_key(session, label))?
            .public;
        let verifying_key_qb64 = MatterBuilder::new()
            .with_code(public.signature_algorithm().nontransferable_verkey_code())
            .with_raw(Cow::Borrowed(public.raw.as_slice()))
            .map_err(|refused| TokenRefusal::PublicKeyEncoding(refused.into()))?
            .build()
            .map_err(TokenRefusal::PublicKeyEncoding)?
            .to_qb64();
        Ok(KmsWireReply::PublicKey {
            algorithm: public.algorithm,
            verifying_key_qb64,
        })
    }

    fn health(&self, label: &str) -> Result<KmsWireReply, TokenRefusal> {
        self.check_listed(label)?;
        let algorithm = self.through_session(|session| {
            let key = find_key(session, label)?;
            session
                .check_logged_in()
                .map_err(TokenRefusal::token(CHECKING))?;
            Ok(key.public.algorithm)
        })?;
        Ok(KmsWireReply::Healthy {
            algorithm,
            slot_description: self.login.slot_description().to_owned(),
        })
    }

    fn sign(&self, label: &str, payload: &[u8]) -> Result<KmsWireReply, TokenRefusal> {
        self.check_listed(label)?;
        self.through_session(|session| {
            let key = find_key(session, label)?;
            let raw_signature = checked_signature(session, &key, payload)?;
            Ok(KmsWireReply::Signed {
                algorithm: key.public.algorithm,
                raw_signature,
            })
        })
    }

    /// Check that the command line lets the sidecar sign with `label`.
    fn check_listed(&self, label: &str) -> Result<(), TokenRefusal> {
        if self.key_labels.is_empty() || self.key_labels.iter().any(|allowed| allowed == label) {
            Ok(())
        } else {
            Err(TokenRefusal::UnlistedKey {
                label: label.to_owned(),
            })
        }
    }

    /// What `operation` answers through the session. If the session turns out to be lost, it is
    /// opened again once, and `operation` runs once more on the new one.
    fn through_session<Answer>(
        &self,
        operation: impl Fn(&Login::Session) -> Result<Answer, TokenRefusal>,
    ) -> Result<Answer, TokenRefusal> {
        let mut hold = self.session.borrow_mut();
        match &*hold {
            SessionHold::Open(session) => match operation(session) {
                Err(refusal) if refusal.session_is_lost() => {
                    tracing::warn!(cause = %with_causes(&refusal), "the token session was lost");
                }
                settled => return settled,
            },
            SessionHold::Lost => {}
            SessionHold::PinRefused => return Err(TokenRefusal::PinRefused),
        }
        // The lost session is closed before the login: a token that counts it as open would
        // otherwise keep the login state it had.
        *hold = SessionHold::Lost;
        let session = self.reopen_session(&mut hold)?;
        let answered = operation(&session);
        if !matches!(&answered, Err(refusal) if refusal.session_is_lost()) {
            *hold = SessionHold::Open(session);
        }
        answered
    }

    fn reopen_session(
        &self,
        hold: &mut SessionHold<Login::Session>,
    ) -> Result<Login::Session, TokenRefusal> {
        let session = self.login.log_in().map_err(|error| {
            if refuses_pin(&error) {
                *hold = SessionHold::PinRefused;
            }
            TokenRefusal::Reopen(error)
        })?;
        tracing::info!("the token session was opened again");
        Ok(session)
    }
}

/// The signature of `payload` with `key`, checked against the key's public half, so a token
/// that returns a wrong signature is refused rather than relayed.
fn checked_signature<Session: TokenSession>(
    session: &Session,
    key: &LabelledKey<Session::Object>,
    payload: &[u8],
) -> Result<Vec<u8>, TokenRefusal> {
    let signed = |mechanism: &Mechanism<'_>, message: &[u8]| {
        session
            .sign(mechanism, key.private, message)
            .map_err(TokenRefusal::token(SIGNING))
    };
    let raw_signature = match key.public.algorithm {
        KmsSignatureAlgorithm::Ed25519 => signed(
            &Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
            payload,
        )?,
        KmsSignatureAlgorithm::EcdsaP256LowS => {
            let raw = signed(&Mechanism::Ecdsa, Sha256::digest(payload).as_slice())?;
            Secp256r1::normalize_signature_low_s(&raw)
                .map_err(TokenRefusal::MalformedSignature)?
                .to_vec()
        }
        KmsSignatureAlgorithm::MlDsa65 => signed(
            &Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None)),
            payload,
        )?,
    };
    key.public
        .signature_algorithm()
        .verify(&key.public.raw, payload, &raw_signature)
        .map_err(TokenRefusal::UnverifiedSignature)?;
    Ok(raw_signature)
}

/// The private key and public key `session` finds under `label`.
fn find_key<Session: TokenSession>(
    session: &Session,
    label: &str,
) -> Result<LabelledKey<Session::Object>, TokenRefusal> {
    let Some(private) = session
        .find(ObjectClass::PRIVATE_KEY, label)
        .map_err(TokenRefusal::token(SEARCHING))?
    else {
        // A token hides private keys from a session its user is not logged in to.
        session
            .check_logged_in()
            .map_err(TokenRefusal::token(CHECKING))?;
        return Err(TokenRefusal::NoPrivateKey {
            label: label.to_owned(),
        });
    };
    let public = session
        .find(ObjectClass::PUBLIC_KEY, label)
        .map_err(TokenRefusal::token(SEARCHING))?
        .ok_or_else(|| TokenRefusal::NoPublicKey {
            label: label.to_owned(),
        })?;
    let public = read_public_key(session, public, label)?;
    Ok(LabelledKey { private, public })
}

/// The public key `object` holds: its type first, then the attributes keys of that type have.
fn read_public_key<Session: TokenSession>(
    session: &Session,
    object: Session::Object,
    label: &str,
) -> Result<TokenPublicKey, TokenRefusal> {
    let read = |wanted: &[AttributeType]| {
        session
            .attributes(object, wanted)
            .map_err(TokenRefusal::token(READING))
    };
    let unusable = |source: KeyMaterialRefusal| TokenRefusal::UnusableKey {
        label: label.to_owned(),
        source,
    };
    let key_type = read(&[AttributeType::KeyType])?
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::KeyType(key_type) => Some(key_type),
            _ => None,
        })
        .ok_or_else(|| {
            unusable(KeyMaterialRefusal::MissingAttribute {
                attribute: AttributeType::KeyType,
            })
        })?;
    let wanted = TokenPublicKey::attributes_of(key_type).map_err(unusable)?;
    TokenPublicKey::read(key_type, &read(&wanted)?).map_err(unusable)
}

#[cfg(test)]
mod tests;
