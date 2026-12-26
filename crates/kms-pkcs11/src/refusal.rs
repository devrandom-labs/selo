//! Why a token did not serve a request, and what each failure means for the session.

use std::iter::successors;

use cesr::core::matter::error::MatterBuildError;
use cesr::crypto::SignatureError;
use cryptoki::error::{Error as TokenError, RvError};

use crate::key_material::KeyMaterialRefusal;

/// Why the token did not answer with a key or a signature.
#[derive(Debug, thiserror::Error)]
pub enum TokenRefusal {
    /// The command line does not list the key.
    #[error("the key `{label}` is not one this sidecar signs with")]
    UnlistedKey {
        /// The label asked for.
        label: String,
    },
    /// The token holds no private key under the label.
    #[error("the token holds no private key `{label}`")]
    NoPrivateKey {
        /// The label asked for.
        label: String,
    },
    /// The token holds no public key under the label.
    #[error("the token holds no public key `{label}`")]
    NoPublicKey {
        /// The label asked for.
        label: String,
    },
    /// The key is not one the sidecar can sign with.
    #[error("the key `{label}` is not usable")]
    UnusableKey {
        /// The label asked for.
        label: String,
        /// What is wrong with it.
        #[source]
        source: KeyMaterialRefusal,
    },
    /// The token failed.
    #[error("the token failed while {attempted}")]
    Token {
        /// What the token was asked to do.
        attempted: &'static str,
        /// The token's own error.
        #[source]
        source: TokenError,
    },
    /// The session was lost, and the user could not be logged in to a new one.
    #[error("the session was lost and could not be opened again")]
    Reopen(#[source] TokenError),
    /// The token refused the PIN when the session was opened again. The user is not logged in
    /// again, because a token locks itself after a few refused PINs.
    #[error("the token refused the PIN, and is not asked again")]
    PinRefused,
    /// The public key does not encode as a CESR verifying key.
    #[error("the public key does not encode")]
    PublicKeyEncoding(#[source] MatterBuildError),
    /// The token answered with something that is no signature of the key's algorithm.
    #[error("the token signed a malformed signature")]
    MalformedSignature(#[source] SignatureError),
    /// The signature the token answered with is not the key's.
    #[error("the token's signature does not verify")]
    UnverifiedSignature(#[source] SignatureError),
}

impl TokenRefusal {
    /// The refusal of a token that failed while `attempted`.
    pub(crate) fn token(attempted: &'static str) -> impl FnOnce(TokenError) -> Self {
        move |source| Self::Token { attempted, source }
    }

    /// Whether the session is gone, so that a new one may serve what this one refused.
    pub(crate) const fn session_is_lost(&self) -> bool {
        matches!(
            self,
            Self::Token {
                source: TokenError::Pkcs11(
                    RvError::SessionClosed
                        | RvError::SessionHandleInvalid
                        | RvError::UserNotLoggedIn
                        | RvError::DeviceRemoved
                        | RvError::DeviceError
                        | RvError::TokenNotPresent,
                    _,
                ),
                ..
            }
        )
    }
}

/// Whether `error` says the PIN itself was refused, rather than that the token was not reached.
pub(crate) const fn refuses_pin(error: &TokenError) -> bool {
    matches!(
        error,
        TokenError::Pkcs11(
            RvError::PinIncorrect
                | RvError::PinInvalid
                | RvError::PinLenRange
                | RvError::PinExpired
                | RvError::PinLocked,
            _,
        )
    )
}

/// `error` and every cause below it, on one line for an operator to read.
#[must_use]
pub fn with_causes(error: &(dyn std::error::Error + 'static)) -> String {
    successors(Some(error), |failed| (*failed).source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}
