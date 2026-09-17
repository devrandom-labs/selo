//! Shape-validated identity newtypes: [`Aid`] and [`Said`].
//!
//! Both are CESR base64url selector codes: exactly 44 characters from
//! `[A-Za-z0-9_-]`, no padding. Shape only — selector-code and cryptographic
//! semantics belong to the published `cesr` crate (spec §4, stated gap, not
//! hidden).

use std::fmt;

use crate::error::NamingError;

/// A KERI AID (Autonomic Identifier): the persistent identity root. Validated
/// at construction; construction is the only way in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Aid(String);

/// A SAID (Self-addressing Identifier): an immutable content or event id.
/// Validated at construction; construction is the only way in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Said(String);

impl Aid {
    /// Validates the AID shape at the crate boundary.
    ///
    /// # Errors
    /// [`NamingError::InvalidAid`] unless `s` is exactly 44 base64url
    /// characters.
    pub fn new(s: impl Into<String>) -> Result<Self, NamingError> {
        let s = s.into();
        todo!("Aid::new")
    }

    /// The validated underlying string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        todo!("Aid::as_str")
    }
}

impl fmt::Display for Aid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("Aid::fmt")
    }
}

impl Said {
    /// Validates the SAID shape at the crate boundary.
    ///
    /// # Errors
    /// [`NamingError::InvalidSaid`] unless `s` is exactly 44 base64url
    /// characters.
    pub fn new(s: impl Into<String>) -> Result<Self, NamingError> {
        let s = s.into();
        todo!("Said::new")
    }

    /// The validated underlying string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        todo!("Said::as_str")
    }
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("Said::fmt")
    }
}
