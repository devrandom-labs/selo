//! Shape-validated identity newtypes: [`Aid`] and [`Said`].
//!
//! Both are CESR base64url selector codes: exactly 44 characters from
//! `[A-Za-z0-9_-]`, no padding. Shape only — selector-code and cryptographic
//! semantics belong to the published `cesr` crate (spec §4, stated gap, not
//! hidden).

use std::fmt;

use crate::error::NamingError;

/// CESR base64url selector-code shape: fixed width, no padding (spec §4).
const ID_LEN: usize = 44;

const ID_GRAMMAR: &str = "must be exactly 44 base64url characters [A-Za-z0-9_-]";

/// Validates the selector-code shape on borrowed input. Shared with `parse`,
/// which must return a borrowed chunk rather than an owned newtype.
fn validate(s: &str, err: fn(&'static str) -> NamingError) -> Result<(), NamingError> {
    // Byte-level check: all-ASCII bytes plus the exact byte length cannot
    // diverge from the character count.
    if s.len() == ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Ok(())
    } else {
        Err(err(ID_GRAMMAR))
    }
}

/// Crate-private borrowed-input validators for `parse`.
// clippy::redundant_pub_crate is a false positive here: it cannot see the
// `use crate::id::…` import in parse.rs, but plain `fn` is a compile error.
#[expect(
    clippy::redundant_pub_crate,
    reason = "validator is imported cross-module by parse.rs via the crate path"
)]
pub(crate) fn validate_aid(s: &str) -> Result<(), NamingError> {
    validate(s, NamingError::InvalidAid)
}

/// Crate-private borrowed-input validators for `parse`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "validator is imported cross-module by parse.rs via the crate path"
)]
pub(crate) fn validate_said(s: &str) -> Result<(), NamingError> {
    validate(s, NamingError::InvalidSaid)
}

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
        let owned = s.into();
        validate(&owned, NamingError::InvalidAid)?;
        Ok(Self(owned))
    }

    /// The validated underlying string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Aid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Said {
    /// Validates the SAID shape at the crate boundary.
    ///
    /// # Errors
    /// [`NamingError::InvalidSaid`] unless `s` is exactly 44 base64url
    /// characters.
    pub fn new(s: impl Into<String>) -> Result<Self, NamingError> {
        let owned = s.into();
        validate(&owned, NamingError::InvalidSaid)?;
        Ok(Self(owned))
    }

    /// The validated underlying string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
