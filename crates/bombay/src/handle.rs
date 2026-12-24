//! Human-readable Selo handles in their one canonical lowercase form.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Longest handle in bytes.
pub const MAX_HANDLE_BYTES: usize = 253;

/// Longest local part of a hosted handle in bytes.
pub const MAX_HANDLE_LOCAL_BYTES: usize = 64;

/// Longest DNS label in bytes.
pub const MAX_DOMAIN_LABEL_BYTES: usize = 63;

/// The text is not a canonical handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("handle is not canonical lowercase `local@domain` or `domain`")]
pub struct HandleError;

/// Whether a [`NormalizedHandle`] is registrar-hosted or domain-owned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HandleKind {
    /// Registrar-hosted handle (`local@domain`, e.g. `alice@selo.id`).
    Hosted,
    /// Domain-owned handle (`domain`, e.g. `alice.example.com`).
    Domain,
}

/// Canonical lowercase ASCII handle, re-validated whenever it is decoded.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NormalizedHandle {
    value: String,
    kind: HandleKind,
}

impl NormalizedHandle {
    /// Parse an already canonical handle.
    ///
    /// # Errors
    /// Returns [`HandleError`] for uppercase, whitespace, control characters, an empty or
    /// single-label domain, a numeric top-level label, or a malformed local part.
    pub fn parse(input: &str) -> Result<Self, HandleError> {
        if input.is_empty() || input.len() > MAX_HANDLE_BYTES {
            return Err(HandleError);
        }
        let kind = match input.split_once('@') {
            Some((local, domain)) if is_local_part(local) && is_domain(domain) => {
                HandleKind::Hosted
            }
            None if is_domain(input) => HandleKind::Domain,
            Some(_) | None => return Err(HandleError),
        };
        Ok(Self {
            value: input.to_owned(),
            kind,
        })
    }

    /// Trim surrounding whitespace, lowercase ASCII, then [`parse`](Self::parse).
    ///
    /// Only for text a person typed; decoding always requires the canonical form.
    ///
    /// # Errors
    /// Returns [`HandleError`] if the normalized text is not a handle.
    pub fn normalize_and_parse(input: &str) -> Result<Self, HandleError> {
        Self::parse(&input.trim().to_ascii_lowercase())
    }

    /// Borrow the canonical handle text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Whether the handle is hosted or domain-owned.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        self.kind
    }
}

impl fmt::Display for NormalizedHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

impl Serialize for NormalizedHandle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.value)
    }
}

impl<'de> Deserialize<'de> for NormalizedHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)
            .and_then(|text| Self::parse(&text).map_err(de::Error::custom))
    }
}

const fn is_lower_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn starts_and_ends_alnum(bytes: &[u8]) -> bool {
    bytes.first().copied().is_some_and(is_lower_alnum)
        && bytes.last().copied().is_some_and(is_lower_alnum)
}

fn is_local_part(local: &str) -> bool {
    let bytes = local.as_bytes();
    bytes.len() <= MAX_HANDLE_LOCAL_BYTES
        && starts_and_ends_alnum(bytes)
        && bytes
            .iter()
            .all(|byte| is_lower_alnum(*byte) || matches!(byte, b'.' | b'_' | b'-'))
        && !local.contains("..")
}

fn is_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    bytes.len() <= MAX_DOMAIN_LABEL_BYTES
        && starts_and_ends_alnum(bytes)
        && bytes
            .iter()
            .all(|byte| is_lower_alnum(*byte) || *byte == b'-')
}

fn is_domain(domain: &str) -> bool {
    let mut labels = domain.split('.');
    let Some(top_level) = labels.next_back() else {
        return false;
    };
    let mut parents = labels.peekable();
    domain.len() <= MAX_HANDLE_BYTES
        && parents.peek().is_some()
        && parents.all(is_domain_label)
        && is_domain_label(top_level)
        && top_level.len() >= 2
        && !top_level.bytes().all(|byte| byte.is_ascii_digit())
}
