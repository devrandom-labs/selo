//! Parsing: the total inverse of the mapping, restricted to the mapping's
//! image.

use crate::error::NamingError;
use crate::kind::ResourceKind;
use crate::protocol::Protocol;

/// The qualifier slot of a parsed key. [`Qualifier::Bare`] marks a bare
/// collection root (`agents/<aid>/mailbox`), a valid subscription/policy
/// scope (publishability is spec §10 OQ2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Qualifier<'a> {
    /// Bare collection root — the qualifier chunk is absent.
    Bare,
    /// Protocol-qualified (mailbox, query).
    Protocol(Protocol),
    /// SAID-qualified (presence, kel, state).
    Said(&'a str),
}

/// A successfully parsed key expression: `(aid, kind, qualifier)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Parsed<'a> {
    aid: &'a str,
    kind: ResourceKind,
    qualifier: Qualifier<'a>,
}

impl<'a> Parsed<'a> {
    /// The AID chunk (shape-validated by [`parse`]).
    #[must_use]
    pub const fn aid(&self) -> &'a str {
        self.aid
    }

    /// The resource kind.
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        self.kind
    }

    /// The kind-specific qualifier.
    #[must_use]
    pub const fn qualifier(&self) -> &Qualifier<'a> {
        &self.qualifier
    }
}

/// Parses a canonical key expression produced by [`key`] or [`bare_key`].
///
/// Accepts exactly the mapping's image: qualified keys
/// (`agents/<aid>/mailbox/http`, `keri/<aid>/state/<said>`, …) and bare
/// collection roots (`agents/<aid>/mailbox`, `keri/<aid>/kel`). Plane roots
/// (`agents/<aid>`) are prefix scopes from [`root`], not resource keys, and
/// are rejected here — as are wildcards, `$*` DSL chunks, `@` verbatim chunks,
/// percent-encoding, and any chunk outside the emitted charset.
///
/// # Errors
/// [`NamingError::NonCanonical`] for structural violations (empty string,
/// empty chunks, wrong chunk arity, unknown plane root, a kind placed in the
/// wrong plane); [`NamingError::InvalidAid`] / [`NamingError::InvalidSaid`]
/// when an identifier chunk fails the shape grammar;
/// [`NamingError::InvalidKind`] / [`NamingError::InvalidProtocol`] for unknown
/// kind/protocol words.
pub fn parse(s: &str) -> Result<Parsed<'_>, NamingError> {
    let _ = s;
    todo!("parse")
}
