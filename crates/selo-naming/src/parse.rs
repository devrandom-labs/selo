//! Parsing: the total inverse of the mapping, restricted to the mapping's
//! image.

use crate::error::NamingError;
use crate::id::{validate_aid, validate_said};
use crate::kind::{Plane, ResourceKind};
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

/// Every chunk of an emitted key is drawn from the identifier/word alphabet
/// `[A-Za-z0-9_-]` (spec §4 charset closure). Zenoh wildcards (`*`), the `$`
/// DSL, `@` verbatim chunks, `.`/`~`/`%` unreserved-but-unused characters,
/// percent-encoding, and whitespace are structurally impossible in emitted
/// keys — they are rejected as non-canonical before any word matching, so
/// hostile input can never reach the protocol/kind parsers.
fn valid_chunk_charset(chunk: &str) -> bool {
    chunk
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a canonical key expression produced by [`key`](crate::key) or
/// [`bare_key`](crate::bare_key).
///
/// Accepts exactly the mapping's image: qualified keys
/// (`agents/<aid>/mailbox/http`, `keri/<aid>/state/<said>`, …) and bare
/// collection roots (`agents/<aid>/mailbox`, `keri/<aid>/kel`). Plane roots
/// (`agents/<aid>`) are prefix scopes from [`root`](crate::root), not
/// resource keys, and are rejected here — as are wildcards, `$*` DSL chunks,
/// `@` verbatim chunks, percent-encoding, and any chunk outside the emitted
/// charset.
///
/// # Errors
/// [`NamingError::NonCanonical`] for structural violations (empty string,
/// empty chunks, wrong chunk arity, unknown plane root, a kind placed in the
/// wrong plane, forbidden characters); [`NamingError::InvalidAid`] /
/// [`NamingError::InvalidSaid`] when an identifier chunk fails the shape
/// grammar; [`NamingError::InvalidKind`] / [`NamingError::InvalidProtocol`]
/// for unknown kind/protocol words.
pub fn parse(s: &str) -> Result<Parsed<'_>, NamingError> {
    if s.is_empty() {
        return Err(NamingError::NonCanonical("empty input"));
    }
    let chunks: Vec<&str> = s.split('/').collect();
    if chunks.iter().any(|chunk| chunk.is_empty()) {
        // Leading/trailing separators and `//` are all empty chunks.
        return Err(NamingError::NonCanonical("empty chunk"));
    }
    if !matches!(chunks.len(), 3 | 4) {
        return Err(NamingError::NonCanonical(
            "expected plane/aid/kind[/qualifier]",
        ));
    }
    if !chunks.iter().all(|chunk| valid_chunk_charset(chunk)) {
        return Err(NamingError::NonCanonical(
            "forbidden characters: emitted keys use only [A-Za-z0-9_/]",
        ));
    }
    // Slice destructure instead of indexing: the arity check above makes the
    // fallback arm unreachable, and no chunk access can panic.
    let (plane_word, aid_word, kind_word, qualifier_word) = match chunks.as_slice() {
        [plane_word, aid_word, kind_word] => (*plane_word, *aid_word, *kind_word, None),
        [plane_word, aid_word, kind_word, qualifier_word] => {
            (*plane_word, *aid_word, *kind_word, Some(*qualifier_word))
        }
        _ => {
            return Err(NamingError::NonCanonical(
                "expected plane/aid/kind[/qualifier]",
            ));
        }
    };
    let plane = match plane_word {
        "agents" => Plane::Agents,
        "keri" => Plane::Keri,
        _ => return Err(NamingError::NonCanonical("unknown plane root")),
    };
    validate_aid(aid_word)?;
    let kind: ResourceKind = kind_word.parse()?;
    if kind.plane() != plane {
        return Err(NamingError::NonCanonical(
            "kind does not belong to this plane",
        ));
    }
    let qualifier = match (kind, qualifier_word) {
        (ResourceKind::Mailbox | ResourceKind::Query, Some(qualifier)) => {
            Qualifier::Protocol(qualifier.parse::<Protocol>()?)
        }
        (ResourceKind::Presence | ResourceKind::Kel | ResourceKind::State, Some(qualifier)) => {
            validate_said(qualifier)?;
            Qualifier::Said(qualifier)
        }
        // Bare roots are exactly the keys without a qualifier chunk.
        (_, None) => Qualifier::Bare,
    };
    Ok(Parsed {
        aid: aid_word,
        kind,
        qualifier,
    })
}
