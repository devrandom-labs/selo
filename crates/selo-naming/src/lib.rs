//! Canonical Zenoh key-expression naming for selo (bombay-keri) identities.
//!
//! A pure, dependency-light mapping from validated identity tuples to stable,
//! canonical Zenoh key expressions. Normative spec: `docs/naming.md`.
//!
//! # Layout
//!
//! ```text
//! agents/<aid>/mailbox/<protocol>     agents/<aid>/query/<protocol>
//! agents/<aid>/presence/<said>        keri/<aid>/kel/<said>
//! keri/<aid>/state/<said>
//! ```
//!
//! # Example
//!
//! ```
//! use selo_naming::{Aid, Protocol, Resource, ResourceKind, bare_key, key, parse};
//!
//! let aid = Aid::new("E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q")?;
//! let key = key(&aid, &Resource::Mailbox(Protocol::Http));
//! assert_eq!(key, "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox/http");
//!
//! let bare = bare_key(&aid, ResourceKind::Mailbox);
//! assert!(key.starts_with(&bare)); // collection subscriptions work by construction
//!
//! let parsed = parse(&key)?;
//! assert_eq!(parsed.aid(), "E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q");
//! # Ok::<(), selo_naming::NamingError>(())
//! ```
//!
//! This crate is deliberately free of any `zenoh` dependency: the Phase 2
//! transport adapter MUST re-validate every key through zenoh's typed
//! constructors at the boundary (spec §10 OQ4).

mod error;
mod id;
mod kind;
mod parse;
mod pattern;
mod protocol;
mod resource;
mod root;

pub use error::NamingError;
pub use id::{Aid, Said};
pub use kind::ResourceKind;
pub use parse::{Parsed, Qualifier, parse};
pub use pattern::{agent_scope, keri_scope};
pub use protocol::Protocol;
pub use resource::Resource;
pub use root::{Root, root};

/// The bare collection root of `(aid, kind)` — the qualifier-less key.
///
/// Example keys: `agents/<aid>/mailbox`, `keri/<aid>/kel`. It is a valid
/// subscription/policy scope and a proper prefix of every qualified key of
/// the same `(aid, kind)` (laws L4, L5).
#[must_use]
pub fn bare_key(aid: &Aid, kind: ResourceKind) -> String {
    format!("{}/{}/{}", kind.plane(), aid, kind)
}

/// Maps `(aid, resource)` to its canonical key expression.
///
/// Total on validated types: validation lives in the [`Aid`]/[`Said`]
/// constructors and the closed [`Protocol`]/[`ResourceKind`] enums, so no
/// invalid input is representable here. See [`bare_key`] for the
/// qualifier-less root of the same `(aid, kind)`.
#[must_use]
pub fn key(aid: &Aid, resource: &Resource) -> String {
    let kind = resource.kind();
    let qualifier = match resource {
        Resource::Mailbox(p) | Resource::Query(p) => p.as_str(),
        Resource::Presence(s) | Resource::Kel(s) | Resource::State(s) => s.as_str(),
    };
    format!("{}/{}/{}/{}", kind.plane(), aid, kind, qualifier)
}
