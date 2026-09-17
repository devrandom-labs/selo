//! The closed resource-kind vocabulary and its plane mapping.

use std::fmt;
use std::str::FromStr;

use crate::error::NamingError;

// clippy::redundant_pub_crate is a false positive here: it cannot see the
// `use crate::kind::Plane` import in parse.rs, but plain `enum` is a compile
// error. Crate-private — the plane is part of the key layout, not the public
// vocabulary.
#[expect(
    clippy::redundant_pub_crate,
    reason = "Plane is imported cross-module by parse.rs via the crate path"
)]
/// Which static plane a kind's keys live under: `agents` (presence and
/// messaging) or `keri` (KERI evidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Plane {
    /// The `agents` plane root.
    Agents,
    /// The `keri` plane root.
    Keri,
}

impl fmt::Display for Plane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Agents => "agents",
            Self::Keri => "keri",
        })
    }
}

/// The kind of a resource. Closed vocabulary, fixed lowercase kind words
/// (spec §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResourceKind {
    /// Agent-plane mailbox resources.
    Mailbox,
    /// Agent-plane query resources.
    Query,
    /// Agent-plane presence (liveliness) resources.
    Presence,
    /// Keri-plane key-event-log resources.
    Kel,
    /// Keri-plane current-state resources.
    State,
}

impl ResourceKind {
    /// The static plane root this kind's keys live under.
    #[must_use]
    pub(crate) const fn plane(self) -> Plane {
        match self {
            Self::Mailbox | Self::Query | Self::Presence => Plane::Agents,
            Self::Kel | Self::State => Plane::Keri,
        }
    }

    /// The lowercase kind word emitted in key expressions.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::Query => "query",
            Self::Presence => "presence",
            Self::Kel => "kel",
            Self::State => "state",
        }
    }
}

const KIND_WORDS: &str =
    "unknown resource kind: expected one of `mailbox`, `query`, `presence`, `kel`, `state`";

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResourceKind {
    type Err = NamingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mailbox" => Ok(Self::Mailbox),
            "query" => Ok(Self::Query),
            "presence" => Ok(Self::Presence),
            "kel" => Ok(Self::Kel),
            "state" => Ok(Self::State),
            _ => Err(NamingError::InvalidKind(KIND_WORDS)),
        }
    }
}
