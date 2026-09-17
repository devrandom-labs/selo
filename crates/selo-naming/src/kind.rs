//! The closed resource-kind vocabulary and its plane mapping.

use std::fmt;
use std::str::FromStr;

use crate::error::NamingError;

/// Which static plane a kind's keys live under: `agents` (presence and
/// messaging) or `keri` (KERI evidence). Crate-private — the plane is part of
/// the key layout, not the public vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Plane {
    /// The `agents` plane root.
    Agents,
    /// The `keri` plane root.
    Keri,
}

impl fmt::Display for Plane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("Plane::fmt")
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
    pub(crate) fn plane(self) -> Plane {
        todo!("ResourceKind::plane")
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("ResourceKind::fmt")
    }
}

impl FromStr for ResourceKind {
    type Err = NamingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        todo!("ResourceKind::from_str")
    }
}
