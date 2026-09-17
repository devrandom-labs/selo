//! The per-kind qualified resource sum.

use crate::id::Said;
use crate::kind::ResourceKind;
use crate::protocol::Protocol;

/// A fully qualified resource target: kind + kind-specific qualifier.
///
/// The qualifier slot is fixed per kind (spec §3) — protocols for messaging
/// and queries, SAIDs for presence and KERI evidence — so illegal
/// combinations are unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Agent-plane mailbox, qualified by transport protocol.
    Mailbox(Protocol),
    /// Agent-plane query surface, qualified by transport protocol.
    Query(Protocol),
    /// Agent-plane presence, qualified by the incarnation SAID.
    Presence(Said),
    /// Keri-plane key event log, qualified by the event SAID.
    Kel(Said),
    /// Keri-plane current state, qualified by the establishment-event SAID.
    State(Said),
}

impl Resource {
    /// The kind half of this resource.
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        match self {
            Self::Mailbox(_) => ResourceKind::Mailbox,
            Self::Query(_) => ResourceKind::Query,
            Self::Presence(_) => ResourceKind::Presence,
            Self::Kel(_) => ResourceKind::Kel,
            Self::State(_) => ResourceKind::State,
        }
    }
}
