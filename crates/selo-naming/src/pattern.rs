//! Wildcard scope patterns.
//!
//! These are **patterns, not keys** — they contain Zenoh wildcards (`**`) and
//! must never be emitted by [`key`](crate::key) or accepted by
//! [`parse`](crate::parse). They are for subscriptions and ACL rules (law L6).

use crate::id::Aid;

/// The agent-plane scope pattern: `agents/<aid>/**`.
#[must_use]
pub fn agent_scope(aid: &Aid) -> String {
    format!("agents/{aid}/**")
}

/// The keri-plane scope pattern: `keri/<aid>/**`.
#[must_use]
pub fn keri_scope(aid: &Aid) -> String {
    format!("keri/{aid}/**")
}
