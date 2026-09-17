//! # selo-mnesis — the Mnesis mapping plane
//!
//! The one semantic owner of the mapping between Selo identity aggregates and
//! the Mnesis persistence engine: how Selo commands, state, and events map
//! onto Mnesis streams, and how durability facts flow back.
//!
//! ## Ownership boundary
//!
//! **Mnesis owns persistence.** This crate maps onto Mnesis contracts; it
//! never reimplements, wraps, or hides Mnesis's own semantics:
//!
//! - **Persistence and durability** — Mnesis owns write-ahead durability,
//!   committed positions, and what "committed" means. [`mapping`] translates
//!   Selo types into Mnesis commands/events; it never invents a second
//!   durability notion.
//! - **Optimistic concurrency** — conflict and retry semantics are Mnesis's;
//!   [`reconstruction`] consumes Mnesis's committed stream as the sole source
//!   of truth for rebuilding Selo state.
//! - **Replay** — replay is Mnesis's replay, invoked through its contract;
//!   this crate never reorders, filters, or interprets events mid-replay.
//!
//! [`mapping`] and [`reconstruction`] are the only surfaces; both stay
//! pure-mapping and depend on [`selo-core`] types plus the `mnesis` crate.
//!
//! [`selo-core`]: ../selo_core/index.html

#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

/// Command/event translation: Selo aggregates and commands mapped to Mnesis
/// stream commands; Mnesis committed events mapped back to Selo state inputs.
pub mod mapping {}

/// State reconstruction: replaying a Mnesis committed stream through Selo
/// transitions to rebuild aggregate state, including partial-stream edges.
pub mod reconstruction {}
