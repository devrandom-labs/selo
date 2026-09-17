//! # selo-core — pure KERI identity semantics
//!
//! The one semantic owner of KERI identity law in the Selo stack: key event
//! logs, key state transitions, receipts, duplicity judgments, delegation,
//! custody contracts, witness and watcher evidence, and OOBI types — all as
//! closed typed algebras over the published CESR/KERI plane.
//!
//! ## Ownership boundary
//!
//! `selo-core` contains **only** KERI identity semantics. It never depends
//! on, and never names, any of the following planes:
//!
//! - **Bombay** — actor execution, mailboxes, activation, fences, drain,
//!   passivation, timers, supervision, and observation belong to Bombay and
//!   are composed in [`selo-bombay`], not here.
//! - **Mnesis** — persistence, optimistic concurrency, replay scheduling,
//!   committed positions, and durability belong to Mnesis and are mapped in
//!   [`selo-mnesis`], not here.
//! - **Zenoh** — transport naming planes are distinct from KERI identity;
//!   [`naming`] describes identity-derived names, it never performs IO.
//! - **Tokio / any async runtime** — this crate is synchronous by law.
//! - **Storage, networking, device key stores** — pure computation only:
//!   every transition is a total mapping `(state, input) -> (state, outputs)`.
//!
//! [`selo-bombay`]: ../selo_bombay/index.html
//! [`selo-mnesis`]: ../selo_mnesis/index.html
//!
//! ## Dependency plane
//!
//! Built on the published `WebOfTrust` CESR/KERI crates: `cesr-rs` 0.11.0
//! (library import name `cesr`), `keri-events` 0.4.0 (`MessageType` variants
//! `Icp`, `Rot`, `Ixn`, `Dip`, `Drt`, `Rct`), and `keri-codec` 0.8.0 (canonical
//! event encoding and
//! CESR message framing). All three are declared `default-features = false`
//! with the `alloc` feature so the whole plane stays `no_std`-capable; the
//! `std` feature is the host default.

#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

/// Controller authority: identifier lifecycle, signing-threshold law, and the
/// controller's view of its own key event log.
pub mod controller {}

/// Custody contracts: who holds signing authority, when custody transfers are
/// lawful, and what rejection must return.
pub mod custody {}

/// The domain root error sum: one actionable error vocabulary per plane.
pub mod error {}

/// Key event log semantics: establishment and non-establishment events,
/// state transitions, verification, and recovery from partial logs.
pub mod kel {}

/// Kevery: classification and validation of received key events and the
/// nine-way verdict algebra that classifies every outcome, including
/// duplicity and out-of-order evidence.
pub mod kevery {}

/// Identity-derived naming: deterministic name planes derived from AIDs.
/// Pure mapping only — this module never performs IO and never touches a
/// transport's own naming semantics.
pub mod naming {}

/// OOBI (out-of-band introduction) evidence types: URL resolution requests
/// and the typed facts they may lawfully establish.
pub mod oobi {}

/// Watcher semantics: independent observation of witness-backed logs and
/// evidence-retaining reconciliation of disagreement.
pub mod watcher {}

/// Witness semantics: receipt collection, witness pools, and the typed
/// facts witness receipts establish.
pub mod witness {}
