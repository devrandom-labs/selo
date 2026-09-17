//! # selo-bombay — Selo runtime composition over Bombay
//!
//! The one semantic owner of Selo-specific runtime composition: wiring Selo's
//! identity domain into Bombay's actor runtime, Mnesis persistence adapters,
//! and the OOBI/relay application services.
//!
//! ## Ownership boundary
//!
//! **Bombay owns the runtime.** This crate composes Bombay capabilities; it
//! never recreates them. The following are Bombay-owned and must be reused,
//! never re-implemented here:
//!
//! - actor execution, mailboxes, and address spaces;
//! - entity activation, lifecycle, and the entity runtime;
//! - fences, drain, passivation, and forced retirement;
//! - timers, supervision, and observation.
//!
//! Selo adds only what is Selo-specific: admission policy for KERI
//! operations, custody adapters for device key stores, OOBI resolution
//! services, and the relay of committed Mnesis events into the runtime.
//!
//! ## Compatibility code (`src/compat/`)
//!
//! Temporary integration code will live in the private `src/compat/`
//! directory (currently reserved, see its README), tracked in the
//! integration-gap ledger, covered by contract tests, and removed when its
//! upstream replacement lands. It is **never** part of the public API and
//! never contains KERI transition logic — identity law stays in
//! [`selo-core`].
//!
//! [`selo-core`]: ../selo_core/index.html

#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

/// Application services: Selo-facing admission, custody adapters, OOBI
/// resolution, and committed-event relay composed over Bombay capabilities.
pub mod application {}

/// Mapping: Selo aggregates and commands expressed as Bombay entity
/// operations, keeping one direction of translation per boundary.
pub mod mapping {}
