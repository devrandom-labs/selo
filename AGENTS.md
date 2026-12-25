# Working on Selo

This file holds every standing rule of `devrandom-labs/selo`. Read [`docs/high-level-design.md`](docs/high-level-design.md), [Patstack](.agents/skills/patstack/SKILL.md), and [project bindings](.agents/project.md) before editing or reviewing.

## Copyright Ownership & External Contributions (Non-Negotiable)

- 100% of copyright in `selo` belongs exclusively to **DevRandom (Joel DSouza)** under `AGPL-3.0-only` open-source distribution and DevRandom's exclusive commercial licensing rights.
- **Never merge, cherry-pick, or copy code from any external pull request or non-DevRandom contributor** without explicit confirmation from Joel (`joeldsouzax`) that a signed DevRandom Copyright Assignment Agreement is on file (see [CONTRIBUTING.md](CONTRIBUTING.md)).
- No commit or pull request text carries a Claude `Co-Authored-By` trailer or a "Generated with Claude Code" line.

## Architecture & Engineering Laws (Non-Negotiable — HLD v2)

1. **Strict Two-World Crate Isolation (HLD §3.1):**
   - `crates/verify` (`selo-verify`) and `crates/core` (`selo-core`) MUST remain `#![no_std]` + `alloc` (`wasm32`-ready) with **zero** `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx`, or `jsonschema` dependencies.
   - `crates/bombay` (`selo-bombay`) MUST NOT depend on `axum`, `fjall`, `mnesis-postgres`, or `sqlx`.
   - `crates/node` (`selo-node`) runs pure meshed `bombay-rs` (`durable`, `remote`) and MUST NOT depend on `axum` or embed HTTP.
   - **HTTP Boundary Law (`selo-gateway` & `bombay::http`):** All HTTP/REST/WebSocket ingress lives strictly in `selo-gateway` using Axum + standard `tower` / `tower-http` middleware layers (`TimeoutLayer`, `RequestBodyLimitLayer`, `ConcurrencyLimitLayer`, CORS, tracing) on `selo-gateway`'s `Router`, behind an edge proxy / ingress controller for TLS and L4/header slowloris termination. `bombay::App::serve` and `bombay::App::serve_client_ingress` are strictly thin `axum::serve` bridges — **NEVER** add custom HTTP/1.1 parsers, custom `AsyncRead`/`AsyncWrite` connection guards, or hand-rolled HTTP timeout state machines in `bombay::http` or `selo-gateway`.
2. **Canonical `CesrFrame` Wire Law (HLD §3.2):** All KERI/CESR payloads inside Bombay RPCs travel as opaque validated `CesrFrame` bytes; never re-serialize canonical KERI JSON through `serde_json`.
3. **Durable-Before-Receipt, Authoritative-Fact Conservation & `Uncertain` Recovery (HLD §2.4):**
   - Witnesses NEVER sign or emit an `rct` before durable sync (`synchronous_commit = on` in Postgres / `Durability::SyncAll` in Fjall).
   - Once Selo obtains an authoritative typed outcome from verification, storage, custody, or transport, no layer may erase or misclassify it (`clippy::map_err_ignore = "deny"` rejects wildcard `Result::map_err` conversions).
   - Disconnect/timeout uncertainty (`EntityError::Uncertain`) is never reported as proven non-execution; always call `recover()` before signing or rejecting.
4. **Zero Hand-Rolling, Audited Crypto Standards & Secret Hygiene ([ponytail](.agents/skills/ponytail/SKILL.md)):** Reuse DevRandom's published `cesr-rs 0.13+`, `cesr-stream 0.8+`, `keri-events 0.7+`, `keri-codec 0.11+`, `keri-rs 0.2+`, `mnesis 0.8+` (`mnesis-inmemory`, `mnesis-fjall`, `mnesis-postgres`), and `bombay-rs 0.22+`, plus audited `no_std` RFC/RustCrypto crates (`hpke` RFC 9180 with `XWing`, `argon2`, `hkdf`, `aes-gcm`, `zeroize`, `secrecy`, `subtle`). Never hand-roll string `Aid`/`Said` wrappers, KDF/nonce/AEAD framing, polled HIO escrow loops, or duplicate outbox/reminder machinery. Wrap all private keys, seeds, and shared secrets in `ZeroizeOnDrop` / `SecretBox`, use `ConstantTimeEq` for secret comparisons, normalize ECDSA P-256 signatures to low-$S$ when signing, and NEVER key deduplication, escrow, or receipt uniqueness on raw signature bytes (always key on canonical `(aid, sn, event_said)` or `command_id` / `envelope_said`).
5. **Strict Naming, Module-Scope Imports & No `bool` Policy/Authority:**
   - Never encode semantic state, policy, or authority in a `bool`; use closed domain enums (e.g., `WakeClass`) and typestate/validated constructors everywhere.
   - Keep all `use` statements at module scope (`no-inline-use.yml`) and ban vague/mechanic names (`Manager`, `Handler`, `Helper`, `Utils`, `Thing`, `Data`, `Process`, `Fold`, `Fact`, `Boundary`, `Installation`, `Incarnation` — `bombay-banned-names.yml`) everywhere, including private and test code.
   - Hidden DTOs only go down: extract named domain types instead of tuple parameter packing, `pub fn -> Result<(A, B), E>`, tuple struct/enum fields, 3+ closure callbacks, 3+ single-letter type parameters, or `clippy::type_complexity` / `clippy::too_many_arguments` suppressions.
6. **Zero Leaked Oracle Jargon & Locked 4-Target DX (HLD §8):** Never leak `keripy` implementation jargon (`Habery`, `Kevery`, `Hevery`, `Tevery`, `Baser`, `Doist`, `Doer`, `PSE`, `PWE`) into public APIs, types, or docs. Keep public ergonomics aligned with the four target DX flows in [`docs/high-level-design.md`](docs/high-level-design.md) §8.
7. **Mandatory Defect-Inversion Proofs & Layered Verification:**
   - Every new security, durability, custody, or architecture guard or regression test MUST be proven to fail when the guarded defect is simulated (invert/break the guard, observe the test fail, restore) before merge.
   - Never place mutations inside `assert!` / `debug_assert!`.
   - Prove pure protocol, crypto, and parser invariants at Layer 0–2 (`#![no_std]`, `proptest`, `cargo-fuzz`, `Miri`, `wasm32`) and reuse shared test fixtures before adding heavy live-transport harnesses.
8. **Pre-1.0 Discipline (`0.x`):** Keep all crates on `0.x` until Joel conducts a full audit and explicitly approves `1.0.0`. While `0.x`, breaking public Rust API restructurings that replace tuples, hidden DTOs, or awkward boundaries with clean named domain types are pre-authorized without pausing on `needs-joel` (use `feat!:` / `refactor!:`, obtain R3 Council review, and preserve semantic test assertions).
9. **Pinned Nix Tooling:** Run every Cargo, Rust, format, Clippy, `ast-grep`, and gate command inside `nix develop` (`just local-gate`, `just gate`).
10. **Pure Bombay Actor Law, Zero Escape & Upstream First (`no-actor-escape.yml`, `error[actor-purity-ratchet]`, `error[god-file]` — Zero `Design:` Bypass):**
    - `selo-bombay` and `selo-node` MUST run strictly on real Bombay primitives (`#[bombay::actor]` / `#[bombay::actor(remote)]` with `CallContext` & `ReplyHandle`, `StartupContext` & `Entities<A>`, `KeyedPool` with `.expose_keyed()` & `EvictIdleLru`, `FifoPool`, `DynamicSupervisor`, `Topic`, `MnesisOutbox`, `MnesisReminders`, `StoreFaultEscalation`, and `Service<Op, U>`).
    - Escaping actor mailboxes with `Arc<dyn *Port>`, `Pin<Box<dyn Future>>`, manual `impl RemoteActor`, raw `tokio::spawn` hosts wrapping `RunningApp`, per-entity `Mutex`/`RwLock` lock tables, `mpsc`/`oneshot` brokers, or `> 1,000` non-test production line monoliths is mechanically rejected (`no-actor-escape.yml`, `error[actor-purity-ratchet]`, `error[god-file]`).
    - Every `crates/node/` card's `## Design` MUST include an explicit `## Actor & Supervision Tree` table (`Actor / Entity | Owned State | Bombay Primitive | I/O Service Seam | Failure & Retirement Law`).
    - **Cross-Repo `upstream-request` Protocol (`selo` ↔ `bombay`):** Whenever `bombay-rs` lacks a required actor/remote/entity capability, NEVER invent a workaround in `selo`. File a domain-neutral `upstream-request` (`Candidate`) issue in `devrandom-labs/bombay` (zero Selo jargon), link native GitHub cross-repo `blockedBy`, and exit `STEP blocked devrandom-labs/bombay#<N>` until `release-plz` publishes the upstream `bombay-rs` release.

## Lanes & Workflow

| Lane | Board Workstreams | Owns |
| --- | --- | --- |
| `identity` | `Identity`, `Shared` | `crates/verify/`, `crates/core/`, `crates/schemas/`, `fuzz/` |
| `network` | `Network` | `crates/bombay/`, `crates/actors/`, `crates/store-conformance/`, `crates/node/`, `crates/kms-pkcs11/`, `crates/push/` |
| `edge` | `Edge` | `crates/gateway/`, `crates/dev/`, `crates/ffi/`, `crates/mobile/`, `crates/wasm/`, `packages/`, `apps/` |
| `nix` | `DevOps` | `flake.nix`, `flake.lock`, `nix/`, `justfile`, `.github/`, `deny.toml`, `ops/`, `rust-toolchain.toml`, `tools/` |

- Edit only your lane's files. Shared files (`Cargo.toml`, `Cargo.lock`, `AGENTS.md`, `README.md`, `docs/`, `architecture/`, `.agents/`) change in dedicated single-PR steps that merge before dependent lane work.
- **Holistic Upfront `## Design` & Execution-Mode Selection:** Any card introducing a domain concept, restructuring a module/layer, or containing more than one `logic` step requires one complete upfront `## Design` section (exact Rust `struct`/`enum`/`trait` signatures and `Cargo.toml` dependencies — never interim callback-soup or generic-erasure wrappers) reviewed by two read-only model families before Step 1. Cross-crate restructures or shared-contract changes run holistically in an owner session rather than micro-sliced across lanes.
- **Independent Review & Public PR Gate:** The author of a change never reviews it. Every step receives an independent fresh-session R2 review; cryptography, wire framing, custody, witness durability, or public API changes receive a cross-family R3 Council. Run `nix develop -c just local-gate` and `ast-grep scan crates/`, push, file/update the PR, enable `gh pr merge <pr> --squash --auto --match-head-commit <head>`, and let required CI gate merge. Never bypass rules, force-push `main`, or weaken an existing test oracle (`needs-joel`).
