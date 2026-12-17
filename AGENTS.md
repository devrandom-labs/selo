# Working on Selo

This file holds every standing rule of `devrandom-labs/selo`. Read [`docs/high-level-design.md`](docs/high-level-design.md), [Patstack](.agents/skills/patstack/SKILL.md), and [project bindings](.agents/project.md) before editing or reviewing.

## Copyright Ownership & External Contributions (Non-Negotiable)

- 100% of copyright in `selo` belongs exclusively to **DevRandom (Joel DSouza)** under `AGPL-3.0-only` open-source distribution and DevRandom's exclusive commercial licensing rights.
- **Never merge, cherry-pick, or copy code from any external pull request or non-DevRandom contributor** without explicit confirmation from Joel (`joeldsouzax`) that a signed DevRandom Copyright Assignment Agreement is on file (see [CONTRIBUTING.md](CONTRIBUTING.md)).
- No commit or pull request text carries a Claude `Co-Authored-By` trailer or a "Generated with Claude Code" line.

## Architecture Laws (Non-Negotiable — HLD v2)

1. **Strict Two-World Crate Isolation (HLD §3.1):**
   - `crates/verify` (`selo-verify`) and `crates/core` (`selo-core`) MUST remain `#![no_std]` + `alloc` (`wasm32`-ready) with **zero** `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx`, or `jsonschema` dependencies.
   - `crates/bombay` (`selo-bombay`) MUST NOT depend on `axum`, `fjall`, `mnesis-postgres`, or `sqlx`.
   - `crates/node` (`selo-node`) runs pure meshed `bombay-rs` (`durable`, `remote`) and MUST NOT depend on `axum` or embed HTTP.
2. **Canonical `CesrFrame` Wire Law (HLD §3.2):** All KERI/CESR payloads inside Bombay RPCs travel as opaque validated `CesrFrame` bytes; never re-serialize canonical KERI JSON through `serde_json`.
3. **Durable-Before-Receipt & `Uncertain` Recovery (HLD §2.4):** Witnesses NEVER sign or emit an `rct` before durable sync (`synchronous_commit = on` in Postgres / `Durability::SyncAll` in Fjall). On `EntityError::Uncertain`, call `recover()` before signing or rejecting.
4. **Zero Hand-Rolling & First-Party Crate Reuse:** Reuse DevRandom's published `cesr-rs 0.12`, `cesr-stream 0.7`, `keri-events 0.6`, `keri-codec 0.10`, `keri-rs 0.1`, `mnesis 0.7` (`mnesis-fjall`, `mnesis-postgres`), and `bombay-rs 0.16`. Never hand-roll string `Aid`/`Said` wrappers, polled HIO escrow loops, or duplicate outbox/reminder machinery.
5. **Pre-1.0 Discipline (`0.x`):** Keep all crates on `0.x` until Joel conducts a full audit and explicitly approves `1.0.0`.
6. **Pinned Nix Tooling:** Run every Cargo, Rust, format, Clippy, and gate command inside `nix develop` (`just local-gate`, `just gate`).

## Lanes & Workflow

| Lane | Board Workstreams | Owns |
| --- | --- | --- |
| `identity` | `Identity`, `Shared` | `crates/verify/`, `crates/core/` |
| `network` | `Network` | `crates/bombay/`, `crates/node/` |
| `nix` | `DevOps` | `flake.nix`, `flake.lock`, `justfile`, `.github/`, `deny.toml`, `ops/` |

- Edit only your lane's files. Shared files (`Cargo.toml`, `Cargo.lock`, `AGENTS.md`, `README.md`, `docs/`, `architecture/`, `.agents/`) change in dedicated single-PR steps.
- Every step receives an independent fresh-session R2 review; cryptography, wire framing, custody, witness durability, or public API changes receive a cross-family R3 Council.
