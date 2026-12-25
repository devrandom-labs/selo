# Selo Project Bindings

Selo follows [Patstack](skills/patstack/SKILL.md) and [`docs/high-level-design.md`](../docs/high-level-design.md).

## Board & Lanes

- **Repository:** `devrandom-labs/selo`
- **Project Board:** [Selo Project #7](https://github.com/orgs/devrandom-labs/projects/7)
- **Assignee:** `joeldsouzax`
- **Shared Host State:** `~/.local/state/harness/global` (active-lane slots `HARNESS_MAX_ACTIVE_LANES=2` and rolling 24h budget shared with sibling repos on this host).

| Lane | Board Workstreams | Owns |
| --- | --- | --- |
| `identity` | `Identity`, `Shared` | `crates/verify/`, `crates/core/`, `crates/schemas/`, `fuzz/` (`#![no_std]` + `alloc` / `wasm32` + SAID schemas) |
| `network` | `Network` | `crates/bombay/`, `crates/actors/`, `crates/store-conformance/`, `crates/node/`, `crates/kms-pkcs11/`, `crates/push/` (pure meshed Bombay, zero HTTP/Axum) |
| `edge` | `Edge` | `crates/gateway/`, `crates/dev/`, `crates/ffi/`, `crates/mobile/`, `crates/wasm/`, `packages/`, `apps/` |
| `nix` | `DevOps` | `flake.nix`, `flake.lock`, `nix/`, `justfile`, `.github/`, `deny.toml`, `ops/`, `rust-toolchain.toml`, `tools/` |

## Models

Selo shares the host's two-family model policy (`architecture/budget.sh`):
- Authoring lead: Claude Opus (`--model opus --effort high`) or Antigravity Gemini (`agy --model gemini-4-neon-high`) when set via `STEP_LEAD`.
- Cross-family R2/R3/Design reviews always pair the opposite model family (`claude` vs `agy`), reserving slots via `bash architecture/budget.sh reserve <claude|agy> <role> <model>`.
- Never include `Co-Authored-By: Claude` or `Generated with Claude Code` in commits or PR bodies.

## Verification Gates

1. `nix develop -c just local-gate` (`fmt`, `no_std`, `cargo test --workspace --all-targets`, `clippy -D warnings`, `rustdoc -D warnings`, and HLD §3.1 `cargo tree` dependency-isolation checks).
2. PR CI: `Nix Flake Check` (`.github/workflows/checks.yml` — aggregating `flake_shards` incl. `selo-antigame-selftest`, `fuzz_and_miri`, `kani`, and `mutants_in_diff`), `cargo-deny` (`.github/workflows/deny.yml`), and nightly full-baseline `mutants-sweep` (`.github/workflows/mutants.yml`).
