# Selo Project Bindings

Selo follows [Patstack](skills/patstack/SKILL.md) and [`docs/high-level-design.md`](../docs/high-level-design.md).

## Board & Lanes

- **Repository:** `devrandom-labs/selo`
- **Project Board:** [Selo Project #7](https://github.com/orgs/devrandom-labs/projects/7)
- **Assignee:** `joeldsouzax`
- **Shared Host State:** `~/.local/state/harness/global` (active-lane slots `HARNESS_MAX_ACTIVE_LANES=2` and rolling 24h budget shared with sibling repos on this host).

| Lane | Board Workstreams | Owns |
| --- | --- | --- |
| `identity` | `Identity`, `Shared` | `crates/verify/`, `crates/core/` (`#![no_std]` + `alloc` / `wasm32`) |
| `network` | `Network` | `crates/bombay/`, `crates/node/` (pure meshed Bombay, zero HTTP/Axum) |
| `nix` | `DevOps` | `flake.nix`, `flake.lock`, `justfile`, `.github/`, `deny.toml`, `ops/` |

## Models

Selo shares the host's two-family model policy (`architecture/budget.sh`):
- Authoring lead: Claude Opus (`--model opus --effort high`) or Antigravity Gemini (`agy --model gemini-4-neon-high`) when set via `STEP_LEAD`.
- Cross-family R2/R3/Design reviews always pair the opposite model family (`claude` vs `agy`), reserving slots via `bash architecture/budget.sh reserve <claude|agy> <role> <model>`.
- Never include `Co-Authored-By: Claude` or `Generated with Claude Code` in commits or PR bodies.

## Verification Gates

1. `nix develop -c just local-gate` (`fmt`, `no_std`, `cargo test --workspace --all-targets`, `clippy -D warnings`, `rustdoc -D warnings`, and HLD §3.1 `cargo tree` dependency-isolation checks).
2. PR CI: `Nix Flake Check` (`.github/workflows/checks.yml`) and `cargo-deny` (`.github/workflows/deny.yml`).
