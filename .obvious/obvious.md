# selo — obvious agent guide

## Repo status: empty (scaffold baseline)

`devrandom-labs/selo` is **currently empty** — it contains no application
code. At the time this contract was written, the repository held exactly one
tracked file:

- `CLAUDE.md` — the repo's own guidance document (working method, engineering
  rules, architectural-decision bar). It describes the *intended* future
  design of the project — referred to therein as "bombay-keri", the KERI
  identity layer — as plans, not shipped code. The repository itself is named
  `selo`; the CLAUDE.md project name and the repo name do not match, and only
  the repo name is authoritative on GitHub.

Verified absent at scan time:

- no dependency manifests (no `Cargo.toml`, `package.json`, `go.mod`,
  `pyproject.toml`, `Gemfile`, or equivalent)
- no build files (no `Dockerfile`, Compose file, `Makefile`, or Nix flake)
- no source code, no tests, no CI config
- no runnable app, services, ports, or environment variables

## What this guide deliberately omits

Because nothing has been built yet, this guide makes **no stack claims and
lists no commands or ports** — there is nothing verified to document. The
stack, commands, codebase map, and local-verification steps will be filled in
by the **next setup run** after this repository contains actual code and a
live dev stack has been brought up and verified against it.

Sibling files `codebase-map.md` and `skills/local-dev/SKILL.md` were
intentionally not generated for the same reason: there is no code to map and
no local dev to record.

## Pointers

- `CLAUDE.md` — read before implementing anything here; it defines the
  working method (cards-driven, TDD) and the engineering rules.
- `.obvious/config.yml` — repo policy for obvious workers (default branch,
  merge method).
