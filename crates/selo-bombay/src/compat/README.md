# `src/compat/` — reserved for temporary compatibility code

This directory is **reserved** for isolated, ledger-tracked temporary
compatibility code created while an integration gap is being closed.

Rules (enforced by review, see CLAUDE.md):

1. **Ledger-tracked** — every file here must correspond to an entry in
   `docs/integration-gap-ledger.md` naming the upstream gap it works around
   and the concrete trigger for its removal.
2. **Private** — nothing in this directory may appear in this crate's public
   API. No `pub use`, no public types, no re-exports.
3. **No identity law** — KERI transition logic lives in `selo-core`;
   compatibility code adapts boundaries, it never decides domain outcomes.
4. **Contract-tested** — compatibility code is covered by contract tests that
   assert the exact upstream behavior it stands in for.
5. **Removable** — when the upstream replacement lands (pinned exact
   revision), the code and its ledger entry are deleted in the same change.

Currently empty: no compatibility code is required by the scaffold.
