# CLAUDE.md

Guidance for AI coding agents working in this repository.

## What this is

**Selo** is the **KERI identity layer** of the devrandom stack: a
runtime-independent, strongly typed KERI identity domain — controller
authority, witnesses, watchers, custody, delegation, receipts, duplicity
judgments, OOBI evidence, and canonical Zenoh naming — as platform-agnostic
Rust crates shared by full-node actors and edge clients. KERI AIDs are the
identity plane; Bombay addresses, entity IDs, Mnesis stream identifiers,
SAIDs, and Zenoh names are distinct routing, content, incarnation, and
transport identifiers and are never conflated.

Workspace layout and dependency direction:

```
selo-bombay   (runtime composition: actors, admission, delivery, Zenoh, relay)
     │  depends on ↓
selo-mnesis   (durability: aggregates/commands/events/replay on Mnesis)
     │  depends on ↓
selo-core     (no_std-capable KERI domain: state algebra, kevery verdicts,
               receipts, custody contracts, OOBI types, naming, errors)
selo-naming   (AID-rooted, injective Zenoh naming and parsing laws — see docs/naming.md)
```

- **selo-core owns KERI semantics**: state algebra, kevery classification,
  evidence, and custody *contracts* — not device key storage, which is the
  SDK's job. Runtime-neutral: no clocks, tasks, channels, or storage in core.
- **selo-mnesis owns durability** (Mnesis 0.3.1). **selo-bombay owns runtime
  composition** and integrates Bombay from **current source at exact revision
  `1881950e`** per standing direction — never the published `bombay-rs`
  0.1.0 artifact.
- **Host-owned KERI concerns** (upstream provides nothing here — gap G-09 in
  `docs/bombay-integration-status.md`): KEL storage, OOBI resolution, escrow,
  duplicity evidence, witness-receipt accumulation, witness networking.

## Verified upstream dependencies (2026-09-17 — see `docs/dependency-contracts.md`)

- `cesr-rs` 0.11.x — package name `cesr-rs`, **library import name `cesr`**.
  The bare `cesr` name on crates.io is an unrelated **yanked** crate.
- `keri-events` 0.4.0 — `MessageType` is exactly `{Icp, Rot, Ixn, Dip, Drt,
  Rct}`; TEL/`Exn` vocabulary is HEAD-only (gap G-08).
- `keri-codec` 0.8.0 — enable its `alloc` feature: `cesr-stream` 0.6.0 does
  **not** compile featureless; `keri-codec/alloc` forwards
  `cesr-stream/alloc`.
- `keri-rs` 0.0.14 — published sans-IO `KeyState` fold. **Open decision D1**
  (`docs/domain-model.md`): adopt it vs own the fold in selo-core. Do not
  adopt it without human ratification.
- `mnesis` 0.3.1; `thiserror` 2.0.18 (`default-features = false`).

Bombay-family dependencies stay unwired in `selo-core`/`selo-mnesis`; they
enter only through `selo-bombay` in the integration wave.

## Design documents (read before architecture work)

- `docs/domain-model.md` — canonical vocabulary, KEL state algebra, the
  nine-way `KeveryVerdict` sum, typed error sums, public type proposals, open
  decisions D1–D6.
- `docs/dependency-contracts.md` — pinned upstream APIs, tarball parity,
  promotion gates.
- `docs/bombay-integration-status.md` — capability table + gap register
  G-01–G-09.
- `docs/naming.md` — Zenoh naming laws.

## Working method: cards-driven + TDD

This project is **GitHub-project-cards-driven with test-driven development**. Do
not freelance work.

1. **Start from a card.** All work is scoped by GitHub issues ("cards") on this
   repo's project board, organized into milestones. Pick the next unblocked
   card; reference its number in branches, commits, and PRs. Every branch name
   includes its card number.
2. **Test first.** Every code change is test-driven — write the failing test,
   watch it fail, then implement to green.
3. **Keep `README.md` a user-facing public-API document — maintain it per
   *card*, not per *commit*.** Card numbers, per-module test narratives, and
   internal progress live in commits/PRs, never the README.
4. **`nix flake check` is the single gate** (build + clippy + fmt + tests),
   mirroring the sibling `bombay`/`nexus` repos.
5. **No Claude/Anthropic attribution** in commit messages or PR bodies (no
   `Co-Authored-By` trailer, no "Generated with" line).

### Checking cards — use `gh`

Use the **`joeldsouzax`** account (`gh auth status` should show it active; if
not, `gh auth switch --user joeldsouzax`).

```bash
gh issue list --repo devrandom-labs/<this-repo> --state open
gh issue view <N> --repo devrandom-labs/<this-repo>
```

The Status field on the board is **Todo / In Progress / Done**.

## Engineering rules (distilled from the nexus project)

This repo holds the **same hygiene bar** as `nexus`/`bombay` — the "god-level"
clippy config, adopted verbatim once code lands. In nexus each rule "exists
because of a real bug found in this codebase." They are non-negotiable.

**0. Facts only — no assumptions, no opinions.** If you don't know, say so and
research it. No "I think / cleaner / feels better." Technical claims about
algorithms, concurrency, or crypto must cite a primary source. Uncertainty is a
fact: state it rather than collapsing it into confidence.

**1. Atomicity.** Any operation doing 2+ store calls (multi-key reads,
read-then-write) must share one transaction/snapshot. Derived state
(projections, snapshots) is best-effort and re-derivable; it must never block
event persistence.

**2. Arithmetic safety.** No bare arithmetic in production — use
`checked_add`/`checked_sub`, return `Err` on overflow. `saturating_add` is
banned. `debug_assert` is NOT a safety check — use a runtime check for anything
that would corrupt data.

**3. Error handling.** One variant = one failure domain. Never erase typed
errors into `Box<dyn Error>` when callers match on them; never discard the
original with `|_|` (wrap via `#[source]`/`#[from]`). Unknown values are
`Option`, not sentinels. Overflow/limit errors must NOT reuse a retry-eligible
code like `Conflict`. All error types use `thiserror`. No `#[non_exhaustive]`
on enums. Validate at each crate boundary.

**4. API design.** No unused generics/associated types (YAGNI). Internal wire
helpers are `pub(crate)`, not `pub`. `#[doc(hidden)]` is not access control —
test-only methods are `#[cfg(test)]`/`#[cfg(feature = "testing")]`. Panics are
for programmer bugs, never capacity/data limits (return `Result`).
`new_unchecked` means no validation; if it `assert!`s, it's `new`.

**5. Concurrency.** `Relaxed` ordering requires a structural proof, not a
comment. Make the invariant self-contained with `Acquire`/`Release` or a mutex.

**6. Functional-first, allocate-last.** Prefer combinators over imperative
`if`/`match` for simple data flow. Lazy over eager. Borrow before own; justify
every `clone`/`to_string`/`Box::new` in a hot path. `let ... else` over
`if let ... else { return }`. All `use` at the top of the file.

**7. Testing — the 4 cross-cutting categories come first** (with TDD, write them
failing first): (1) Sequence/Protocol — multi-step interactions on the same
object; (2) Lifecycle — create/close/corrupt/reopen; (3) Defensive boundary —
inputs that violate an upstream crate's guarantees; (4) Linearizability/
isolation — concurrent readers+writers with snapshot-consistency assertions.

**8. Test quality.** Calls the actual SUT (don't reimplement prod logic and test
the reimplementation). Can actually fail. Asserts the *specific* correct value
(`assert_eq!`, not `contains`). "Concurrent" tests use real overlap
(`tokio::spawn` + `Barrier`). Proptest ranges include boundaries. Bug-probe
tests FAIL when the bug exists.

**Shared conventions:** Rust edition 2024; **stable Rust only** (so non-Nix users
can build with plain `rustup`); conventional commits with scope; dual
MIT OR Apache-2.0; workspace dependencies declared once in root
`[workspace.dependencies]`; `nix flake check` is the one CI gate. Adopt
`cargo-hakari` (workspace-hack) as nexus does.

## Architectural decisions — measure, question, decide (principal-engineer bar)

Refactors and design are not "make it compile cleaner." Every load-bearing
design choice must be **surfaced, measured, and decided against the real
target** — not inherited by default. (Nexus's rule 9, carried over verbatim in
spirit: it exists because a silent denormalization once stored a full second
copy of every event and the cost was never stated or measured.)

- **Don't take the premise (or the existing design) at face value.** A task that
  says "this is bloated / badly designed" is a hypothesis to verify, not a fact
  to execute. Measure first, then report the honest reframe.
- **Surface the implicit load-bearing decision.** Every layer hides one or two
  choices that dominate its cost/behavior. Make them explicit in code + docs; a
  silent architectural trade is a defect even when the code "works."
- **Measure the fork, don't assert it.** A design fork ("copy vs pointer",
  "denormalize vs normalize", "full zenoh vs zenoh-pico", "liveliness vs
  heartbeat") ships with data attached. Benchmark it. "Facts only" (rule 0)
  applies to *design* tradeoffs, not just APIs.
- **Weight by the real target: IoT / mobile-first.** Decide by the *primary*
  deployment's binding constraint (flash-write, storage, battery, intermittent
  connectivity on-device), not the convenient server/default case. Ask "what
  does this cost on the constrained device, and is the benefit even used there?"
- **Make genuine either-way forks configurable, with a safe default.** When two
  real deployments have opposite optima, expose a knob rather than hardcoding one
  — and keep the default safe / least-surprising.
- **A "keep it as-is" conclusion is legitimate — but only once measured.** The
  answer can be "the existing design is right," but you must have the numbers and
  the explicit rationale, not a shrug.
