# Zenoh key-expression naming for selo (bombay-keri)

Card #27 · Roadmap: "Identity and naming planes", ruling 7, Phase 2 step 1 · Status: normative for
the `selo-naming` crate. Transport wiring is out of scope until the KERI/Bombay contracts land.

## 1. Normative sources (retrieved 2026-09-17)

- **Zenoh Protocol Specification 1.0.0, "Key Expressions"** (spec.zenoh.io): a key expression is
  `/`-separated chunks; `chunk = 1*(unreserved / pct-encoded) / wild1 / wildN`;
  `unreserved = ALPHA / DIGIT / "-" / "_" / "." / "~" / "@" / "$"`; `pct-encoded = "%" HEXDIG HEXDIG`;
  `wild1 = "*"`, `wildN = "**"`. Canonical form: no trailing `/`, no empty chunks, total length ≥ 1
  character. No maximum length is specified.
- **Key Expressions RFC** (eclipse-zenoh/roadmap, rfcs/ALL): keys are non-empty UTF-8 chunks that
  cannot contain `*$?#`; wild chunks may be preceded and followed only by `/`; `$*` is the sub-chunk
  DSL wildcard; any chunk starting with `@` is a *verbatim* chunk (hermetic namespaces); the
  adminspace convention is `@`-rooted keys; canon rules collapse `**/**`→`**`, `$*$*`→`$*`, `$*`→`*`,
  and rewrite `**/*`→`*/**`; **non-canon forms are forbidden on the network** (routers drop the
  message and close the connection). Performance bias: higher-variance chunks belong at higher
  positions (left-to-right).
- **Zenoh access-control manual**: ACL = `rules` / `subjects` / `policies` + `default_permission`;
  rules select flows (`ingress`/`egress`), message classes (`put`, `delete`, `declare_subscriber`,
  `declare_queryable`, queries) and `key_exprs` patterns with `*` (exactly one chunk) and `**` (zero
  or more chunks) semantics; subjects match interfaces / certificate CNs / usernames — **not** KERI
  identities.
- **Workspace ROADMAP.md / DEPS.md**: the key layout in §2; naming planes (Bombay address = local
  incarnation; KERI AID = persistent identity; KEL = signed history; SAID = immutable content id;
  Zenoh key expression = routing name); "never infer identity from Zenoh presence"; "the stable
  Zenoh root derives from the AID".

**Stated gaps (facts only):** the allowed `protocol` values are not pinned by any retrieved source
(§10 OQ1); no maximum key-expression length exists in the Zenoh spec; AID/SAID selector-code
semantics are CESR's job, not this crate's (§4).

## 2. Key layout (roadmap-fixed, byte-exact)

```text
agents/<aid>/mailbox/<protocol>
agents/<aid>/query/<protocol>
agents/<aid>/presence/<incarnation-said>
keri/<aid>/kel/<event-said>
keri/<aid>/state/<establishment-event-said>
```

Two static plane roots: `agents` (presence and messaging) and `keri` (KERI evidence). Static chunks
precede the variable AID, matching Zenoh's left-to-right variance bias. The root `agents/<aid>` /
`keri/<aid>` is a pure function of the AID: key rotation changes accepted signing authority, never
the namespace. KEL-event and content SAIDs appear beneath the root; a SAID never replaces the AID
root. Presence via Zenoh liveliness at `agents/<aid>/presence/<incarnation-said>` means an
incarnation is online — not that the identity exists.

## 3. Mapping

One typed function: `(AID, resource kind, optional qualifier)` → validated canonical key expression.
"Optional" is kind-specific (the qualifier slot), fixed order, bounded arity:

| Kind | Qualifier type | String form |
|---|---|---|
| `mailbox` | `Protocol` | `agents/<aid>/mailbox/<protocol>` |
| `query` | `Protocol` | `agents/<aid>/query/<protocol>` |
| `presence` | `Said` (incarnation) | `agents/<aid>/presence/<said>` |
| `kel` | `Said` (event) | `keri/<aid>/kel/<said>` |
| `state` | `Said` (establishment event) | `keri/<aid>/state/<said>` |

Bare collection roots (`agents/<aid>/mailbox` — qualifier absent) are valid keys intended as
subscription/policy scopes. Whether they may be published to is §10 OQ2; `parse` accepts them.

## 4. Chunk laws

- **Aid / Said**: `^[A-Za-z0-9_-]{44}$` — CESR base64url, no padding, fixed width. This crate
  enforces *shape* only; selector-code and cryptographic semantics belong to the published `cesr`
  crate at Phase 2 wiring (stated gap, not hidden).
- **Protocol**: closed enum, lowercase: `http` | `tcp` (membership: §10 OQ1).
- **Kind words**: fixed lowercase `mailbox | query | presence | kel | state`.
- **Charset closure**: generated keys use only `[A-Za-z0-9_/]` — never `.` `~` `@` `$` `%`, never
  percent-encoding, DSL chunks, wildcards, or verbatim chunks. Consequence: generated keys cannot
  collide with the adminspace (`@…`), cannot alias verbatim namespaces, and never need canon
  disambiguation.

## 5. Laws (the test contract)

- **L1 Validity**: every emitted key is canonical and well-formed per §1 (no empty chunks, no
  leading/trailing `/`, length ≥ 1, charset within unreserved, no wildcards).
- **L2 Injectivity**: distinct tuples map to distinct keys.
- **L3 Round-trip**: `parse(key(t)) == t`; `parse` rejects non-canonical and foreign inputs
  (uppercase protocol, wildcard/DSL/verbatim characters, empty chunks, wrong arity, unknown kind,
  non-base64url AID/SAID).
- **L4 Prefix**: the qualifier-less key of `(aid, kind)` is a proper prefix of every qualified key of
  the same `(aid, kind)` — collection subscriptions work by construction.
- **L5 Root stability**: the root depends on the AID only; rotation and incarnation changes never
  alter it.
- **L6 Scopeability**: every emitted agent-plane key of `aid` has `agents/<aid>/` as its prefix and
  therefore matches the canon-valid pattern `agents/<aid>/**`; ditto `keri/<aid>/**`. Fixed-width
  AIDs make cross-boundary aliasing impossible (no chunk can span two planes/agents).
- **L7 Charset closure**: emitted keys ⊆ `[A-Za-z0-9_/]{1,}` (restates §4 as a testable law).
- **L8 Bounded arity**: exactly the schema arity per kind — zero or one qualifier chunk, never more.

## 6. Access-control analysis

- Zenoh subjects are non-KERI (cert CN / username / interface); mapping subject ↔ AID is an
  out-of-band adapter concern. Naming guarantees each agent's resources live under exactly two
  predictable per-agent prefixes (L6), which is what makes per-identity policies expressible at all.
- Recommended posture: `default_permission = deny`; explicit per-subject allow rules on
  `agents/<aid>/**` and `keri/<aid>/**`; separate rules per message class (`put`/`delete` for
  `mailbox`, queries for `query`/`kel`/`state`, liveliness for `presence`).
- Adminspace: agents' patterns cannot match `@`-rooted keys (L7); policies should still explicitly
  deny `@**` to agent subjects as belt-and-braces.
- Hermetic isolation via `@` verbatim chunks is *not* required while AIDs are fixed-width (L6 proof);
  revisit only if variable-length identifiers are ever admitted — that would void L6's argument.

## 7. Golden vectors

Shape vectors — syntactically valid base64url, no cryptographic meaning. Each is exactly 44 chars.

- `AID_A`  = `E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q`
- `AID_B`  = `Bf2IqWnbG0OXTLVdoBdAYgj5XHLmUEUPiSFTtcH5VvNM`
- `SAID_1` = `EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2`
- `SAID_2` = `EKjc9o7sVlngamJz3ZJDICPJZC8jFSxqPXJQxv9RbQaY`

Byte-exact expected keys:

1. `(AID_A, Mailbox, Http)` → `agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox/http`
2. `(AID_A, Query, Tcp)` → `agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/query/tcp`
3. `(AID_B, Presence, SAID_2)` → `agents/Bf2IqWnbG0OXTLVdoBdAYgj5XHLmUEUPiSFTtcH5VvNM/presence/EKjc9o7sVlngamJz3ZJDICPJZC8jFSxqPXJQxv9RbQaY`
4. `(AID_A, Kel, SAID_1)` → `keri/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/kel/EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2`
5. `(AID_A, State, SAID_1)` → `keri/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/state/EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2`
6. `(AID_A, Mailbox, ∅)` → `agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox`

Vectors 4 and 5 deliberately reuse `SAID_1` under two kinds — they must stay distinct (L2 across kinds).

## 8. Test plan (TDD; the four cross-cutting categories)

- **Sequence/protocol**: build → parse → rebuild chains over all vectors and generated tuples.
- **Lifecycle**: not applicable (pure functions, no state) — stated explicitly in the test module.
- **Defensive boundary** (the collision/rejection matrix): inject into every field: `/ * $ # ? @ . ~
  %` space, non-ASCII (`é`), pct-encoding (`%41`); AID/SAID lengths 0/43/45; protocol `HTTP`/`Http`/
  `ws`/empty; unknown kinds `mailboxes`/`KEL`/`kel` (trailing space); parse inputs:
  `agents//mailbox/http`, `agents/<aid>/mailbox/`, `/agents/<aid>/mailbox/http`,
  `agents/<aid>/mailbox/http/extra`, `agents/<aid>/*/http`, `agents/<aid>/mailbox/$*`,
  `@agents/<aid>/mailbox`, `keri/<aid>/kel/<said>` parsed as `state` (must fail). Bug-probe style:
  each test fails if the guard is missing.
- **Linearizability**: not applicable (no shared state) — stated.
- **Properties (proptest)**: L1–L8 as generator-backed properties with boundaries included (empty
  qualifier, charset edges `A/a/0/-/_`). A tiny test-side matcher (RFC semantics: `*` = one chunk,
  `**` = zero or more) validates L6 claims against RFC examples (`a/*/c` vs `a/b/c`, `a/**/b` vs
  `a/b`) before being used on generated keys.

## 9. Verification gate

`nix flake check -L` green (build, test, fmt, clippy, doc). Report exact commands and exit codes in
the PR body.

## 10. Open questions (blocked on humans — do not resolve in code)

- **OQ1 — protocol membership**: initial set `{http, tcp}` follows keripy's OOBI/direct schemes;
  not pinned by the roadmap. Adding a variant is a semver-minor change (no `#[non_exhaustive]`).
- **OQ2 — bare-kind publishability**: recommendation is subscription/policy roots only.
- **OQ3 — crate name**: `selo-naming` per repo-name authority; alternative `bombay-keri-naming`.
- **OQ4 — boundary re-validation**: the Phase 2 adapter MUST re-validate every key through zenoh's
  typed constructors; this crate stays zenoh-free by design.
