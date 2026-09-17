# selo

Canonical Zenoh key-expression naming for bombay-keri identities.

`selo-naming` maps KERI identities and their resources to stable, canonical
Zenoh key expressions — as pure, typed Rust with no Zenoh dependency.

## The mapping

Two static plane roots precede the variable AID (higher-variance chunks
belong at higher positions in Zenoh's canonical form):

| Key expression | Constructor |
|---|---|
| `agents/<aid>/mailbox/<protocol>` | [`key`] with `Resource::Mailbox(Protocol)` |
| `agents/<aid>/query/<protocol>` | [`key`] with `Resource::Query(Protocol)` |
| `agents/<aid>/presence/<said>` | [`key`] with `Resource::Presence(Said)` |
| `keri/<aid>/kel/<said>` | [`key`] with `Resource::Kel(Said)` |
| `keri/<aid>/state/<said>` | [`key`] with `Resource::State(Said)` |
| `agents/<aid>` / `keri/<aid>` | [`root`] — plane prefix scopes |
| `agents/<aid>/<kind>` (bare) | [`bare_key`] — subscription/policy scopes |
| `agents/<aid>/**`, `keri/<aid>/**` | `pattern` — wildcard scope patterns |

The root is a pure function of the AID: key rotation changes accepted signing
authority, never the namespace. A SAID qualifies a resource beneath the root;
it never replaces the AID root. Presence at `agents/<aid>/presence/<said>`
means an incarnation is online — it is not an identity assertion.

## Usage

```rust
use selo_naming::{key, parse, Aid, Protocol, Resource};

let aid = Aid::new("E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q")?;
let k = key(&aid, &Resource::Mailbox(Protocol::Http));
assert_eq!(
    k,
    "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox/http"
);

// `parse` accepts exactly the mapping's image — and nothing else.
let parsed = parse(&k)?;
assert_eq!(parsed.aid(), aid.as_str());
assert_eq!(parsed.kind(), selo_naming::ResourceKind::Mailbox);
# Ok::<(), selo_naming::NamingError>(())
```

## Guarantees

Every emitted key is canonical Zenoh (no empty chunks, no leading/trailing
`/`, no wildcards) and uses only `[A-Za-z0-9_/]` — it can never collide with
the adminspace, alias verbatim namespaces, or need canon disambiguation.
Distinct resources map to distinct keys; the qualifier-less bare root is a
proper prefix of every qualified key of the same kind. The laws are stated
in [`docs/naming.md`](docs/naming.md) and enforced by the test suite.

AID and SAID chunks are validated as exactly 44 base64url characters
(`[A-Za-z0-9_-]`) — shape only. Selector-code and cryptographic semantics
belong to the `cesr` crate; the Phase 2 transport adapter must re-validate
every key through Zenoh's typed constructors before it reaches the network.

## Development

The complete verification gate is `nix flake check -L` (build, tests,
formatting, clippy, docs, doctests) in a pinned Nix environment — Rust 1.96,
stable, edition 2024. Do not install toolchains with rustup or cargo.

```sh
nix develop -c cargo test --workspace   # fast loop
nix flake check -L                      # the gate
```

License: MIT OR Apache-2.0.
