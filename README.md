# selo

KERI identity domain and canonical Zenoh naming for Selo.

`selo-naming` maps KERI identities and their resources to stable, canonical
Zenoh key expressions — as pure, typed Rust with no Zenoh dependency.

`selo-kel` is the direct runtime-neutral KEL acceptance path. It stores each
raw signed candidate under its command ID, rehydrates the accepted KEL from
Mnesis, checks the candidate against the current KERI key state, and commits
the accepted event, command marker and outgoing intent in one Mnesis atomic
multi-stream append. A competing signed event remains as raw evidence after
losing the accepted-head compare-and-swap. The marker binds the AID, event
SAID, exact wire and intent hash so a caller can reconcile an uncertain
append. A repeated delivery of the same command returns
`ReceiveOutcome::PreviouslyCommitted` without another accepted fact or intent.
`deliver_intent` reads the committed outbox and its exact accepted-command
marker, revalidates the AID's complete accepted KEL and checks that the
marker names an accepted wire fact before invoking an external sink. It
passes the stable command ID as its idempotency key, and appends a named
`selo.intent.delivered` receipt only after the sink acknowledges. A lost sink
reply can cause another invocation, so the sink must deduplicate that key.
Neither a mailbox send nor an accepted actor turn is a durable effect receipt.

`receive_or_park` retains a signed KEL candidate that lacks its accepted
predecessor. `PriorLogWorker::poll` reads bounded committed `$all` batches,
rebuilds its exact missing-prior index after restart, and re-drives only the
command whose AID and KERI sequence gained accepted evidence. Its cursor is
in memory between polls; an optional Mnesis projection checkpoint saves it
atomically with the active prior index. Absent or stale checkpoints cause a
new worker to replay the committed log. The selected evidence
contract and remaining evidence families are in
[`docs/escrow-contract.md`](docs/escrow-contract.md).

For a threshold controller proposal, `assemble_controller_shares` reads raw
share frames already retained through separate `accept_candidate` command
observations. It requires the same AID and byte-identical signed body, removes
exact duplicate signatures, and emits one deterministic V1 controller group.
The caller submits that merged frame under a distinct aggregate command ID;
the ordinary KEL decision still verifies the threshold and the atomic
acceptance transaction still owns the effect. A Fjall restart test uses pinned
Keripy two-of-two shares. This is a manual assembly seam; automatic evidence
subscription, partial-signature escrow and automatic witness receipt
collection remain open.

`assemble_event_evidence` extends that manual seam to delayed indexed witness
receipts. It keeps controller signatures and witness receipts in separate V1
groups over the same signed body; the KERI decision checks the governing
historical witness set and threshold when the merged frame is submitted.
Pinned restart scenarios cover TOAD 1, a sparse two-of-three witness
quorum, duplicate-receipt rejection and a rotation that replaces its witness.
The accepted KEL projection also retains canonical snapshots by protocol
sequence. A pinned witnessed recovery rotation supersedes two interactions
without deleting their immutable accepted facts; Fjall restart reconstructs
the recovered branch before accepting the next interaction.
A pinned threshold-2 rotation with sparse prior-next `ondex` values also
changes both controller and witness participants across Fjall restarts; the
old participants cannot authorize the next interaction.
`ProposalWakeIndex` rebuilds a bounded body-specific source list from committed
candidate/request facts after restart; it skips terminal malformed wire and
requires assembly and acceptance to recheck every candidate. A cursor-driven
`ProposalLogWorker` emits newly touched source lists from committed `$all`
batches and repeats a batch until the host acknowledges durable handling;
the host still chooses when to assemble and accept. Remaining
witness-hosting work is in [`docs/witness-contract.md`](docs/witness-contract.md).

`prepare_rotation` loads the accepted controller head and asks an approving
device for a signed rotation over the exact AID, prior SAID and next KERI
sequence. `submit_rotation` applies the KEL decision and atomically records
the accepted rotation with a device promotion intent. `promote_rotation`
verifies that committed claim, then calls an idempotent device boundary and
records its acknowledgement. The device or client SDK owns private keys,
local approval, pending key generations and recovery; Selo stores only public
KEL data and an opaque promotion ticket. The selected first-slice protocol
and remaining SDK obligations are in
[`docs/custody-contract.md`](docs/custody-contract.md).

The selected KEL path accepts direct inception, rotation, interaction and
same-sequence rotation recovery. Delegated events await accepted delegator evidence and
return an awaiting disposition. The pure `KelAggregate::decide` API is for
applications that supply their own transaction; `accept_candidate` composes
the current direct storage path. Actor hosting, witness/escrow scheduling and
remote transport belong to later Selo adapters.
`audit_kel` shares the `load_kel` validation loop and returns the exact first
rejected accepted row plus its prior verified coordinate for read-only
operator inspection; it does not repair or delete stored facts.

Security gate: the published `keri-rs` 0.0.15 dependency still accepts a
signed inception whose basic AID belongs to a different key. The pinned
keripy attack fixture and an ignored red regression in `selo-kel` record the
failure. Do not deploy this acceptance path for untrusted KELs until Selo
consumes a published CESR version with the A01 identity fix and the regression
passes unignored. The current transaction tests prove storage behavior only.
An isolated local-dependency check confirms the corrected CESR worktree
rejects the attack; that check does not change Selo's published dependencies.
The exact migration and release gate are in
[`docs/next-cesr-migration.md`](docs/next-cesr-migration.md).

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

## License & Contributing

Licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`); see [LICENSE](LICENSE). Commercial and proprietary licensing is reserved exclusively by DevRandom.

100% of copyright in this repository is held by DevRandom (Joel DSouza). External pull requests are **never** merged without a signed **Copyright Assignment Agreement** transferring full copyright ownership to DevRandom (contributors retain no ownership right or commercial veto over accepted contributions). See [CONTRIBUTING.md](CONTRIBUTING.md).
