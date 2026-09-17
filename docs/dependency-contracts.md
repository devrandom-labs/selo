# Upstream dependency contracts — Selo

Status: active · Audit snapshot 2026-09-17 · Re-emitted 2026-09-17 (recovery re-emission from the authoring record after sandbox loss; audited revisions and evidence unchanged)
Owner: devrandom-labs/selo (this document)
Companion: `bombay-integration-status.md` holds the capability-by-capability reuse table and the gap register.

Scope: exact public APIs, published crate names/versions, promotion-gate status, and version skew for the upstreams named in `CLAUDE.md`.

## Method and evidence

- Repository source inspected at pinned revisions (shallow read-only clones, `/tmp/audit-a`): cesr `5122e03e0abdecad8d27572a5d643cacc0c3c6d5`, mnesis `747aea2881938d6a7f10a85aec1475bc8b8289e3`, mnesis-bombay `b3fb0441ebcc2144638069c3712a580c92c3a928`, bombay `1881950ea50415ef684a8a5faaa41f0ece3daa8b`, bombay-address `66cb4e54d6507a7a316d45357a6d27d17e508c9f`, bombay-behavior `01b2847ac70ccb7ab0d4aec3032c37b3803873c6`, bombay-communication `e1017dc4da7e8d3ca014757d2e7308fa4426eb2b`, bombay-entity `701099bbfa2a36ee4036ad09c0fb8e3bbc797510`, bombay-timers `13e884da7ab41781f52337b0038060e375b00ee0`, bombay-observe `dea67359dd39296b8b482fc41c08818f6bae7f56`.
- crates.io API v1 (curl, 2026-09-17): published names, max versions, version-specific publish dates, and the exact published dependency lists of `mnesis-bombay` 0.2.0 and `bombay-rs` 0.1.0. Crates that returned HTTP 404 are labeled not published.
- Published tarballs (static.crates.io) unpacked and grepped where published-vs-HEAD parity mattered: `keri-events` 0.4.0, `keri-rs` 0.0.14, `mnesis-bombay` 0.2.0, `bombay-rs` 0.1.0.
- Selo dependency direction (from `CLAUDE.md`): selo-core → published CESR; selo-mnesis → selo-core + published mnesis; selo-bombay → selo-mnesis + mnesis-bombay + Bombay crates. Per Joel's standing direction, the Bombay plane is consumed from **current source at exact revision `1881950e`**, not from the published `bombay-rs` 0.1.0 artifact.

File paths below are relative to the named repository at its pinned revision unless marked "(published tarball)".

---

## 1. cesr — KERI/CESR primitives, events, codec, stream, key state

Published five-crate workspace (`crates/`):

| crates.io name | lib name | version | version published |
|---|---|---|---|
| `cesr-rs` | `cesr` | 0.11.0 | 2026-07-29 |
| `cesr-stream` | `cesr_stream` | 0.6.0 | 2026-07-31 |
| `keri-codec` | `keri_codec` | 0.8.0 | 2026-07-31 |
| `keri-events` | `keri_events` | 0.4.0 | 2026-07-31 |
| `keri-rs` | `keri` | 0.0.14 | 2026-07-31 |

The `cesr` name on crates.io is an unrelated yanked crate; the devrandom artifact publishes as `cesr-rs` with library name `cesr`.

### 1.1 cesr-rs 0.11.0 — primitives and crypto (published tarball re-exports == HEAD `crates/cesr/src/lib.rs`)

- Matter-family primitives: `Matter`, `Diger`, `Saider`, `Siger`, `Signer`, `Verfer`, `Prefixer`, `Seqner` (identifier, digest, self-certifying identifier, signature, verifier, prefixer, sequence-number types).
- `crypto::verify::verify` and `crypto::verify::verify_indexed` — public signature-verification entry points (indexed = indexed signatures).
- `crypto` feature (optional): `KeyPair::generate`, `KeyPair::sign`, `KeyPair::sign_indexed`, generic key pairs for Ed25519, secp256k1, secp256r1; `crypto::digest::digest`.
- `prelude` module: `use cesr::prelude::*;` (`crates/cesr/src/lib.rs`).
- Features: default `std`, `core`, `b64`; optional `alloc`, `crypto`, `test-utils`. `no_std`-capable. Edition 2024, MSRV 1.95.0.

### 1.2 keri-events 0.4.0 — event vocabulary (published tarball verified)

- `KeriEvent`, inception/rotation/interaction/delegated event types covering `icp`, `rot`, `ixn`, `dip`, `drt`; receipt events (`rct`).
- Identifier, digest, SAID, seal, receipt, signing-threshold, weighted-threshold, and TOAD types.
- `MessageType` in published 0.4.0 is exactly `{Icp, Rot, Ixn, Dip, Drt, Rct}` (verified in the unpacked 0.4.0 tarball, `src/message_type.rs`). HEAD extends the same enum with TEL ilks `{Vcp, Vrt, Iss, Rev, Bis, Brv}` and `Exn` plus `tel.rs`/`acdc.rs` (`crates/keri-events/src/message_type.rs`; commit #291) — not yet published (gap G-08).
- Delegation evidence validation is present; escrow/OOBI/witness networking are explicitly host-side per source comments (`keri-events/src/event/delegation.rs:18–21,73–75`; `docs/superpowers/specs/2026-07-30-90-k4-delegation-validation-design.md:142–146`) — an ownership boundary, not a defect (G-09).
- Features: `std`, `alloc`, internal-constructor gating.

### 1.3 keri-codec 0.8.0 — builders, serialization, SAID (published tarball == HEAD)

- Event builders, `EventMessage`, serialized events and receipts, canonical serialization/deserialization, framing, SAID verification (`verify_sad`-family surface at HEAD; the published 0.8.0 builders/serialization/SAID paths are byte-verified).
- Features: `std`, `alloc`.
- HEAD-only additions (PR #292 line): `saidify_sad`, `verify_sad`, `compute_said_field`, `patch_slot` — free-function budget context, not in the published 0.8.0 surface where applicable (fold into G-08 parity checks when consuming).

### 1.4 cesr-stream 0.6.0 — stream parsing (published tarball == HEAD)

- Re-exports `CesrCodec`, `ColdCode`, `Tritet`, `ParseError`, `SpanKind`, `CesrGroup`, `Groups`, `CesrMessage`, `CesrEncode`, `V1`, `V2`, `Version`.
- `CesrMessage::parse`, grouped framing (`CesrGroup`/`Groups`), versioned encoding (V1/V2), cold-start handling; optional `async` feature (default `std`).

### 1.5 keri-rs 0.0.14 — key-state derivation (published tarball `src/state.rs`/`src/duplicity.rs` byte-comparable to HEAD; identical pub surfaces)

- Public re-exports: `Authority`, `KeyState`, `KeyStateSnapshot`, `Signed`, `EstablishmentRef`, `Transferability`, `Commitment`, `Establishment`, `Verified`, `Witnessing`.
- Sans-IO key-state fold: `KeyState::incept`, `KeyState::incept_delegated`, `KeyState::ingest_delegated`, `KeyState::ingest`; `KeyStateSnapshot::{view, genesis, advance}` — trusted-replay state machine over a validated KEL.
- Judgments: signature and witness-receipt judgment, delegation evidence validation, `duplicity::judge_same_sn` (duplicity verdicts), escrow-style disposition classification. **Storage, stream ownership, scheduling, OOBI, and witness networking remain host responsibilities** — verified from source doc comments, not roadmap text.
- Custody — **HEAD only, not in published 0.0.14** (published tarball `src/` has no `custody.rs`): `Custodian` trait (`sign(&self, ser: &[u8], indices: Option<&[u32]>)`), `SaltyCustodian`, `SaltyParams`, `KeyCommitment::commit_set`, `PathConvention`, `CustodyError` (`crates/keri/src/custody.rs`). Gap G-08.
- Features: optional `wire` integration (enables keri-codec); no default keri-codec dependency.

### 1.6 Explicit non-provision (verified by inspection, not memory)

- **KEL storage/validation at rest** — the crate folds over caller-supplied validated sequences; `crates/keri/src/lib.rs` states "keri itself stores nothing". Storage is host-owned (G-09).
- **Duplicity evidence storage** — verdict functions (`judge_same_sn`) are pure; the evidence store is host-owned (G-09).
- **Escrow storage** — disposition classification is provided; the escrow itself is host-owned (G-09).
- **OOBI resolution** — explicitly hosting-layer (`keri-events/src/event/delegation.rs`; delegation-validation design spec §142–146) (G-09).
- **Witness-receipt accumulation** — receipt judgments are provided; accumulation and witnessing state are host-owned (G-09).
- **Witness networking** — absent; host-owned (G-09).
- **TEL/ACDC-v1.1/exn vocabulary** — HEAD only; absent from published 0.4.0/0.8.0 (G-08).

Promotion gate: **released** for the five published artifacts; published 0.4.0/0.0.14 trail HEAD on TEL/ACDC/exn vocabulary and custody (G-08). Selo consumes the published line and treats HEAD-only surface as unavailable.

---

## 2. mnesis — durable aggregate substrate

| crates.io name | lib name | version | version published |
|---|---|---|---|
| `mnesis` | `mnesis` | 0.3.1 | 2026-08-14 |
| `mnesis-store` | `mnesis_store` | 0.3.1 | 2026-08-14 |
| `mnesis-inmemory` | `mnesis_inmemory` | 0.3.1 | 2026-08-14 |
| `mnesis-wake` | `mnesis_wake` | 0.3.1 | 2026-08-14 |
| `mnesis-macros` | — | 0.3.1 | 2026-08-14 |

`mnesis` is `no_std` by default with optional `std` and `derive`; `mnesis-store` defaults to `std` with optional subscription, serialization, snapshots, projections, import/export, and codec features; `mnesis-inmemory` has import/export feature gates.

### 2.1 Aggregate contract (`mnesis` 0.3.1)

- `AggregateState`, `Aggregate`, `Handle`, `AggregateRoot`, `DomainEvent`, `Message`, `Version`, `VersionedEvent` — command handling, state folding, replay, post-persistence advancement.
- `AggregateRoot::commit_persisted` advances the version and applies persisted events together (explicit post-persistence commit seam).

### 2.2 Persistence contract (`mnesis-store` 0.3.1)

- `RawEventStore::append` accepts an optional expected stream version and returns an adapter-defined `AllPosition` — optimistic concurrency. `read_stream` is inclusive by stream version; `read_all` is exclusive by adapter-defined position. `AllPosition: Copy + Ord + Send + Sync + Debug + 'static`.
- `Repository::save` returns the read-your-writes position after persistence.
- Durability facts (`mnesis-store/src/execute.rs`, `repository.rs`): `Execution::Executed` means events are durable and carries the final `$all` position (`position`, `events`); `Execution::Ignored` performs no append; `CommandRepository::execute` does not retry conflicts; `ConflictPredicate` classifies replayable conflicts; `commit_persisted` is the caller-side seam.

### 2.3 Subscription / wake (`mnesis-store`, `mnesis-inmemory` 0.3.1)

- `Subscription` — catch-up-then-live-tail. `WakeSource`/`WakeRegistration`, `StreamNotifiers`; `InMemoryStore` implements `WakeSource`.

Promotion gate: **released** (0.3.1 line). Selo consumes published mnesis 0.3.1 directly.

---

## 3. mnesis-bombay — Mnesis↔Bombay translation

| crates.io name | lib name | version | published | State |
|---|---|---|---|---|
| `mnesis-bombay-core` | `mnesis_bombay_core` | 0.2.0 | 2026-08-14 | published |
| `mnesis-bombay` | `mnesis_bombay` | 0.2.0 | 2026-08-13/14 | published |
| `mnesis-bombay-tower` | `mnesis_bombay_tower` | 0.2.0 | 2026-08-13/14 | published |
| `mnesis-bombay-execution` | — | — | HTTP 404 | **not published** (path crate `crates/execution`) |

### 3.1 What the published artifact contains (tarball verified)

- Published `mnesis-bombay` 0.2.0 exports exactly `into_entity_delivery` and `ExecuteRequest`; it does **not** export `execute_command`, `DirectCommandOutcome`, `CommandAttempts`, `CommitFailure`, or `PhaseTracker` (verified by unpacking the 0.2.0 tarball).
- `into_entity_delivery` maps `Addressed<A::Id, Message>` → `(bombay_entity::EntityId<A::Id>, Message)` — the payload passes through unchanged; the aggregate ID becomes a `bombay_entity::EntityId`.
- `ExecuteRequest<Request, Reply>` adds a Bombay-owned reply capability to a command.
- Publish-time dependencies (crates.io dependency API): `mnesis ^0.2.0`, `mnesis-store ^0.2.0`, `bombay-behavior ^0.9.5`, `bombay-entity ^0.1.0`, `bombay-rs ^0.1.0`.

### 3.2 mnesis-bombay-core 0.2.0 (published)

- `CommandOutcome` (`#[non_exhaustive]`): `Ignored`, `Committed`, `Rejected`, `ConflictExhausted`, `Storage`, `Overloaded`, `DeadlineBeforeExecution`, `AmbiguousCompletion`, `ShuttingDown`. `CommandPhase`, `InterruptionFact`, `ValidatedContext`.

### 3.3 mnesis-bombay-execution — unpublished (`crates/execution/src/execute.rs` at HEAD `b3fb0441`)

- `execute_command` — load → decide → durable append for one aggregate command, with bounded conflict replay for explicitly replayable commands only.
- `DirectCommandOutcome` — preserves native aggregate and repository errors.
- `CommitFailure {NotCommitted, Ambiguous}` — classifies non-conflict save failures; append cancellation or lost acknowledgement stays `Ambiguous`.
- `CommandAttempts` (sealed; `Once` or bounded `Replay`), `PhaseTracker` (`Received`, `Admitted`, `Loading`, `Deciding`, `AppendInFlight`, `AppendNotCommitted`, `AppendCommitted`).
- The HEAD `mnesis-bombay` re-exports these (`CommandAttempts`, `CommitFailure`, `DirectCommandOutcome`, `Once`, `PhaseTracker`, `Replay`, `execute_command` — `crates/bombay/src/lib.rs`), but the published 0.2.0 does not (predates the execution crate; see tarball facts above).

### 3.4 Command→entity bridge (published, both in 0.2.0 tarball and HEAD)

- `ExecuteRequest` / `into_entity_delivery` as §3.1 — the only command-direction translation surface upstream publishes.

### 3.5 Current-repo manifest facts (version skew)

- Current mnesis-bombay manifest (`mnesis-bombay/Cargo.toml`) consumes `mnesis 0.3.1` / `mnesis-store 0.3.1` and adds the unpublished execution crate; the published 0.2.0 consumes the 0.2.x line (crates.io dependency list, authoritative) and locks `bombay-behavior 0.9.5`, `bombay-communication 0.1.1` (`mnesis-bombay/Cargo.lock`).
- Consequence: the published adapter cannot be consumed against Selo's mnesis 0.3.1 line without dragging the 0.2.x line into the graph (G-02), and its behavior plane (0.9.5) is not Selo's plane.

Promotion gate: **partial**. `mnesis-bombay-core`, `mnesis-bombay-tower`, and `mnesis-bombay` are published; `mnesis-bombay-execution` is not (G-01), and the published `mnesis-bombay` 0.2.0 pins the older mnesis 0.2.x line (G-02). Selo pins `mnesis-bombay` by git revision or reimplements the small translation surface over published crates.

---

## 4. bombay — actor runtime family

| crates.io name | lib name | version | published |
|---|---|---|---|
| `bombay-rs` | `bombay` | 0.1.0 | (see tarball facts) |
| `bombay-entity` | `bombay_entity` | 0.1.0 | yes (repo HEAD == release commit `701099b`) |
| `bombay-address` | `bombay_address` | 0.2.0 | 2026-08-14 |
| `bombay-behavior` | `bombay_behavior` | 0.16.0 | 2026-09-16 |
| `bombay-behavior-actors` | — | 0.16.0 | 2026-09-16 |
| `bombay-behavior-macros` | — | 0.11.6 | (behavior release train) |
| `bombay-communication` | — | 0.1.2 | 2026-08-17 |
| `bombay-timers` | — | 0.1.0 | 2026-08-06 |
| `bombay-engine` | — | 0.1.0 | yes |
| `bombay-machine` | — | — | HTTP 404 (path dep; its `Decision`/`Reducer` are re-exported through published crates) |
| testkits (`bombay-behavior-testkit`, `bombay-communication-testkit`) | — | — | HTTP 404 |

**Selo's plane decision (Joel, current direction): Selo targets Bombay's current source at exact revision `1881950e`.** In that source, `crates/bombay/src/lib.rs` declares `pub mod entity;` — the entity family is public at the pinned revision — and `mod observe;` (private; the observe algebra, including `AffineObservation`, is internal, G-05).

### 4.1 Published bombay-rs 0.1.0 (tarball verified) — record of what it does NOT carry

Exports: `behavior` (the `bombay-behavior` 0.9.5 crate re-export), `bombay_engine::{RunError, RunExit}`, `mailbox::{MailboxAnchor, MailboxConfig, MailboxSender}`, `routing::{…}`, `runtime::{…}`. It has **no** `entity` module, **no** `observe` module, and **no** `Application`/`App`/`ActorSpace` surface (zero occurrences of `Application`/`ActorSpace`/`prelude` in the published `lib.rs`; only `mod mailbox;`, `mod routing;`, `mod runtime;`). Publish-time dependencies: `bombay-address ^0.1.1`, `bombay-behavior ^0.9.5`, `bombay-communication ^0.1.1`, `bombay-engine ^0.1.0`, `bombay-observe ^0.1.x`. Selo does not build against this artifact (pinned-source decision above); it is recorded as the parity baseline.

### 4.2 bombay at pinned revision `1881950e` — the surface Selo consumes

- **Behavior algebra** — re-exported `bombay-behavior` (pinned via `[patch.crates-io]` to git rev `a272adf8d2cbb6a2784d565f47c74adff3e7d01b`): `Protocol`, `Behavior` (+ `BehaviorActed`, `BehaviorBase`, `BehaviorLayer`, `BehaviorMessage`, `ActiveTurn`, `InitializationTurn`, `MessageProtocol`, `delegate_transition`, `initialize`), `Actions`, `Acted`, `Become`, `Step`/`Never`/`Stopped`, `#[behavior]` macro. Typed delivery: `Delivery`, `EstablishedDelivery`, `Recipient`, `EstablishedRecipient`, `EndpointAddress`, `ExactDeliveryReason`, `LogicalDeliveryReason`; send lanes `SendEffects`/`AppendSend`/`SendsFor`/`SendInput`/`SendLayer`/`SendSettlements`. Child/supervision algebra: `Children`, `ChildRole`, `ChildDelivery`(+`ChildDeliveryReason`), `ChildReport`, `ReportToParent`, `ParentReportReason`, `Crash`, `Exit`, `CreationRejection`, `ShutdownRejection`, `InterpretEstablished`. The crate leaves finite mailbox execution, scheduling, delivery, observation, persistence, and I/O to a runtime/driver.
- **Entity family** (`crates/bombay/src/entity/`, public via `pub mod entity;`): `Entities`, `EntityRef::request`, `EntityAdmission`, `EntityDefinition`, `EntityCapacity`, `EntityFamilyAt`, `bombay::entity::EntityId<T>`, `AdmissionFailure`, `EntityShutdown`; `App::entity_family`, `ApplicationHandle::entities`. Lifecycle state machine `Inactive → Activating → Active → Draining → Retiring → Inactive` with generation checks.
- **Entity runtime operations** (entity runtime module): `EntityRuntime::new`/`passivate` → `Passivation {Begun, NotActive, AlreadyPassivating, Superseded}`; `LocalDirectory::dispatch`/`begin_drain`/`force_drain`/`delivery_resolved`/`fence_acknowledged`; `LocalEntityRuntime::{spawn, activate, activation_failed, deliver, fence, retire}` — `deliver` returns ownership on failure; `FenceFailure {Enqueue, Acknowledgement}`; `DrainStage {Reservations, FenceEnqueue, FenceAcknowledgement, Retirement}`; `DrainFailure`; `RetirementMode {Graceful, Forced(DrainFailure)}`; `Refusal {Busy, Draining, Unavailable, Shutdown}`; protocol feature types `DrainFenceAcknowledged`, `EntityBehavior`, `EntityEvent`, `EntityProtocol`.
- **Application surface**: `Application`, `App`, `ApplicationHandle` (`entities`), lifecycle and run errors; `ActorSpace`, `ActorRef`, terminal types (`launch::ActorSpace`; `local::{ActorRef<P> (termination, established_recipient), SendError<M> (into_message), LocalActivationError}`; `terminal::{ActorOrigin, ActorRetirement, ProjectTerminal}`; `topology::Hosts<P>`; macros `ActorSpaces`, `TerminalProjection`, `actor`).
- **Observe** — private `mod observe;` at the pinned revision: `Observation`, `AffineObservation`, `Publisher`, `pair`, `affine_pair` are internal (G-05). Selo consumes the published `bombay-observe` 0.1.1 (`ObservationSpace`, `Subject`, `Publisher`, `Observation`, `ObservationFuture`, `pair`, `SubjectExists`, `UnknownSubject`) where the core algebra suffices.
- **Machine** — `Decision`, `Reducer` via path crate `bombay-machine` (unpublished; re-exported through `bombay` and `bombay_entity`).
- **Constraint**: `bombay-rs` requires `panic = "unwind"` (`compile_error!` on abort, `crates/bombay/src/lib.rs`). Selo release profiles must not use `panic = "abort"` for binaries embedding it.

### 4.3 Sibling crates (published, consumable)

- **bombay-address 0.2.0**: `AddressSpace<A, E>` (`new`, `claim`, `try_claim`, `resolve`, length queries, registration scopes), `Lease<A, E>` (`address`, `registration_id`, `release`), `Resolved<E>`, `AddressInUse<A>`, `ClaimError<A>`, `RegistrationId`, `RegistrationScopeId`. Generation-safe lease ownership.
- **bombay-communication 0.1.2**: `Config`, `ControlSender<C>`, `UserSender<U>`, `MailboxOwner<U>`, `MailboxRef<U>`, `UserAnchor<U>`, `Consumer<C, U>`, `Received<C, U>`, `Drained<C, U>`, `TrySendError<T>`, `ControlClosed<T>`, `UserClosed<T>` — priority-aware, bounded backpressure, separate control and user lanes.
- **bombay-timers 0.1.0** (Bombay patches it to git rev `13e884da…` == repo HEAD): sans-I/O `TimerQueue<I, K, V>` (`schedule`, `cancel(&Token<K>) -> bool`, `next_deadline -> Option<I>`, `pop_due(now: I) -> Option<Expired<I, K, V>>`), `Token<K>`, `Expired<I, K, V>`, `ScheduleError<I, K, V>`.
- **bombay-behavior-actors 0.16.0**: activation, lifecycle (`lifecycle::termination_propagation`, `lifecycle::shutdown_coordinator`, `operations`), routing, discovery, time (`TimedReaction<B>`, `DeadlineReaction<B>`/`DeadlineEvent`, `OneShotEvent`/`OneShotReaction`, `PeriodicEvent`/`PeriodicReaction`, `ReceiveTimeoutEvent`/`ReceiveTimeoutReaction`), persistence, workflow modules.
- **bombay-observe 0.1.1**: `ObservationSpace<K, O>`, `Subject<K, O>`, `Publisher<O>`, `Observation<O>`, `ObservationFuture<O>`, `pair<O>() -> (Publisher<O>, Observation<O>)`, `SubjectExists<K>`, `UnknownSubject<K>`.

Promotion gate: **mixed, resolved by the pinned-source decision** — `bombay-rs` published 0.1.0 lacks the entity family, so Selo consumes the repo source at exact revision `1881950e` (documented exact-revision exception per the readiness protocol); behavior plane is inherited from Bombay's own patch pin (the standalone behavior-plane choice G-04 is retired); address/communication/timers/observe/behavior-actors are published and consumable directly.

---

## 5. What no audited repo provides (Selo-owned)

- **Zenoh transport** — no zenoh dependency in any audited manifest or lockfile (`grep -ri zenoh` over all `Cargo.toml`/`Cargo.lock`). Session, publish/subscribe, liveliness, and the AID→key-expression naming law are Selo-side (G-07). A Bombay address/MailAddr, Mnesis stream ID, KERI AID, SAID, and Zenoh key expression are distinct naming planes; identity semantics are never inferred from Zenoh.
- **Committed-event relay** — no upstream crate subscribes to committed events and delivers them into the Bombay entity family; mnesis-bombay covers the command direction only (G-06).
- **KERI evidence concerns** — KEL storage, OOBI resolution, escrow storage, duplicity evidence storage, witness-receipt accumulation, witness networking (G-09; cesr source comments place these host-side).

## 6. Feature/portability summary

- `cesr-rs`: no_std-capable; default `std`, `core`, `b64`; optional `alloc`, `crypto`, `test-utils`.
- `cesr-stream`: default `std`; optional `async`.
- `keri-events`/`keri-codec`: `std`/`alloc` feature sets; internal-constructor gating.
- `keri-rs`: optional `wire`; no default codec dependency.
- `mnesis`: no_std by default; optional `std`, `derive`. `mnesis-store`: default `std`; subscription/serialization/snapshots/projections/import-export/codec optional.
- `bombay-rs`: requires `panic = "unwind"`.
- Upstream `CommandOutcome` is `#[non_exhaustive]` — Selo code matches with a wildcard arm (Selo's own no-`#[non_exhaustive]` rule binds Selo's enums, not upstream's).

## 7. Parity checks actually run

- `keri-events` 0.4.0 tarball unpacked; `MessageType` enumerated — exactly six variants (Icp, Rot, Ixn, Dip, Drt, Rct); no `tel.rs`/`acdc.rs` in the tarball; both present at HEAD.
- `keri-rs` 0.0.14 tarball unpacked; `src/state.rs`/`src/duplicity.rs` byte-comparable to HEAD with identical public surfaces; `custody.rs` absent from tarball, present at HEAD.
- `mnesis-bombay` 0.2.0 tarball unpacked; exports enumerated — only `into_entity_delivery` + `ExecuteRequest`.
- `bombay-rs` 0.1.0 tarball unpacked; `lib.rs` grepped — zero occurrences of `Application`, `ActorSpace`, `prelude`; modules `mailbox`, `routing`, `runtime` only.
- crates.io API v1 queried per crate for published names, max versions, per-version publish dates, and exact dependency lists of `mnesis-bombay` 0.2.0 and `bombay-rs` 0.1.0; HTTP 404s recorded for `mnesis-bombay-execution`, `bombay-machine`, both testkits.
