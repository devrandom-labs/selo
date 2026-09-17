# Selo Domain Model

Status: proposed — awaiting human decisions D1–D6 (§11)
Owner: devrandom-labs/selo — primarily `selo-core`; §10 also fixes the `selo-mnesis` and `selo-bombay` module boundaries
Decision issue: not yet filed (this document is the model behind the first implementation card; per repo working method the card carries its own number)
Last verified revision: this document was written 2026-09-17 against the sources listed in Appendix A. Re-verify Appendix A before implementing; every "verified" claim below points there.
Recovery provenance: originally authored on the selo repo sandbox (cmp_AzNiRxIn, since wedged); re-emitted verbatim from the authoring context on 2026-09-17.

---

## Load-bearing premise

The task brief assigns the KEL state machine (fold, classification, receipts, delegation) to
`selo-core`. **The published upstream already contains a sans-IO implementation of a large part of
that machine**: `keri-rs` 0.0.14 on crates.io exposes `KeyState::incept/ingest`,
`KeyStateSnapshot`, `Rejection`/`Disposition`/`EvidenceKind`, `Authority`/`Commitment`/`Witnessing`,
a `Custodian` trait, delegation evidence, same-sn duplicity judgment, and receipt judging
(Appendix A, rows 2 and 6). This document models Selo owning the fold — as the brief and
`CLAUDE.md` direct — while recording the overlap as **open decision D1**. If D1 resolves to
"adopt `keri-rs`", the type *names* in §10 change; the algebra in §3–§5 survives unchanged,
because it was written to be implementable either way. Evidence that would flip the call, and
what to check first, is stated in D1 itself.

---

## 1. Canonical vocabulary

One meaning per term. Where a term is a naming plane, it is **never** equal to, derived from, or
substitutable for another naming plane.

| Term | One meaning |
|---|---|
| **Bombay address** | The name of exactly one local actor *incarnation* under the Bombay runtime. Ephemeral, local-scope; it dies with the incarnation and has no identity semantics. |
| **KERI AID** | The persistent, self-certifying identity of a controller: an `Identifier` (basic or self-addressing derivation; upstream `keri_events::Identifier`). The AID *is* the identity; it does not change across rotations. |
| **KEL (Key Event Log)** | The totally ordered, signed history of key events for one AID — inception, rotations, interactions, delegated events — plus their verified attachments. The KEL is the only authority for key state. |
| **SAID** | Self-Addressing Identifier: an immutable content identifier (digest with CESR derivation code) over exactly the canonical event bytes. Upstream `keri_events::Said` / `cesr::Saider`. A SAID names *content*, never *currentness*. |
| **Zenoh key expression** | A routing name in the Zenoh data plane: a pure function of `(AID, resource kind, optional detail)` (§8). Carries **zero** identity semantics; presence on a key says nothing about authority. |
| **Mnesis aggregate ID** | The durable stream id under which Mnesis persists one Selo aggregate's command/event history. A storage-plane name; distinct from the AID, from any SAID, and from any key expression. |
| Key event | One KEL entry: `icp`, `rot`, `ixn`, `dip`, `drt` (upstream `keri_events::KeriEvent`). |
| Establishment event | An event that changes or re-affirms key material (`icp`, `rot`, delegated equivalents). Interactions never do. |
| Prior digest | The `prior_event_said` field binding an event to its predecessor's SAID. |
| Next-key commitment | The pre-committed digests of the *next* key set, in the establishment event; a rotation is lawful only if the new keys open this commitment. |
| Witness | A KERI infrastructure role whose indexed signature (receipt) over an accepted event is counted against the witness threshold (TOAD). Witnesses are named in establishment events. |
| Watcher | An infrastructure role that *observes and reports* key-state claims. A watcher's claim is evidence only; it can never advance a KEL. |
| Receipt | A signature over accepted event bytes by a witness (indexed, `Siger`) or by a controller of another AID (transferable endorsement). |
| Kevery | The classifier that applies one verified event to a KEL and returns one `KeveryVerdict` (§4). Selo's home for the keripy kevery/escrow discipline. |
| OOBI | Out-Of-Band Introduction: a typed reference that resolves, through an adapter, to KERI components for a subject AID (§7). |
| Controller | The local authority for an AID: the lifecycle state machine and custody capability of §6. |
| Custodian / Keeper | The capability contract behind which secret key material lives (§6). "Keeper" is Selo's contract name; upstream `keri-rs` calls the same concept `Custodian` (verified — Appendix A row 6). |
| TOAD | Threshold of Accountable Duplicity: the witness-receipt threshold for an event (upstream `keri_events::Toad`). |
| Duplicity evidence | A retained record that two different events claim the same `(prefix, sn)` slot (§4, §5). It is *evidence*, never a mere error. |

**Standing identity laws** (each is a governing invariant; see also §8):

- **Identity is never inferred from Zenoh presence.** A liveliness token, a subscription, or a
  message seen on a key expression establishes *nothing* about a KERI identity or current
  authority. Identity claims travel only as signed KERI material validated through the kevery.
- **The stable Zenoh root derives from the AID, never from the latest KEL event SAID.** A SAID
  changes on every event; a key expression built from "latest SAID" would rename the identity
  plane on every rotation. SAIDs may appear only as optional detail *below* the AID root (§8).

## 2. Semantic ownership table

One row per responsibility, one owner each. Module paths are the proposed §10 layout.

| Responsibility | Owner | Persistent truth | Input | Output | Error / retirement |
|---|---|---|---|---|---|
| KEL state | `selo-core::kel::state` (`KelState`) | Current key state: prefix, sn, latest SAID, keys, threshold, next-key state, witness set, delegator, transferability, last establishment ref, config | Borrowed `&KelState` | Owned next `KelState` on advance | Nothing consumed on rejection; state is never mutated in place |
| Inception | `selo-core::kel::transition` (`incept`) | First establishment event; anchor of the whole KEL | `&SignedEvent` (icp) | New `KelState` | `KelRejection` (malformed, threshold, duplicate genesis, conflicting genesis) |
| Rotation | `selo-core::kel::transition` (`ingest` — rot arm) | New keys + new next-key commitment + witness delta | `&SignedEvent` (rot) | New `KelState` | `KelRejection` (`InvalidSequence`, `PriorDigestMismatch`, `NextKeyCommitmentFailure`, `SigningThresholdFailure`, `InvalidWitnessTransition`) |
| Interaction | `selo-core::kel::transition` (`ingest` — ixn arm) | Anchored seals; no key change | `&SignedEvent` (ixn) | New `KelState` | `KelRejection` (sequence, prior digest, malformed seal) |
| Thresholds | `selo-core::kel::threshold` | Well-formedness at the Selo boundary; evaluation helper | `SigningThreshold` + verified signature indices | Boolean law `satisfied_by` (upstream type, reused) | `SigningThresholdError` converted losslessly into `KelRejection::SigningThresholdFailure` |
| Witness sets | `selo-core::witness` (`WitnessSet`) | Current witness list + TOAD, as established by the last establishment event | `WitnessDelta` (additions, removals) | New `WitnessSet` | `KelRejection::InvalidWitnessTransition` (overlap, unknown removal, TOAD > count) |
| Delegation | `selo-core::delegation` | Delegator binding: seal anchor + delegator state, by digest comparison | `&SignedEvent` (dip/drt) + `DelegationEvidence` | Lawful delegated state | `KelRejection::DelegationDependency` (evidence absent) / terminal mismatch |
| Kevery classification | `selo-core::kevery` (`Kevery`, `KeveryVerdict`) | None — a pure classifier | `&KelState` + `SignedEvent` | One `KeveryVerdict` (§4) | Never returns `Err` for protocol outcomes; `Err` reserved for infra faults |
| Receipts | `selo-core::receipt` (`ReceiptLedger`) | Per-accepted-event receipt book: which witnesses are accounted | Receipt material (event coordinate + `Siger`) | `ReceiptJudgement` (met / partial) | `ReceiptError` (malformed, unknown witness, coordinate mismatch) |
| Watcher reconciliation | `selo-core::watch` | Retained claim evidence + duplicity evidence | `WatcherAttestation` | `ReconciliationOutcome` (evidence-carrying; never mutates `KelState`) | Unverifiable watcher → `ReconciliationOutcome::InsufficientEvidence` (a verdict, not an error) |
| Controller lifecycle | `selo-core::controller` (`ControllerMachine`) | Lifecycle state + pending events; current authority is *derived*, never stored | Typed lifecycle inputs | Next lifecycle state + a pending event to sign/publish | `CustodyError` (capability faults) — lifecycle state unchanged on failure |
| Custody capability | `selo-core::custody` (`Keeper` trait) | None in core — key material lives only inside keeper implementations | `KeySpec`, `SigningRequest` | `KeyCommitment`, indexed signatures, `Retirement` | `CustodyError` (`Unavailable`, `Refused`, generation/signing/retire failures) |
| OOBI resolution | `selo-core::oobi` | Retained candidate/validation evidence per resolution request | `OobiRequest` + adapter-delivered candidates | `OobiOutcome` (validated component + cache policy) | `OobiFailure` (unreachable, all rejected, conflicting candidates) |
| Naming | `selo-core::naming` | None — pure functions | `KeyExprComponents` | Canonical key-expression string (or parse-back components) | `NamingError` (invalid AID, unknown kind, arity, wildcard, non-canonical) |
| Persistence mapping | `selo-mnesis::aggregate` | Mnesis aggregate holding the KEL event stream + state | Selo commands/events | Mnesis contract calls | `PersistenceError` (conflict, ambiguous result) |
| Runtime composition | `selo-bombay::actors` | Bombay actor incarnations wrapping the above | Bombay capabilities | Typed delivery/admission | `CapabilityError` (admission rejected, capacity, cancellation, external unavailable) |

Laws this table enforces:

- Persistence facts (optimistic concurrency, committed positions, durability) belong to **Mnesis**
  via `selo-mnesis`; actor execution, admission, delivery, supervision belong to **Bombay** via
  `selo-bombay`; `selo-core` owns none of them. (Repo `CLAUDE.md`; project convention "KEL
  semantics storage-neutral".)
- CESR/KERI primitives and the event vocabulary are **reused, never reimplemented** (Appendix A).
- No module in the table reads a clock, a socket, a filesystem, or a task scheduler.

## 3. Product/sum classification and the KEL state algebra

### 3.1 Sums (alternatives) — every semantic alternative is an enum; no `bool` fields

- `Identifier` (reused, upstream): `Basic(BasicPrefix)` | `SelfAddressing(Said)`.
- `Transferability`: `Transferable` | `NonTransferable` — never a bool (upstream `Transferability`).
- `KeriEvent` (reused, upstream — the event sum): `Inception` | `Rotation` | `Interaction` |
  `DelegatedInception` | `DelegatedRotation`.
- `NextKeyState` (Selo): `Committed(NextCommitment)` | `Empty`. A sum, not `Option`, because
  absence carries a paired law: `Empty` is lawful **iff** `Transferability::NonTransferable`
  (checked at every transition; see the "not practical" note in §10).
- `SigningThreshold` (reused, upstream): `Simple(u64)` | `Weighted(WeightedThreshold)`.
- `KeveryVerdict`, `Disposition`, `EvidenceKind`, `ReconciliationOutcome`, `OobiComponent`,
  `OobiFailure`, `CachePolicy`, `ResourceKind`, controller lifecycle states: sums defined in
  §4–§8.
- Error sums: §9. Per repo rule 3, error enums are **not** `#[non_exhaustive]`.

### 3.2 The KEL state product (closed)

`KelState<'e>` exists **only** as the output of a lawful transition — no public field
construction, no `Default`:

| Field | Type | Law |
|---|---|---|
| `prefix` | `Identifier<'e>` | Invariant across all transitions of one KEL |
| `sn` | `SeqNum` | Selo newtype over `u128`; only checked arithmetic (`SeqNum::next() -> Result<SeqNum, Overflow>`). Bare arithmetic and `saturating_*` are banned (repo rule 2) |
| `latest` | `Said<'e>` | SAID of the accepted event at `sn` |
| `keys` | `Vec<VerifyingKey<'e>>` | Current signing key set |
| `threshold` | `SigningThreshold` | Well-formed for `keys.len()` (checked at transition) |
| `next` | `NextKeyState<'e>` | Pre-commitment for the next rotation; `Empty` ⇔ non-transferable |
| `witnesses` | `WitnessSet<'e>` | Members + `Toad`; `Toad` validated against member count at construction (upstream `Toad::exact`/`ample`) |
| `delegator` | `Option<Identifier<'e>>` | Present iff the KEL began with a lawful `dip` — one value or absence |
| `transferability` | `Transferability` | Fixed at inception |
| `last_establishment` | `EstablishmentRef<'e>` | `(sn, said)` of the governing establishment event — the receipt/judgment anchor |
| `config` | `Vec<ConfigTrait>` | Inception/rotation configuration traits (upstream type) |

The working state borrows from the events the caller keeps alive (upstream `KeyState<'e>` proved
this shape at HEAD — zero-copy fold, allocation only for the recomputed witness set). The owned,
`'static` dual for storage-facing hosts (`KelStateSnapshot` upstream) is adopted in §10 as
`KelSnapshot`: `view() -> KelState<'_>`, `genesis(..)`, `advance(..)` — the trusted, crypto-free
fold over already-accepted events, so validation never runs twice.

### 3.3 Transitions are total mappings

```
apply : (KelState, SignedEvent) -> (KelState, Outputs)  |  (KelState unchanged, KelRejection)
```

Total: every `(state, input)` pair has exactly one outcome. The input is *borrowed* (observation);
the next state is *returned owned*; a rejection leaves the prior state untouched and lawful —
custody of the event stays with the caller. No partial mutation is observable at any `?`, panic,
or early return, because the next state is computed completely before it is committed.

| Current state | Verified input | Guard laws (in order) | Advance → | Rejection |
|---|---|---|---|---|
| *none* | `icp` | SAID self-consistent over canonical bytes; signatures satisfy threshold over `keys`; threshold well-formed; no delegator unless `dip` | `KelState` (genesis) | `MalformedEvent`, `SigningThresholdFailure`, `Conflicting` if a different genesis already exists for this AID |
| Active | `icp` (same AID) | — | none | same SAID as recorded genesis → `Duplicate`; different SAID → `Conflicting` |
| Active | `rot` | `sn == current.next()` (checked); `prior_event_said == latest`; new keys open the next-key commitment (`opened_by` law: each signature's `ondex` selects a committed digest and the revealed key hashes to it under that digest's code — upstream `authority::Commitment` doc, verified); witness delta lawful (§5); new threshold well-formed; signatures satisfy the **current** threshold | new `KelState` (keys, thresholds, `next`, witness set, `last_establishment` updated) | `InvalidSequence`, `PriorDigestMismatch`, `NextKeyCommitmentFailure`, `SigningThresholdFailure`, `InvalidWitnessTransition` |
| Active | `ixn` | `sn == current.next()`; `prior_event_said == latest`; seals well-formed | new `KelState` (anchors added; no key change) | `InvalidSequence`, `PriorDigestMismatch`, `MalformedEvent` |
| Active | `dip` | as `icp`, plus: delegator's anchoring seal present **and** delegator state supplied as `DelegationEvidence::Anchored`, seal bound to this event by digest; `do-not-delegate` respected | new `KelState` with `delegator` | evidence absent → `DelegationDependency` (park); seal/delegator mismatch → terminal rejection |
| Active | `drt` | as `rot`, plus the delegation checks above | new `KelState` | `DelegationDependency` / terminal mismatch |
| any | witness-set delta via `rot` | additions ∩ removals = ∅; removals ⊆ current members; `toad ≤ \|resulting members\|` | updated `WitnessSet` | `InvalidWitnessTransition` (overlap, unknown removal, TOAD above count) |
| any | receipt (rct) | judged per §5 | receipt book updated | `ReceiptError` |

**Sequence continuity law.** `input.sn` vs `state.sn`:

- `input.sn == state.sn + 1` (checked) → in-order; evaluate the guards above.
- `input.sn > state.sn + 1` → gap: classification `OutOfOrder { expected, actual }`, escrowable
  (`EvidenceKind::PriorEvents`) — never an error.
- `input.sn ≤ state.sn` → sn occupied: same-sn judgment (`judge_same_sn` law, verified upstream):
  same SAID → `Duplicate`; a recovery rule fires → `Supersedes` (host rewinds and re-folds);
  different SAID, no recovery → `Duplicitous` (retain `DuplicityEvidence`); challenger's seal does
  not post-date the incumbent's → `Yields` (drop quietly); delegation-chain evidence ran out →
  `Undecided` (park).

**Prior-digest continuity law.** At the in-order sn: `prior_event_said == state.latest` →
continue. `prior_event_said != state.latest` (predecessor *held*, different content) →
`PriorDigestMismatch` — terminal. Predecessor **not held** (fragment feed / snapshot boundary,
sn fits) → `MissingPredecessor` — normal, escrowable (§4); distinct from the mismatch case.

**Signing-threshold evaluation law.** Collect the attached indexed signatures; verify each
against the key its index addresses; skip (never error) a signature that fails or addresses no
key; count *distinct* valid indices; `threshold.satisfied_by(indices)` decides. `verified == 0`
is terminal (spec: drop); `verified ≥ 1` but below threshold is escrowable
(`EvidenceKind::Signatures`). (Verified upstream `authority::Authority::verify` + `Rejection::
MissingSignatures` doc, which cite keripy parity.)

**Next-key commitment law.** A rotation's new keys must open the prior `NextCommitment`:
`Commitment::opened_by` semantics as cited above; failure → `NextKeyCommitmentFailure`.

### 3.4 Rejection and disposition

Every `KelRejection` carries a `Disposition`, mirroring the verified upstream law:

- `Terminal` — never acceptable; drop or report (malformed, mismatch, zero verifiable signatures).
- `Contested` — the sn is occupied; consult the same-sn judgment (§3.3).
- `Awaiting(EvidenceKind)` — acceptable the moment named evidence arrives; park and re-drive.
  `EvidenceKind` (closed, 5): `PriorEvents { expected_sn }` | `Signatures` |
  `WitnessReceipts { valid, required }` | `DelegationEvidence` | `ReceiptorEstablishment`.

Escrow is a **classification**, not a subsystem: storage, timers, and retry scheduling belong to
the host (Mnesis/Bombay). The core only names what it is waiting for.

## 4. Kevery classification sum

Exactly nine alternatives. The kevery returns a **verdict**, not a `Result`: protocol outcomes —
including hostile ones — are lawful classifications. `Err` exists one layer down only for
infrastructure faults (§9).

```rust
pub enum KeveryVerdict<'e> {
    Accepted { state: KelState<'e>, said: Said<'e> },
    Duplicate { of: Said<'e> },
    Conflicting { evidence: DuplicityEvidence<'e> },
    OutOfOrder { expected: SeqNum, actual: SeqNum },
    MissingPredecessor { missing: Said<'e> },
    EscrowCandidate { kind: EvidenceKind },
    DelegationDependency { need: DelegationNeed<'e> },
    ReceiptDependency { need: ReceiptNeed<'e> },
    Invalid { cause: KelRejection },   // terminal; cause carries full evidence
}
```

| Verdict | Class | Evidence carried |
|---|---|---|
| `Accepted` | **Normal** | The new `KelState` and the accepted event's SAID |
| `Duplicate` | **Normal** (idempotent replay; host may log late signatures) | SAID of the already-recorded event |
| `Conflicting` | **Escalate** — duplicity surfaced, never swallowed | `DuplicityEvidence`: prefix, sn, incumbent SAID, challenger SAID, challenger event bytes, where seen (kevery same-sn / watcher claim), witness corroboration |
| `OutOfOrder` | **Normal** (park, re-drive on gap fill) | Expected and actual `SeqNum` |
| `MissingPredecessor` | **Normal** (park, re-drive when the referenced event arrives) | SAID of the missing predecessor |
| `EscrowCandidate` | **Normal** (park) | The typed `EvidenceKind` naming exactly what is awaited |
| `DelegationDependency` | **Normal** (park until delegator evidence arrives) | `DelegationNeed`: delegator `Identifier`, expected anchor seal/event reference |
| `ReceiptDependency` | **Normal** (park until receipts accumulate) | `ReceiptNeed`: event coordinate, witnesses accounted so far, TOAD |
| `Invalid` | **Terminal** (drop with audit) | The full `KelRejection`: malformed input, unsupported value, prior-digest mismatch, threshold failures, invalid witness transition — nothing is stringified away |

Normal protocol outcomes (not errors): `Accepted`, `Duplicate`, `OutOfOrder`,
`MissingPredecessor`, `EscrowCandidate`, `DelegationDependency`, `ReceiptDependency` — seven of
nine. `Conflicting` and `Invalid` are terminal classifications: they must be escalated and their
evidence retained, but they are still *values* — a hostile peer cannot make the kevery `panic`
or return a transport-style "error".

Mapping to the verified upstream sums (Appendix A row 6): upstream `Rejection` + `Disposition` +
`EvidenceKind` covers everything above except that upstream relegates `Accepted`/`Duplicate` to
`Ok`/`Err(Duplicate)`. Selo's single sum makes every outcome first-class; `EscrowCandidate`
carries upstream `EvidenceKind::Signatures` (partially-signed escrow) and
`WitnessReceipts` (partially-witnessed escrow), while the four named dependency verdicts carry
`PriorEvents`, `DelegationEvidence`, `ReceiptorEstablishment` one-to-one.

## 5. Witness/receipt semantics and watcher semantics

### 5.1 Witnesses and receipts

**Witness authorization.** A witness is authorized by membership in the witness set of the
*governing establishment event* — the `last_establishment` ref of the accepted event's state —
not by the current state alone, and never by network behavior. A rotation's witness delta
(§3.3) changes the set only from the next establishment event onward.

**Receipt material.** A witness receipt is an indexed signature (`Siger`) over the exact accepted
event bytes, bound to the coordinate `(prefix, sn, said)`. A controller receipt (`rct` message /
`TransferableEndorsement`) endorses one AID's event with another AID's authority and is judged
against the receiptor's establishment (upstream `receipt::ReceiptorEstablishment`).

**Threshold evaluation over receipts.** Distinct verifying witnesses are counted; each receipt
must verify against the witness's `VerifyingKey` *as resolved from the governing witness set*;
the event is fully witnessed when distinct valid receipts ≥ `Toad`. Evaluation reuses the
threshold discipline of §3.3 (`satisfied_by` over indices). Below TOAD is a *normal partial
state* (`ReceiptJudgement::Partial { valid, required }` → `ReceiptDependency`), not an error.

**Evidence required before declaring a receipt valid** — all five, every time:

1. the accepted event bytes, whose own SAID verifies;
2. coordinate match: the receipt's `(prefix, sn, said)` names that event;
3. the witness `BasicPrefix` is a member of the governing witness set;
4. the indexed signature verifies under that witness's key (upstream cesr rules);
5. the signature's index selects exactly that witness in the set.

Failure of any check is a typed `ReceiptError` (`MalformedReceipt`, `UnknownWitness`,
`CoordinateMismatch`, `SignatureInvalid` — §9), with the receipt material retained for the
duplicity/audit path where the failure pattern suggests it.

**Acceptance / rejection.** After TOAD is met the event is fully witnessed; the fact and the
receipt book persist via `selo-mnesis`. A late duplicate receipt from the same witness is
idempotent. A receipt that fails check 2–5 is rejected with evidence retained; it never blocks
the event's earlier acceptance (receipts are judged one at a time; accumulation is host state —
verified upstream law).

### 5.2 Watchers

**What a watcher issues.** An observed key-state claim: `(prefix, sn, latest_said[, keys])`
attested by the watcher's own signature, delivered with source provenance
(`WatcherAttestation`). The claim is *advice about* a KEL; it is not KEL material.

**The standing law:** a watcher claim can **never** advance `KelState`. Only signed key events
applied through the kevery move state. A claim consistent with local state confirms; a claim
contradicting local state is *evidence of duplicity*, retained.

**Reconciliation outcomes** (each **retains its evidence** — the outcome is a value carrying what
was observed, and no outcome mutates the log):

```rust
pub enum ReconciliationOutcome<'e> {
    /// Claim matches the locally accepted head.
    Consistent { head: Said<'e>, witness: Identifier<'e> },
    /// Same (prefix, sn), different said, local event recorded and verified:
    /// duplicity evidence, enriched with the watcher corroboration.
    Conflicting { evidence: DuplicityEvidence<'e> },
    /// Claimed sn is behind the local head: a stale observation.
    Stale { claimed_sn: SeqNum, local_sn: SeqNum, claim: KeyStateClaim<'e> },
    /// Cannot judge: no local KEL for the prefix, no resolved watcher key,
    /// or no corroborating events. Retained; may seed an OOBI request (§7).
    InsufficientEvidence { claim: KeyStateClaim<'e>, why: EvidenceNeed },
}
```

**Consistent/conflicting histories.** When multiple watchers report the same AID, outcomes
compose per-claim; two mutually conflicting claims from two watchers with resolved keys produce
`Conflicting` evidence even if no local KEL exists — the conflict is retained with both claims'
bytes. **Stale observations** are recorded and never escalated. **Insufficient evidence** is the
honest default for an unknown landscape; it is a verdict, not a failure.

## 6. Controller lifecycle and custody as capability contracts

### 6.1 Lifecycle (closed sum)

```rust
pub enum ControllerState<'e> {
    Uninitialized,
    Incepting { pending: PendingInception },        // keys generated, icp built, not yet accepted
    Active { aid: Identifier<'e> },                 // authority is derived from KelState on demand
    Rotating { pending: PendingRotation },          // rot built and signed, awaiting acceptance
    Retired,                                        // controller-local retirement (see D6)
}
```

- `Uninitialized → Incepting`: `keeper.generate(KeySpec)` yields a `KeyCommitment` (public keys +
  next digests only); the icp event is built (upstream `keri-codec::InceptionBuilder`) and signed
  through the keeper.
- `Incepting → Active`: the kevery verdict is `Accepted` (persistence of the genesis event is the
  Mnesis layer's commit point).
- `Active → Rotating → Active`: a rotation plan is built from the *derived* current authority,
  signed via the keeper, applied, and confirmed by kevery acceptance.
- **Current authority is derived, never stored**: `CurrentAuthority::derive(&KelState)` returns
  the keys + threshold + next-key state of `last_establishment`. There is no second copy of
  authority anywhere (the silent-denormalization class of defect the repo rules call out).
- **Rotation authorization**: the rot must be signed by keys satisfying the *current* threshold,
  and its new keys must open the prior next-key commitment (§3.3). Both are the same laws the
  kevery enforces on any peer event — the controller is not a privileged path.
- Failure at any lifecycle step (custody refusal, capacity, cancellation) leaves the lifecycle
  state unchanged: transitions commit only on kevery acceptance.

### 6.2 Custody as a capability contract

```rust
pub trait Keeper {
    fn availability(&self) -> CustodyAvailability;              // Available | Refused(RefusalReason)
    fn generate(&mut self, spec: KeySpec) -> Result<KeyCommitment, CustodyError>;
    fn sign(&self, req: &SigningRequest<'_>) -> Result<IndexedSignatures, CustodyError>;
    fn retire(&mut self, handle: KeyHandle) -> Result<Retirement, CustodyError>;
}
```

- **Typed signing requests**: `SigningRequest<'r> { bytes: &'r EventBytes, purpose:
  SigningPurpose }` — the request binds the *exact bytes* to be signed (the signed_bytes
  provenance discipline verified upstream in `keri-rs`'s `Signed` type). The result is
  `IndexedSignatures` (ordered `Siger`s), never raw secret material.
- **Availability / refusal**: `CustodyAvailability::Available` | `Refused(RefusalReason)`;
  `RefusalReason`: `Unavailable` | `Denied` | `Locked` | `Unsupported`. Refusal is a *typed
  answer*, not an error — a locked enclave is a lawful platform state.
- **Key generation / retirement results**: `KeyCommitment` (verified upstream field shape:
  `verkeys` + `next_digests`) and `Retirement { retired: Vec<KeyHandle> }`. `KeyHandle` is
  opaque; possession of a handle is the capability to *use*, not to *extract*.
- **Platform limitations, stated as law**: no raw private-key exposure — secret seeds and
  signers (upstream `cesr::crypto::KeyPair`, `Signer`) live strictly inside keeper
  implementations; no platform-specific stores (Secure Enclave, Android Keystore, HSM drivers)
  appear anywhere in this workspace — they are future keeper *adapters* (repo `CLAUDE.md`).
  `selo-core` defines the contract; only the contract.
- Upstream already ships a custody capability of exactly this shape (`keri-rs::custody`:
  `Custodian` trait, `KeySpec`, `KeyCommitment`, `CustodyError`, `SaltyCustodian`,
  `PathConvention` — verified). Under D1 the Selo `Keeper` either wraps it or is unified with it;
  the contract laws above hold either way.

## 7. OOBI semantics

OOBI resolution in `selo-core` is transport-free: HTTP, DNS, Zenoh, and filesystem behavior are
adapter concerns behind the `OobiResolver` port. The core defines the *typed* flow:

```rust
pub struct OobiReference(/* opaque, adapter-interpreted locator */);

pub enum OobiScope<'e> {          // what is being fetched, for whom
    Kel { subject: Identifier<'e> },
    KeyState { subject: Identifier<'e> },
    WitnessList { subject: Identifier<'e> },
    ServiceEndpoint { subject: Identifier<'e>, role: Role },   // Role: reused upstream sum
}

pub struct OobiRequest<'e> { scope: OobiScope<'e>, reference: OobiReference }
pub struct OobiCandidate<'c> { source: OobiSource, bytes: &'c [u8] }
pub struct OobiSource { reference: OobiReference, trust: SourceTrust }
pub enum SourceTrust { FirstParty, Directory, WatcherReported, Untrusted }
```

- **Typed references.** `OobiReference` is opaque to the core; adapters give it meaning (a URL, a
  Zenoh key, a file). The core never parses it — it only carries provenance.
- **Resolution request → candidate result.** The host issues candidates into the core; each
  candidate carries its `OobiSource`.
- **Validation outcome** (closed sum): `Accepted(OobiComponent)` — the component sum is
  `KelFragment(SignedEvent)` | `KeyStateClaim` | `WitnessList` | `Endpoint` — or
  `Rejected(OobiRejection)` with the parse/verify cause. Validation is the same discipline as
  §3/§5: SAID verification, signature checks, witness/role membership. A KEL fragment accepted by
  OOBI still flows through the **kevery**; OOBI acceptance is *admission to validation*, never
  acceptance into the KEL.
- **Source/trust provenance.** `SourceTrust` is retained on every candidate and every accepted
  component; the core never *ranks* trust — it records it. (Ranking policy: D4.)
- **Cacheability** (closed sum): `Cacheable { key: CacheKey }` | `DoNotCache`. The key is a pure
  function of scope + validated content; TTLs and storage are adapter/host concerns.
- **Failure classification** (closed sum): `Unresolved { request }` |
  `SourceUnreachable { source, cause }` (adapter-reported, cause preserved) |
  `AllCandidatesRejected { attempts: Vec<OobiRejection> }` |
  `ConflictingCandidates { candidates: Vec<ValidatedCandidate> }`. None of these panic; none are
  strings.
- **Conflicting-candidate handling.** The default law: **retain all conflicting validated
  candidates as evidence and escalate** — never silently pick one. Auto-selection by trust
  ranking is a policy the core does not own (D4 decides whether it ever will).

## 8. Zenoh naming laws

`selo-core::naming` owns the string grammar as **pure, total functions**; the Zenoh typed
key-expression API validates the result only at the adapter boundary (the adapter's obligation —
never the core's dependency).

**Canonical mapping.**

```
expression := aid "/" kind [ "/" protocol ] [ "/" said ] [ "/" incarnation ]
aid          : the canonical CESR Base64URL AID string — passes through unescaped
kind         : one of  kel | keystate | receipts | oobi | witnesses | watchers
protocol     : fixed token [a-z0-9-]   (optional; e.g. a wire-protocol tag)
said         : CESR Base64URL SAID     (optional detail BELOW the AID root)
incarnation  : fixed token [a-z0-9-]   (optional; Bombay-address-scoped ephemera only)
```

Resource kinds (the required minimum, as a closed sum):

```rust
pub enum ResourceKind { KelEvents, KeyState, Receipts, Oobi, Witnesses, Watchers }
```

**Laws.**

1. **AID-rooted stability.** The root segment is always the AID (law §1). `said` and
   `incarnation` are optional *details* below the root; no stable resource name ever embeds the
   latest event SAID as (or above) the root.
2. **Purity and injectivity.** `build(components) -> String` and `parse(&str) ->
   Result<KeyExprComponents, NamingError>` are pure; fixed segment order + kind-specific arity
   make the mapping injective (distinct tuples → distinct expressions) and round-trip-exact
   (`parse(build(c)) == c`).
3. **Normalization.** Kinds are lowercase enum tokens (the enum, not a string, is the source of
   truth); no trailing slash; no empty segments; construction is impossible outside `build`.
4. **Escaping.** Only four character classes occur: the AID and SAID segments are CESR Base64URL
   (`A–Z a–z 0–9 - _`), kind/protocol/incarnation are `[a-z0-9-]`. None contains `/`, `*`, or
   whitespace, so no escaping machinery exists. Free-form strings (human labels, URLs) are
   **rejected** at the type level — they never reach the grammar.
5. **Wildcard rejection.** `*` / `**` are never produced by `build`; they are consumer-supplied
   subscription patterns only. `parse` rejects wildcards in constructed expressions.
6. **Rejection of invalid expressions.** `NamingError` (§9): `InvalidAid`, `UnknownKind`,
   `EmptySegment`, `Wildcard`, `TooLong`, `ArityViolation`, `NonCanonical` (parses but does not
   re-serialize identically).
7. **No identity semantics.** The expression is a routing name. Presence, subscription, or
   liveliness on any expression built here establishes nothing about identity or authority (§1).

## 9. Error sums

One coherent root per failure domain. `thiserror`; every subordinate error converts **losslessly**
(`#[from]`/`#[source]`, never `|_|`, never stringification); no `Box<dyn Error>`; no string-only
errors; no sentinel values; no `#[non_exhaustive]`; **no panics for data or capacity limits** —
those are `Err`. Unknown upstream values arrive as `Option`, not sentinels.

| Root error | Domain | Variants (the brief's required set, placed) |
|---|---|---|
| `ProtocolError` (core) | wire/parse boundary | `Malformed { source: CodecError }` (**malformed protocol input**), `Unsupported { value }` (**unsupported protocol value**) — sources preserved from `keri-codec`/`keri-events`/`cesr` errors |
| `KelRejection` (core) | the fold's rejection sum (§3.3–3.4); *also* the evidence payload of `KeveryVerdict::Invalid` | `InvalidSequence { expected, actual }` (**invalid sequence transition**), `PriorDigestMismatch` (**prior-digest mismatch**), `SigningThresholdFailure { verified, required, source: SigningThresholdError }` (**signing-threshold failure**), `NextKeyCommitmentFailure { .. }` (**next-key-commitment failure**), `InvalidWitnessTransition { reason }` (**invalid witness transition**), `WitnessThresholdFailure { valid, required }` (**witness-threshold failure**), `DelegationDependency(DelegationNeed)` (**delegation dependency**), `ReceiptDependency(ReceiptNeed)` (**receipt dependency**), `MissingPredecessor { missing }` (**missing predecessor**), `Duplicate { recorded }` (**duplicate event**), `Conflicting { evidence: DuplicityEvidence }` (**conflicting event**), `MalformedEvent { source }`, `UnsupportedValue { .. }`, `Structural { .. }` |
| `ReceiptError` (core) | receipt judging (§5.1) | `MalformedReceipt { source }`, `UnknownWitness { prefix }`, `CoordinateMismatch { .. }`, `SignatureInvalid { .. }` |
| `DuplicityEvidence` (core) | **not an error** — a retained evidence type (§4, §5.2) | — |
| `OobiError` / `OobiFailure` (core) | OOBI (§7) | closed sums of §7 |
| `NamingError` (core) | naming (§8) | closed sum of §8 |
| `CustodyError` (core) | custody capability (§6.2) | `Unavailable`, `Refused(RefusalReason)`, `GenerationFailed { .. }`, `SigningFailed { source: SignatureError }`, `RetireFailed { .. }`, `PlatformUnsupported` |
| `PersistenceError` (selo-mnesis) | Mnesis mapping | `Conflict { position }` (**persistence conflict** — note: never reused as a retry-eligible code for overflow/limit, repo rule 3), `AmbiguousResult` (**ambiguous persistence result** — the commit outcome is unknown and must be surfaced, never collapsed), `SourceCorrupt { source }`, `CapacityLimit { limit }` |
| `CapabilityError` (selo-bombay) | runtime/infra | `ExternalUnavailable { capability }` (**external capability unavailable**), `CapacityLimit { limit }` (**capacity limit**), `Cancelled` (**cancellation**), `AdmissionRejected { reason }` (**runtime admission rejection**) |

Conversion rules (lossless, one direction each, sources intact):

- `keri_events::SigningThresholdError` → `KelRejection::SigningThresholdFailure` (`#[from]`);
  `keri_events::ToadError` → `KelRejection::InvalidWitnessTransition`;
  `keri_codec::{EventMessageError, MessageError, ...}` → `ProtocolError::Malformed`;
  `cesr::crypto::{KeyError, SignatureError}` → `ProtocolError` or `CustodyError` per call site.
- `KelRejection` → `KeveryVerdict` mapping is total (§4): every rejection lands in exactly one
  verdict; `Err` at the kevery layer exists only for `CapabilityError`/`PersistenceError` faults.
- Arithmetic: sequence arithmetic is `checked_*` end to end; overflow is
  `KelRejection::InvalidSequence`/`Overflow`, never a panic, never `saturating`.

## 10. Public type proposal

Proposed names — the implementation cards may rename, but every rename is a deliberate edit to
this document. All sketches are **sketches**: they state caller-visible syntax, they are not
compiled yet.

### 10.1 Module layout per crate

```text
selo-core/            (no_std-capable: core + alloc; std only behind features)
  src/
    lib.rs            crate docs, prelude
    error.rs          ProtocolError (+ boundary conversions from upstream errors)
    event.rs          SignedEvent<'e>, EventBytes, re-exports of keri-events vocabulary
    kel/
      state.rs        KelState<'e>, KelSnapshot, SeqNum, EstablishmentRef, Transferability
      transition.rs   incept / ingest — the total mappings of §3.3
      commitment.rs   NextKeyState, NextCommitment, opening law
      threshold.rs    evaluation helpers over reused SigningThreshold
    witness.rs        WitnessSet<'e>, WitnessDelta
    delegation.rs     DelegationEvidence, AnchoredDelegation, DelegationNeed
    kevery.rs         Kevery, KeveryVerdict, Disposition, EvidenceKind, same-sn judgment
    duplicity.rs      DuplicityEvidence, DuplicityLog
    receipt.rs        ReceiptLedger, ReceiptJudgement, ReceiptError
    watch.rs          KeyStateClaim, WatcherAttestation, ReconciliationOutcome
    controller.rs     ControllerMachine, ControllerState, CurrentAuthority, Pending*
    custody.rs        Keeper, KeySpec, KeyCommitment, KeyHandle, SigningRequest, CustodyError
    oobi.rs           OobiResolver port + §7 sums
    naming.rs         ResourceKind, KeyExprComponents, build/parse, NamingError
selo-mnesis/
  src/
    aggregate.rs      KEL aggregate ⇄ Mnesis aggregate mapping
    commands.rs       Selo commands → Mnesis commands
    events.rs         Selo events/state → Mnesis event payloads
    replay.rs         snapshot + replay reconstruction into KelSnapshot
    error.rs          PersistenceError
selo-bombay/
  src/
    actors/
      kevery_actor.rs      kevery-as-actor: typed event intake, verdict routing, escrow parking
      custodian_actor.rs   keeper adapter on Bombay custody capabilities
      watcher_actor.rs     watcher reconciliation intake
    admission.rs           runtime admission policy surface
    composition.rs         wire-up: core ↔ mnesis ↔ bombay
    wire/                  zenoh edge: naming → zenoh typed key-expression validation
    compat/                temporary integration isolation (per project convention; ledger-linked)
    error.rs               CapabilityError
```

Dependency direction (fixed): `selo-bombay → selo-mnesis → selo-core →` published upstream
(`cesr-rs`; `keri-events`/`keri-codec` per D2). Never the reverse; never a skip-layer import
(`selo-bombay` does not import upstream KERI types directly — it goes through Selo's own).

### 10.2 Core type names (proposed)

`KelState`, `KelSnapshot`, `SeqNum`, `SignedEvent`, `EventBytes`, `WitnessSet`, `WitnessDelta`,
`NextKeyState`, `NextCommitment`, `Kevery`, `KeveryVerdict`, `Disposition`, `EvidenceKind`,
`DuplicityEvidence`, `DuplicityLog`, `ReceiptLedger`, `ReceiptJudgement`, `KeyStateClaim`,
`WatcherAttestation`, `ReconciliationOutcome`, `ControllerMachine`, `ControllerState`,
`CurrentAuthority`, `Keeper`, `KeySpec`, `KeyCommitment`, `KeyHandle`, `SigningRequest`,
`IndexedSignatures`, `Retirement`, `CustodyAvailability`, `RefusalReason`, `OobiReference`,
`OobiScope`, `OobiRequest`, `OobiCandidate`, `OobiSource`, `SourceTrust`, `OobiComponent`,
`CachePolicy`, `OobiFailure`, `ResourceKind`, `KeyExprComponents`, `NamingError`,
`ProtocolError`, `KelRejection`, `ReceiptError`, `CustodyError`, `PersistenceError`,
`CapabilityError` — plus reused upstream types named as-is (`KeriEvent`, `SigningThreshold`,
`Toad`, `Identifier`, `Said`, `Digest`, `VerifyingKey`, `BasicPrefix`, `Siger`, `Verfer`,
`Signer`, `Matter`, `Saider`, `Seqner`, `Number`, `Algorithm`, `EventMessage`, the
`*Builder` set; Appendix A).

### 10.3 Caller-visible syntax sketches

Applying an inception event through the kevery (the canonical path):

```rust
use selo_core::prelude::*;

// Wire bytes -> typed event (upstream codec, reused; ProtocolError on failure).
let (message, _rest) = EventMessage::parse(wire)?;          // keri-codec 0.8 (upstream)
let event = SignedEvent::from_wire(&message)?;              // binds bytes + attached sigs

// Fold: the verdict is a value; only infrastructure faults are Err.
match kevery.apply(&kel, &event) {
    KeveryVerdict::Accepted { state, said } => mnesis.commit(said, &state)?,
    KeveryVerdict::Duplicate { of } => { /* idempotent replay: record, advance nothing */ }
    KeveryVerdict::OutOfOrder { expected, actual } => {
        escrow.park(&event, EvidenceKind::PriorEvents { expected_sn: expected.into() });
    }
    KeveryVerdict::DelegationDependency { need } => oobi.request_delegator_evidence(need),
    KeveryVerdict::Conflicting { evidence } => duplicity.record(evidence),
    KeveryVerdict::Invalid { cause } => audit.reject(&event, cause),
    // MissingPredecessor | EscrowCandidate | ReceiptDependency: symmetric.
}
```

Bringing a controller to life (custody is a capability; authority is derived):

```rust
let commitment = keeper.generate(KeySpec { count: 1, ncount: 1, transferable: true })?;
let icp = InceptionBuilder::new(&commitment.verkeys, &commitment.next_digests)?
    .witnesses(&witnesses, toad)?
    .build()?;
let sigs = keeper.sign(&SigningRequest { bytes: icp.bytes(), purpose: SigningPurpose::Kel })?;
machine.submit_pending(PendingInception { event: icp, sigs })?;   // lifecycle: Incepting
// ... on kevery acceptance: machine.activate()?;                 // lifecycle: Active
let authority = CurrentAuthority::derive(&kel_state);             // derived, never stored
```

Naming a resource (pure, total, injective):

```rust
let key = naming::build(KeyExprComponents {
    aid, kind: ResourceKind::KelEvents, protocol: None, said: None, incarnation: None,
})?;                                   // e.g. "<aid>/kel"
let back: KeyExprComponents<'_> = naming::parse(&key)?;  // round-trip: == components
```

Resolving OOBI (transport-free; the adapter delivers candidates):

```rust
let req = OobiRequest { scope: OobiScope::WitnessList { subject: aid }, reference };
for candidate in adapter.deliver(&req) {
    match oobi.validate(&candidate)? {
        OobiValidation::Accepted(component) => cache.put(component.cache_key(), component),
        OobiValidation::Rejected(why) => attempts.push(why),
    }
}
// ConflictingCandidates retains all — never auto-picks (D4).
```

### 10.4 Making illegal states unrepresentable — where practical, and where not

**Practical (enforced by construction):**

- `KelState` has no public constructor or fields; it exists only as a fold output. A KEL without
  a lawful inception is unrepresentable.
- `SeqNum` newtype: no raw `u128` arithmetic can reach the state; overflow is an `Err`.
- `WitnessSet` construction validates `Toad` against the member count (reusing upstream
  `Toad::exact`/`ample`).
- `SigningThreshold` well-formedness is checked at the Selo boundary against the key count
  (upstream `check_well_formed`) before any transition can carry it.
- `SigningRequest` binds the exact bytes; an unbound "sign whatever" call is unrepresentable.
- Naming: expressions exist only as `build` outputs or `parse` successes — a malformed key
  expression cannot exist inside the type.

**Not practical (runtime rejection instead), and why:**

- *A witness present in both `witness_additions` and `witness_removals` of one rotation*, and
  *removal of a non-member*: `keri-events` 0.4.0 owns `RotationEvent` with public `Vec` fields
  (verified — Appendix A row 4). Selo cannot constrain an upstream struct's fields; the law is
  enforced as `KelRejection::InvalidWitnessTransition` at the transition.
- *Conflicting genesis for an AID*: two valid-looking icp events for the same prefix are
  distinguishable only by content comparison at fold time — a property of open-world input, not
  of the type system.
- *Unincepted vs Active split as typestate*: a `Kevery` over two state types would fork the
  entire transition API to eliminate one branch that the verdict sum already names
  (`Accepted` from the empty state). Rejected as API duplication; the fold's totality (§3.3)
  covers the same ground without the fork.
- `NextKeyState`'s `Empty ⇔ NonTransferable` pairing: enforced as a transition-checked
  invariant rather than by dependent typing, which Rust's type system does not express.

## 11. Open decisions — blockers for a human, not hidden assumptions

- **D1 — Who owns the KEL fold?** Published `keri-rs` 0.0.14 (crates.io, verified 2026-09-17)
  already implements `KeyState::incept/ingest`, snapshots, `Rejection`/`Disposition`/
  `EvidenceKind`, `Authority`/`Commitment`/`Witnessing`, a `Custodian` trait, delegation
  evidence, same-sn duplicity judgment, and receipt judging (Appendix A rows 2, 6). The brief and
  repo `CLAUDE.md` assign the fold to Selo and name only "the published cesr crate" as the
  upstream dependency. Decide: (a) Selo owns the fold over `keri-events` types (this document's
  default, as directed), or (b) Selo adopts/wraps `keri-rs` and owns only kevery-as-actors,
  watchers, controller, OOBI, naming, and the mapping layers. Check first: is `keri-rs`'s 0.0.x
  API stable enough to pin, and does its `Rejection` set cover the §4 verdict sum? Owner: Joel.
- **D2 — Dependency-set wording.** `CLAUDE.md` says one published upstream dependency, "the
  `cesr` crate", providing "thresholds" and "KERI event structures" — but the verified published
  reality is: `cesr-rs` 0.11.0 exposes only `b64`/`core`/`crypto`; thresholds, the typed event
  vocabulary (`KeriEvent`, `SigningThreshold`, `Toad`, …) live in the separately published
  `keri-events` 0.4.0, and the wire codec in `keri-codec` 0.8.0 (Appendix A rows 1, 3, 5, 7).
  Also recorded: the bare `cesr` crates.io name is squatted (yanked THCLab crate); the correct
  dependency key is `cesr-rs` with lib name `cesr`. Decide the real dependency set and update
  `CLAUDE.md` to match (it is already modified in the working tree). Owner: Joel.
- **D3 — Pin the KERI spec sections for escrow/receipt semantics.** The escrow disciplines in
  §3–§5 follow upstream `keri-rs` documentation at 5122e03, which itself cites keripy
  (`eventing.py` line numbers, escrow names `.ooes/.pses/.pwes/.ldes`). Before the implementation
  card: pin the KERI spec revision and keripy revision to be cited by differential tests
  (per the verification protocol). Owner: Joel + verification partner.
- **D4 — OOBI conflicting-candidate policy.** This document's default law is retain-all-and-
  escalate (§7). Decide whether any auto-selection by `SourceTrust` ranking is ever allowed
  (e.g., witness lists from a first-party source). Owner: Joel.
- **D5 — Naming grammar namespace.** Root = bare AID (proposed, §8) vs a `selo/` prefix before
  the AID. Affects every published key; decide before the naming card. Owner: Joel.
- **D6 — Controller `Retired` semantics.** Proposed as controller-local with no KERI event
  (§6.1). Decide whether retirement must anchor an ixn (making it third-party visible) or remain
  local. Owner: Joel.

---

## Appendix A — Sources verified this session (2026-09-17)

All claims above marked "verified" trace to these retrievals, made in the original authoring
session (2026-09-17) and carried forward verbatim in this re-emission:

1. **crates.io API** (`https://crates.io/api/v1/crates/…`, HTTP 200 with a User-Agent header —
   the plain curl without one got 403):
   - `cesr-rs`: max/newest **0.11.0**, 14 versions, created 2026-06-29, updated 2026-07-29;
     description "CESR + KERI primitives for Rust as a single feature-gated, no_std-capable
     crate"; published feature set exactly: `alloc`, `b64`, `core`, `crypto`, `default
     (std+core+b64)`, `std`, `test-utils` — **no `stream`/`keri` features**. Library import
     name is `cesr`.
   - `cesr`: unrelated squatted crate (THCLab / mitfik, 0.0.0/0.1.0, EUPL-1.2, **yanked**) —
     hence the `cesr-rs` package name.
   - `keri-rs`: **0.0.14**, "Sans-IO KERI (Key Event Receipt Infrastructure) core built on
     cesr-rs. Under active development."
   - `keri-events`: **0.4.0**; `keri-codec`: **0.8.0** (both "Under active development").
2. **`devrandom-labs/cesr` @ commit `5122e03`** (cloned `--depth 50` to `/tmp/model-cesr`,
   read-only). Workspace members: `cesr`, `cesr-stream`, `keri-events`, `keri-codec`, `keri`;
   edition 2024, rust-version 1.95.0. `crates/cesr/Cargo.toml`: package name `cesr-rs`, lib name
   `cesr`, with the squatted-name comment; `crates/keri/Cargo.toml`: package `keri-rs` 0.0.14,
   lib `keri`, optional `wire` feature.
3. **`crates/cesr/src/lib.rs`**: re-exports `Matter, Saider, Prefixer, Seqner, Siger, Signer,
   Verfer, Diger, Dater, Noncer, Number, Ordinal, Texter, Verser, Labeler, Cigar, CesrVersion`,
   `crypto::{Algorithm, Ed25519, KeyPair, Secp256k1, Secp256r1}`; modules `b64`/`core`/`crypto`
   only (`pub mod` grep). `KeyPair` API: `generate`, `from_seed(_bytes)`, `sign`,
   `sign_indexed`, `verfer`, `verify`.
4. **`crates/keri-events/src/`**: `KeriEvent` sum (icp/rot/ixn/dip/drt); `InceptionEvent` fields
   (prefix, sn, said, keys, threshold, next_keys, next_threshold, witnesses, witness_threshold,
   config, anchors, threshold_form); `RotationEvent` fields (+ `prior_event_said`,
   `witness_additions`, `witness_removals`); `InteractionEvent` fields (+ `prior_event_said`);
   `Identifier` sum; `Receipt` (prefix, sn, said); `SigningThreshold` (`Simple(u64)` /
   `Weighted(WeightedThreshold)`, `satisfied_by`, `check_well_formed`, `SigningThresholdError`
   with 5 variants); `Toad` (`ample`, `exact`, `ToadError`).
5. **`crates/keri-codec/src/`**: `EventMessage::parse`, `sigs`, `wigs`; `Message` sum;
   `ReceiptMessage::parse`, `ReceiptCouple`, `TransferableReceipt`; builders
   (`InceptionBuilder`, `RotationBuilder`, `InteractionBuilder`, `DelegatedInceptionBuilder`,
   `DelegatedRotationBuilder`); error family (`CodecError`, `EventMessageError`, …).
6. **`crates/keri/src/`** (`keri-rs` 0.0.14): `state.rs` — `KeyState<'e>`
   (`incept`, `incept_delegated`, `ingest`, `ingest_delegated`, accessors), `Signed<'e>`,
   `KeyStateSnapshot` (`view`, `genesis`, `advance`), `Transferability`, `EstablishmentRef`;
   `error.rs` — `Rejection` (12 variants: `Delegation`, `InsufficientWitnessReceipts`,
   `MalformedThreshold`, `MissingSignatures`, `NonTransferableState`, `OutOfOrder`,
   `PriorDigestMismatch`, `PriorNextThresholdUnsatisfied`, `Structural`, `Transferability`,
   `WitnessSet`, `WitnessThresholdExceeded`), `Disposition` (`Terminal`/`Contested`/
   `Awaiting`), `EvidenceKind` (5 variants); `authority.rs` — `Authority::verify`,
   `Commitment::opened_by`, `Witnessing::receipted_by`, `Establishment` trait; `custody.rs` —
   `Custodian` trait (`incept`/`rotate`/`sign`), `KeySpec`, `KeyCommitment`, `CustodyError`,
   `SaltyCustodian`, `PathConvention`; `delegation.rs` — `DelegationEvidence`
   (`Anchored`/`HostAccepted`), `AnchoredDelegation`; `duplicity.rs` — `SameSnVerdict`
   (`Duplicate`/`Supersedes`/`Duplicitous`/`Yields`/`Undecided`), `judge_same_sn`,
   `DelegationContest`, `EvidenceError`; `receipt.rs` — `ReceiptedEvent`,
   `TransferableEndorsement`, `ReceiptorEstablishment`, `WitnessIndex`, `ReceiptError`; `wire.rs`
   — `From<&EventMessage> for Signed`. The upstream doc comments cite keripy escrow names and
   `eventing.py` line numbers (relied on as recorded upstream citation, not independently
   verified against keripy this session — see D3).
7. **`devrandom-labs/selo` working tree** (original session, sandbox `cmp_AzNiRxIn`): only
   `CLAUDE.md` (with an uncommitted working-tree modification) and `.obvious/`; no `docs/` yet,
   no code, no manifests. This document was the first file under `docs/`.

**Not verified this session** (labeled wherever relevant): Mnesis and Bombay public contract
type names — no checkouts existed on the selo sandbox in the original session (`/home/user/work/`
held `selo` only); the selo-mnesis/selo-bombay sections fix Selo-side boundaries only and cite
repo `CLAUDE.md`'s responsibility split. The KERI/CESR specification texts themselves (D3 pins
them). A prior memory claim that `keri-codec` exposes a generic SAD SAID API
(`saidify_sad`/`verify_sad`) was grepped for at the inspected revision and **not found** —
excluded from this model. (Note for readers of the recovery copy: this claim was verified only
against the 5122e03 checkout inspected in the original session; it does not speak to other
revisions or branches.)
