# Kevery evidence and escrow contract (card #21, A22)

Status: missing-prior KEL slice and manual controller-share assembly implemented;
the wider workflow remains open. This contract is based on the corrected
CESR source tree and must be rechecked after its coordinated published release.
The committed Selo dependency graph still uses `keri-rs` 0.0.15, whose
`EvidenceKind` has only the KEL subset. A21's wrong-key inception regression
remains an explicit release blocker; escrow must not make that ingress live.

## Ownership and identity

`keri-rs` returns `Terminal`, `Contested`, or `Awaiting(EvidenceKind)` without
I/O. Selo owns the durable candidate, typed evidence request, deduplication,
indexing, quotas, logical deadline and re-drive policy. The Mnesis committed
log is the authority; Bombay may wake a worker but cannot make a candidate
accepted or delivered. A retry uses the same candidate command identity and
exact body bytes; additional signatures or receipts are separate evidence
facts. A contested candidate goes through same-sequence duplicity/recovery
judgment, never the normal retry queue.

An evidence request needs a *specific coordinate*, not merely an
`EvidenceKind`: `(namespace, owner AID or registry, protocol sn or SAID,
dependency kind, referenced coordinate)`. Its durable dedup key is the
canonical encoding of that tuple. A candidate waiting on the key is named
by `(owner, candidate SAID, command ID)`; a second wire frame with the same
SAID contributes attachment evidence and does not replace the original body.
The host must reject a dependency it cannot bind to a validated coordinate.

| Awaiting kind in corrected CESR | Owning evidence and re-drive trigger |
| --- | --- |
| `PriorEvents { expected_sn }` | Accepted KEL/TEL fact for the exact owner and next missing sequence; advance only the waiting chain. |
| `Signatures` | Distinct verified controller signatures over the exact candidate body and signer coordinate. |
| `WitnessReceipts { valid, required }` | Distinct verified witness receipts under the governing historical witness set; re-drive at TOAD. |
| `BackerReceipts { valid, required }` | Distinct verified TEL backer receipts under the anchored management state; re-drive at its threshold. |
| `DelegationEvidence` | Accepted delegator KEL seal and historical state authorizing this delegate event. |
| `ReceiptorEstablishment` | Accepted establishment event at the endorsement's transferable receiptor coordinate. |
| `RegistryState` | Accepted `vcp`/`vrt` management head for the named registry. |
| `IssuerState` | Accepted issuer KEL state at the referenced historical coordinate. |
| `KelAnchor` | Accepted issuer KEL anchor named by the TEL source seal. |
| `TelAnchor { sn }` | Accepted registry management event at that `ra` sequence. |
| `CredentialSchema` | Locally admitted Draft 7 schema whose `$id` is the referenced SAID. |
| `CredentialTelState` | Accepted per-credential TEL head under the named registry and credential SAID. |
| `CredentialChain` | Required chain credential and accepted status under the referenced edge. |
| `IpexPrior` | Accepted exact prior conversation SAID. |
| `IpexSenderState` | Accepted historical sender KEL state at the EXN signature coordinate. |
| `IpexCredential` | Referenced schema or TEL credential facts for the embedded ACDC. |
| `IpexPathedProof` | Exact `e.acdc` pathed proof over the embedded ACDC bytes. |
| `IpexAnchorState` | Accepted historical KEL state for the grant's embedded issuance anchor. |
| `DiscoverySignerState` | Accepted signer KEL at the routed reply's `-F` establishment seal. |
| `DiscoverySubjectState` | Accepted subject KEL head backing a key-state notice. |

## Durable progression laws

1. Retain the raw candidate and every distinct attachment before deciding.
   Record a pending result with its dependency key and evidence versions. A
   crash between those writes must be discoverable by replaying candidate
   observations from `$all`; no in-memory queue is authoritative.
2. Evidence arrival is a committed fact. Use its exact key to select waiting
   candidates, then reload accepted KEL/TEL/credential/conversation state and
   run the pure decision again. A stale or unrelated fact cannot wake another
   key. A re-drive may change the requested key without losing the candidate.
3. Accept only through A21's atomic KEL/command/intent transaction. An
   ambiguous store result requires marker reconciliation before further
   attempts. A terminal verdict closes the pending record; a contested verdict
   enters the duplicity/recovery path with both raw candidates retained.
4. Enforce per-tenant pending-count, evidence-byte and fan-out bounds before
   admitting new work. Reject over-quota input with a typed resource outcome.
   A caller-supplied logical deadline closes pending work; network fetch and
   clock policy remain host ports. Cancellation stops a worker, not a committed
   pending record. Retry backoff is explicit and bounded.
5. Restart must reconstruct the same pending keys and evidence versions.
   Duplicate evidence is idempotent. Repeated absent evidence does not cause
   an unbounded retry loop. Supersession/recovery is a separate transition.

## First executable slice and evidence

`tests/escrow.rs` sends a real signed interaction before its inception. The
initial red test could not compile because no pending or re-drive path existed.
`receive_or_park` now writes an immutable per-command missing-prior record;
`redrive_prior` loads the exact saved request, waits for the accepted KEL
predecessor, then uses the same A21 acceptance transaction and closes the
pending stream. A Fjall restart preserves the pending record. A separate test
simulates a crash after atomic candidate/request observation but before
parking: bounded `$all` replay finds the command and `recover_request`
records its pending dependency. `tests/faults.rs` injects a lost reply after
pending resolution and confirms read-back reconciliation. The rejected-command
test first showed that command ID reuse could change the outgoing intent; the
initial atomic candidate/request observation now binds AID, wire digest and
exact intent, including across Fjall restart; a separate test proves a rejected
command ID cannot be rebound to another AID and the attempted second raw
candidate does not commit. The published-dependency test
suite still ignores the wrong-key basic inception security regression.

`PriorWakeIndex` rebuilds from bounded committed-log replay and consumes later
committed pending facts. Independent pinned keripy signatures for a second AID
and a sequence-2 event prove lookup by exact `(AID, missing sn)` wakes only the
affected command. After re-drive, its committed resolution removes that
command from the live index while an unrelated AID remains pending. Scan and
active-pending capacity limits fail closed; the fixture generator is
`scripts/keripy_a22_prior_fixtures.py`.

`PriorLogWorker::poll` now processes a bounded committed `$all` batch from its
exclusive cursor. It observes pending facts, immediately checks newly pending
commands against the accepted head, and wakes the exact `(AID, sn)` on an
accepted KEL fact. A host can call it after notification or on a schedule;
notifications never authorize re-drive. A fresh worker replays `$all` after
restart and rechecks pending commands even when the predecessor had already
arrived. A transient re-drive read leaves the cursor before the failed row and
rolls back its in-memory index entry, so the next poll can retry. Tests cover
Fjall restart, repeat replay and that transient failure. A positive row limit
returns the completed count for the next poll; zero rows fail without cursor
progress. The restart test now drains one committed row at a time, including
facts appended by its own re-drive, and reaches one accepted outcome.

The worker can now commit its active prior index and processed `$all` position
together through Mnesis `SnapshotStore<Vec<u8>, AllPosition>`. Fjall's
`projection` feature stores that pair atomically. A same-schema checkpoint is
validated and resumes from the saved position; an absent or stale schema
returns a fresh worker for full committed-log replay. Corrupt same-schema
payloads and a checkpoint whose active set exceeds the host's new bound fail
closed. Resolved-command tombstones are omitted from the derived snapshot:
their versioned immutable pending streams and facts before the cursor remain
the authority. A restart test restores a live pending dependency, consumes a
later accepted predecessor exactly once, checkpoints its resolution and
restores an empty live index. Saving before the first processed row is refused.
The host owns one checkpoint writer and decides when to call `poll` and
`checkpoint`; replay remains available when no checkpoint can be used.

## First controller-share assembly slice

`scripts/keripy_a22_partial_fixture.py` at CESR's pinned Keripy revision
generates a threshold-2 inception with two one-signature frames and a full
two-signature frame over byte-identical body/SAID. Each partial frame sent
through `accept_candidate` records its raw candidate and command request but
receives `Awaiting(Signatures)` without an accepted KEL fact. After Fjall
restart, `assemble_controller_shares` reloads both atomic observation facts,
checks exact AID/body equality and V1 framing, deduplicates full qb64
signatures and emits the byte-identical full frame. A separate aggregate
command then uses the ordinary A21 acceptance transaction. Tests reject a
different body, different AID, missing or unclaimed source command and a
duplicate share that cannot fake a threshold. The assembler rejects witness
receipts because dropping them would change the evidence; witness collection
needs its own indexed path.

The call is explicit and bounded to 64 source frames and a one-mebibyte
output. It is not an automatic signature escrow or agreement protocol:
Selo now provides a bounded `ProposalWakeIndex` over committed atomic
candidate/request observations. It identifies source command IDs by AID and
exact body digest and rebuilds them after restart, skipping malformed retained
wire. Assembly rereads each source and authentication remains in the KERI
acceptance path. `ProposalLogWorker::poll` now follows committed `$all` rows
with an exclusive in-memory cursor and returns newly touched body-specific
source lists in log order. A bounded batch returns its collected wakes before
advancing to the next batch; a zero-row limit fails without cursor progress.
The worker now holds a batch with wakes until `record_pending` atomically
commits its exact body-specific source list as `selo.proposal.work` in a
content-addressed stream. A repeated or ambiguous append reconciles against
the exact stored payload. Only then does `acknowledge` advance its cursor.
The schema-1 payload is a count followed by a 44-byte AID, 32-byte body
digest, source count and 16-byte command IDs for each wake. Its stream suffix
is BLAKE3 of those bytes. It is a bounded hint, so any processor must reread
source facts and authenticate the assembled KERI event. `decode_proposal_work`
validates the persisted key, schema, byte bounds, AID shapes, counts and
strictly ordered source IDs before exposing that hint. Repeated `poll` calls
return the same unacknowledged batch. A later
corrupt/read-failed row leaves earlier wakes available before the bad row is
retried. Rows with no wakes advance automatically. A version-1 checkpoint
atomically pairs the bounded source index with the acknowledged `$all` cursor.
It refuses a pending wake batch; absent/stale snapshots replay the log and a
corrupt current-schema snapshot fails closed. The work fact is the durable
handoff boundary.
`assess_proposal_wake` can already reread its source commands, assemble the
exact frame, check the work body's digest and classify the current pure KEL
decision as ready, awaiting, contested or terminal without a write. A ready
result is only a snapshot of the current head. `consume_proposal_work` decodes
one committed work fact, assesses its exact source list and submits a ready
frame through `accept_candidate`. Its command ID is derived from the work key
and wake index; the caller supplies stable intent bytes. Acceptance rechecks
the head and reconciles conflicts or ambiguous writes. A duplicate after an
earlier accepted work command rereads its exact marker and returns the prior
commit. `ProposalWorkLogWorker` scans bounded `$all` rows for queued work,
processes one fact per poll and checkpoints its cursor only after processing.
Absent/stale cursor snapshots replay the log; corrupt current-schema state
fails closed. A crash after acceptance but before checkpoint repeats the same
command and finds its marker.
For a terminal pure KEL decision without a matching prior work command, the
consumer now atomically records one `selo.proposal.resolved` fact before it
advances. Its stream is keyed by the committed work key and wake index; the
schema-1 payload binds that work hash, index and body digest to the terminal
classification. A repeated work poll reconciles the exact fact after an
ambiguous append; conflicting or unreadable facts hold the cursor. This is a
durable observation of a pure decision against the head read by the worker,
not an atomic snapshot of concurrent ingress. It records neither a complete
typed rejection reason nor an operator policy for contested work.
The Fjall tests include a previously accepted candidate that produces a
terminal duplicate from a later queued work fact. They verify one durable
resolution through a retry before cursor checkpoint and after restart. Another
test observes one share, replays after restart, then wakes the same
body with two source commands when the second share commits. It also executes
the work reader across a Fjall restart, including replay after an accepted
command but before its cursor checkpoint. A second Fjall transcript uses a
controller-only witnessed inception, then a delayed witness receipt after
restart; the same work reader moves from awaiting a receipt to accepted and
reconciles the accepted command on another restart. A host still must schedule the
reader continuously, decide which proposal to pursue, retain signer identity
as a separate durable fact,
enforce per-tenant quotas and coordinate participant consent/dissemination.
Those remain A22/A29 work.

These are cursor-driven committed-log pollers with optional atomic prior,
proposal-source and work-consumer checkpoints, not a host-owned perpetual
subscription. The proposal-source checkpoint includes bounded claimed witness
positions; it cannot authenticate them or replace the historical witness check.
`ProposalLogWorker::poll` returns wakes for `record_pending` to enqueue before
`acknowledge`, so its checkpoint cannot hide them. The work consumer performs
readiness and acceptance when a host polls it, but there is no perpetual
subscriber, full terminal-resolution policy or retry scheduler. The host does not yet
automatically merge partial signatures or receipts, enforce per-tenant pending
quotas or logical deadlines, or cover delegation, TEL, credential, IPEX and
discovery evidence. Those remain card #21/A22 work. The
published CESR migration and A21 host are prerequisites to a release claim.
