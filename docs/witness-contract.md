# Witness receipt and hosting contract (card #22, first slice)

Status: manual late-receipt assembly and witnessed direct recovery are implemented.
Receipt generation, automatic collection, witness KEL hosting, witness rotation
and KAACE are open. The published `keri-rs` wrong-controller-key regression
remains ignored, so this is not an untrusted ingress release gate.

## Authority and evidence

A witness is a key in the event's governing historical witness set, distinct
from a controller signer. The KERI decision checks each indexed witness
receipt over the exact serialized event body and counts distinct valid witness
positions toward the historical `bt`/TOAD. A controller signature cannot
replace a witness receipt. A late receipt must address the same AID, event
SAID/body and governing witness position. The host retains the raw receipt
frame under a separate stable command ID; it is evidence, not acceptance.

The host must not advance an accepted KEL head or deliver a resulting intent
until the pure KERI decision validates both controller authority and witness
threshold. A conflicting same-sequence body is competing evidence. A
notification or witness claim without a committed raw fact cannot authorize
re-drive.

## Executable first slice

`scripts/keripy_a29_witness_fixture.py` at CESR's pinned Keripy revision
generates one basic controller inception with one basic witness and TOAD 1.
It writes controller-only, receipt-only, full and unrelated-key receipt
frames over the exact same body. The controller-only frame receives
`Awaiting(WitnessReceipts)` and commits no accepted KEL fact. After Fjall
restart, `assemble_event_evidence` reads the separately committed
candidate/request observations, binds AID and exact body bytes, deduplicates
controller and witness indexed signatures independently, and writes one
deterministic V1 `-A` then `-B` attachment sequence. A distinct aggregate
command submits that frame through A21's atomic acceptance path. The merged
bytes match the pinned full frame. A correctly signed receipt from an
unrelated key at witness index 0 still leaves the decision awaiting a valid
receipt; its raw candidate remains available for audit.

A second pinned inception declares three witnesses and TOAD 2. Controller
evidence and the first receipt are committed before Fjall restart. Repeating
that receipt under the same source command yields one deduplicated witness
position and an exact `Awaiting(WitnessReceipts { valid: 1, required: 2 })`
decision. A later receipt from witness position 2 produces the pinned full
frame and permits one aggregate acceptance. Position 1 need not sign; the
threshold counts distinct valid historical witness positions.

A pinned rotation replaces its only witness. The witnessed inception commits,
then the rotation controller share and a receipt from the cut witness remain
separate raw observations across Fjall restart. Their merged frame still
awaits one valid receipt under the rotation's resolved witness set. A receipt
from the added witness at position 0 assembles to the exact pinned full frame
and permits one rotation acceptance. The old receipt cannot be carried forward
from the predecessor's historical witness set.

A separate pinned Keripy transcript commits a witnessed inception followed by
two interactions. A signed, witnessed rotation at sequence 1 supersedes the
interactions under the core same-sequence recovery judgment. Selo validates
that rotation against the snapshot at sequence 0, then replaces only its
canonical projection suffix. The four accepted facts remain in their original
append order. After Fjall restart, loading the stream reconstructs the
recovered head at sequence 1; an interaction signed by the new controller and
receipted by the new witness advances it to sequence 2. Reoffering the old
sequence-2 interaction cannot enter that canonical branch. The fixture script
is `scripts/keripy_a29_recovery_fixture.py`. A second, independently valid
signed rotation over the same prior but a different SAID is retained as raw
candidate evidence and receives a typed duplicity result after restart; it
does not append a fifth accepted fact before the new-branch interaction. The
old witnessed sequence-2 interaction also fails its prior link while the
recovered head is still at sequence 1.

`scripts/keripy_a29_rekey_fixture.py` pins a threshold-2 inception with two
controllers, four next-key commitments and one witness. A rotation reveals
committed positions 3 and 1 as current signer indices 0 and 1, cuts the old
witness and adds a new one. Two separate controller shares plus the old
receipt remain unaccepted. After Fjall restart, the new-witness receipt lets
the assembler reproduce the pinned full frame and commit the rotation. A
valid signature with an uncommitted `ondex` is rejected before acceptance.
After another restart, a byte-identical interaction body signed and receipted
by the old participants fails; the new controllers and witness accept it.
The old frame remains in raw candidate storage. This is a manually submitted
multi-party transcript, with no agreement or automatic readiness policy.

The assembler is bounded to 64 source frames and one mebibyte of output. It
does not verify receipt signatures itself; `accept_candidate` is the
authentication gate. It requires each source to have an atomic candidate and
request observation. The controller-only entry point continues to reject
witness material so it cannot silently drop evidence.

`ProposalWakeIndex` now reads only committed candidate/request observations
and indexes their AID plus serialized body digest and claimed witness positions.
A live host may observe a
committed request fact; bounded `$all` replay rebuilds the same source list
after restart. Lookup returns stable command IDs for the exact body, which a
host can pass to `assemble_event_evidence`; assembly rereads each source and
the pure fold authenticates the merged result. Malformed or unsigned but durably
retained ingress is skipped as non-proposal evidence, while a broken atomic fact pair
fails closed. Global and per-AID source limits, plus a replay-row limit, fail
closed without exposing a partial rebuilt index. This is a wake hint API;
`ProposalLogWorker::poll` now emits body-specific source lists from bounded
committed-log batches. Restart replays the source observations and a later
share wakes the exact body again. A returned batch repeats on later polls
until the host acknowledges durable handling; a corrupt later row cannot
conceal an earlier wake. The schema-2 proposal checkpoint atomically preserves
the bounded claimed-position hints with the acknowledged cursor; schema-1
snapshots replay the committed log, and corrupt schema-2 snapshots fail closed.
The lookup only narrows candidate commands. Its position is untrusted until
the KERI fold verifies the signature against the governing historical witness
set. There is no host-owned subscription or automatic aggregate command yet.

## Remaining card #22 and A29 gate

- Host-owned subscription and exact `(AID, event SAID, witness set, position)`
  authenticated receipt wake trigger, per-tenant quotas, logical deadline
  and bounded retry policy. The derived index distinguishes only claimed
  positions and does not decide readiness or historical witness authority.
- Witness receipt generation and dissemination, other AIDs' KEL hosting,
  witness key rotation and historical-set re-evaluation.
- Broader conflicting receipts/proposals and delegated recovery after restart;
  receipt re-evaluation after recovery.
- KAACE agreement and independent oracle/fault review, plus corrected
  published CESR adoption and the unignored wrong-key regression.
