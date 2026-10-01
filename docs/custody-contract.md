# Controller custody contract (card #24, first direct slice)

## Ownership and selected profile

Selo stores authenticated public KEL facts, raw signed candidates, command
markers, opaque promotion tickets, and effect receipts. The client SDK or
hardware/remote signing device owns root salt, private keys, key derivation
state, local user approval, encrypted backup and recovery. A Selo service has
no generic signing endpoint and must not receive a salt, passcode, private
key, or backup plaintext. A promotion ticket is an opaque, non-secret device
handle, bounded to 4096 bytes; the device must reject one that does not match
its locally approved command, AID and rotation SAID.

The first direct controller profile is KERI V1 JSON/text, transferable Ed25519
current and next verification keys, BLAKE3-256 next-key commitments, and one
signed `rot` frame. CESR's `Custodian` and `SaltyCustodian` expose the local
derivation/signing primitive. `SaltyCustodian::rotate` mutates its counters,
so an SDK using it must prepare on a shadow copy or persist a local pending
generation before returning a signed frame. `SaltyParams` excludes the salt;
it is not a backup by itself. Device binding, passcode KDF policy, secret
zeroization, encrypted backup format, hardware key attestation, multisig and
delegation are SDK or later-profile decisions; Selo does not claim to provide
them in this slice.

## Exact rotation exchange

1. The controller calls `prepare_rotation` with an AID and stable 16-byte
   command ID. Selo reloads and validates the accepted KEL, then sends the
   device a `RotationRequest` containing only that AID, command ID, latest
   accepted SAID and next sequence. Missing or corrupt KEL state fails closed.
2. The device requires local approval for this exact tuple, derives or uses
   its locally held next key, and durably records a pending operation keyed by
   command ID before returning one signed frame and a non-secret ticket. It
   retains the prior active generation until promotion. A rejected request
   returns an error without Selo storage effects.
3. Selo checks the returned frame's AID, predecessor SAID and sequence. On
   `submit_rotation`, the KEL decision authenticates the signature and next
   commitment against the accepted head. The raw candidate is retained;
   accepted fact, command marker and promotion intent commit atomically. A
   rejected or ambiguous append must not advance device generation.
4. `promote_rotation` reads the committed intent, checks its signed candidate
   and exact accepted command marker, then calls the device with the same
   command ID, AID, rotation SAID and ticket. The device verifies its pending
   operation, durably promotes exactly once and returns an acknowledgement.
   Selo records a receipt only after acknowledgement. Lost replies can repeat
   this call; the device must return the same result for the same command.

The device must support these recovery cases:

| Interruption | Required next action |
|---|---|
| Before signed frame or after abandoned preparation | Keep prior generation; expire the local pending operation only after checking Selo has no accepted marker for its command. |
| Rejected KEL decision or confirmed append conflict | Keep prior generation; return the rejection to the user. Retain a competing signed frame as evidence, never as authority to promote. |
| Ambiguous acceptance append | Query the exact command marker and outbox; do not create a different rotation under the same command ID or promote before confirmation. |
| After committed acceptance, before device call | Replay the committed outbox after restart; the device must still recognize the pending ticket. |
| After device promotion, before Selo receipt | Retry the same command; the device returns its durable prior acknowledgement. |
| Device unavailable | Keep the committed outbox pending and retry under bounded policy; do not roll the accepted KEL backward. |

An already accepted rotation supersedes a stale preparation. The device must
refuse stale predecessor requests, and Selo rechecks the signed frame at
submission. Selo's current tests cover rejection, unauthorized preparation,
exact-head preparation, committed-only promotion, device denial, restart and
idempotent receipt. A forged outbox plus receipt cannot bypass the accepted
command-marker check. A Fjall restart test simulates a device that promotes
once but loses its first acknowledgement: Selo leaves the receipt absent,
retries the same command after restart, records exactly one receipt, and does
not call the device after that receipt exists. That earlier device double keeps
its idempotency state only in memory. A separate test-only Fjall device double
now persists an approved `(command, AID, SAID, ticket)` claim and a version-2
promotion fact in its own directory. Its lost-reply test closes and reopens
both the Selo and device stores; the retry finds one device promotion and
records one Selo receipt. A mismatched approved ticket cannot promote or
create a receipt. This verifies the durable acknowledgement seam, but the
double uses a pinned signed fixture and holds no root salt or private key.
A real SDK backend for preparation, key custody, backup/recovery and
hardware/remote signing remains card #24 acceptance work.

The fault harness also injects a rotation acceptance failure before commit and
a committed acceptance whose reply is lost. Neither case calls the device
during submission. The former has no promotion intent and cannot advance the
device; the latter reconciles the command marker and permits one later
promotion.
