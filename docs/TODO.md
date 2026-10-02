# Selo KERI host work queue

The remaining product work formerly tracked as CESR A21–A23 and A29 is owned
here. CESR owns the pure protocol crates and its separate final release review.
Keep these Selo tasks open until their acceptance criteria pass on the published
CESR dependency graph and the chosen Bombay/Mnesis/mnesis-bombay host.

The initial Selo slice is on `main` through [PR #41](https://github.com/devrandom-labs/selo/pull/41).
It uses direct Mnesis/Fjall I/O, remains on `keri-rs` 0.0.15, and has an ignored
wrong-controller-key regression. The corrected five-crate CESR release is now
published; [the migration contract](next-cesr-migration.md) defines Selo's first
gate. Defer the actor-host port until Bombay and mnesis-bombay are ready, as
agreed by the product owner. The existing direct path is a provisional slice,
not production acceptance.

## Remaining work

### [ ] A21 — Durable KEL acceptance across direct and actor hosts

Owners: [KEL aggregate #20](https://github.com/devrandom-labs/selo/issues/20)
and [Kevery #21](https://github.com/devrandom-labs/selo/issues/21).

1. Adopt the published corrected CESR versions and explicit wire limits; unignore
   and pass the signed wrong-key inception regression, then run the full Selo gate.
2. Run the same receive, accepted-evidence lookup, pure decision, atomic
   append, outbox and acknowledged-effect path from both direct and Bombay
   entry points. Use Mnesis/mnesis-bombay for durable host composition when its
   contract is ready.
3. Prove duplicate commands, competing events, ambiguous append results,
   conflict/retry, crash after commit, rehydration, evidence-version changes and
   same-sequence recovery across restarts. Preserve immutable losing facts.

Accept when both hosts produce the same protocol outcomes and only a committed
intent plus a named receipt establishes durable delivery.

### [ ] A22 — Durable evidence and escrow progress

Owners: [Kevery #21](https://github.com/devrandom-labs/selo/issues/21) and
[witness hosting #22](https://github.com/devrandom-labs/selo/issues/22).
The first prior-event, source-index and work-fact slices are recorded in the
[escrow contract](escrow-contract.md).

1. Give every awaiting KEL, TEL, credential, IPEX and discovery disposition an
   exact dependency coordinate, deduplication key, durable request, wake trigger
   and typed terminal outcome.
2. Make source subscriptions and re-drive durable through cursor checkpoints,
   lost replies and restarts. Authenticate witness/delegation routing before a
   receipt wakes a candidate. Recheck the pure decision at acceptance.
3. Bound work by tenant, candidate, signature and storage quotas; define
   deadlines, cancellation, supersession and retry ownership outside the core.
4. Run fault and restart tests, then the full Selo/Mnesis/Bombay gate.

Accept when every awaiting state has tested progress or termination behavior.

### [ ] A23 — Custody and client/agent trust boundary

Owner: [controller lifecycle #24](https://github.com/devrandom-labs/selo/issues/24).
The direct first slice and test-only device double are recorded in the
[custody contract](custody-contract.md).

1. Define and implement local approval, secret storage, next-key generation,
   remote signer permissions and encrypted backup/recovery in the client or
   device boundary. Keep device I/O out of the pure KERI decision.
2. Make prepare, sign, accepted append, device promotion and acknowledgement
   recoverable after denial, abandonment, restart and ambiguous results.
3. Run genuine client/agent transcripts through the selected profile with a
   durable device backend and the corrected published CESR graph.

Accept when rotation and recovery cannot strand the device at a key generation
that disagrees with the accepted KEL.

### [ ] A29 — Multisig, witnesses and recovery in the host

Owners: [KEL aggregate #20](https://github.com/devrandom-labs/selo/issues/20),
[Kevery #21](https://github.com/devrandom-labs/selo/issues/21) and
[witness hosting #22](https://github.com/devrandom-labs/selo/issues/22).
CESR already supplies the pure threshold, sparse `ondex` and state decisions;
Selo's first direct signed-share, witness and recovery transcripts are
provisional host evidence.

1. Complete authenticated, exact-body proposal agreement, partial-signature
   and witness-receipt collection, participant consent and dissemination.
2. Prove delayed receipts, duplicate shares, sparse prior-next indices,
   witness changes, conflicting proposals, same-sequence recovery and
   delegation evidence across durable restarts and both host entry points.
3. Run the full oracle, fault, CESR and Selo/Bombay/Mnesis gates after A21 and
   A22 are accepted.

Accept when real multi-party transcripts establish liveness and rejection
laws, rather than only a small threshold unit test.

## Source record

The [CESR handoff history](https://github.com/devrandom-labs/cesr/blob/6d8b7cc2013a46b5fe952e13589379ecf127079b/docs/TODO.md)
contains the pre-transfer A21–A23/A29 slices and their earlier test evidence.
Current task status and further implementation evidence belong in this queue
and the linked Selo issues.
