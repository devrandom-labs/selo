# Accepted KEL replay audit and rejected-row export

This procedure applies to a **stopped, disposable copy** of a Fjall store.
Opening a Fjall directory can update database files. Never point the audit
command at the only copy or at a live writer. The command itself only reads
accepted facts through `audit_kel`; it never deletes, rewrites or promotes a
fact. It reports the first row that fails current revalidation for one AID.

## Capture and inspect

1. Stop all writers or take a storage snapshot that guarantees a coherent
   Fjall directory. Preserve the source snapshot as immutable evidence and
   record its file inventory and hashes using the operator's normal backup
   controls. Make a second disposable copy for the audit.
2. From a build using the intended **published** CESR dependency graph, run:

   ```sh
   cargo run -p selo-kel --bin selo_kel_audit -- \
     /path/to/disposable-store-copy \
     '<44-character AID>' \
     /path/outside/store/new-export-directory
   ```

   The output directory must not exist and must be outside the store copy.
   An accepted nonempty stream prints `accepted: <AID>` and creates no export.
   A rejected row prints its storage version and creates the export. A missing
   AID, store read or filesystem error exits nonzero; a partly written export
   must be discarded and retried with a fresh output directory.
3. Preserve `payload.bin`, `event-type.txt`, optional `metadata.bin`,
   `reason.txt` and `manifest.txt` together. The binary files hold the exact
   bytes returned by the persisted envelope. The manifest identifies the
   AID, storage/schema version, last verified storage/KERI coordinate, byte
   length, BLAKE3 payload digest and metadata presence. Recalculate the
   payload digest independently before sharing or using the artifact.
4. Compare the source snapshot's file inventory and hashes after audit.
   Keep the source snapshot, export, build revision and dependency lockfile
   for review. Treat payload and metadata as sensitive identity evidence.

## Recovery boundary

`audit_kel` and this command are inspection tools. A rejected accepted fact
does not become valid by moving it to another stream, and the accepted log
must not be truncated in place. Hold delivery for the affected identity and
retain its raw competing evidence and outgoing intent history. A reviewed
migration must specify how to quarantine the bad row, reconstruct trusted
state, preserve command and effect identities, and prove rollback without
redelivery. That migration has not yet been implemented or approved.

The draft `deliver_intent` now refuses an outbox without its exact command
marker, a marker naming no accepted wire fact, or an AID whose accepted KEL
fails replay under the validator in the running binary. It performs the
complete KEL replay before each sink call, so its cost grows with that AID's
accepted history; a bounded startup audit and checkpointed delivery gate are
still needed for constrained hosts. This per-call check is not a coherent
snapshot with concurrent ingress. Keep writers stopped during migration and
do not treat it as a quarantine or repair operation. The currently published
CESR graph still accepts the known wrong-controller inception; only adoption
of corrected published crates makes that particular row fail replay.

## Full replay cost sample

The ignored `a30_replay_cost` integration test constructs one signed,
transferable V1 inception and 1,023 signed interactions, then stores each as
an accepted schema-1 Fjall row. It calls the public `audit_kel` 11 times at
each history size, outside fixture creation, and reports the median. Run it
explicitly in release mode:

```sh
nix develop -c cargo test --release -p selo-kel --test a30_replay_cost -- \
  --ignored --exact accepted_kel_replay_cost_by_history_length --nocapture
```

On Apple M4 Pro/aarch64-darwin with the current published CESR dependency
graph, one execution reported:

| Accepted facts | Median full replay |
| ---: | ---: |
| 1 | 0.207 ms |
| 16 | 0.554 ms |
| 64 | 2.490 ms |
| 256 | 7.490 ms |
| 1,024 | 30.151 ms |

The store stayed open with no concurrent writer, so these are warm-cache
samples of one synthetic interaction chain. The test does not include a
command-marker/outbox read, sink call, receipt write, cold startup, recovery
branches, a constrained device, or corrected unpublished CESR. `audit_kel`
uses the same full replay loop as the current delivery guard; the measurement
therefore demonstrates the linear per-delivery component, not end-to-end
delivery latency. A bounded startup/cursor policy and target-device workload
remain A30 release decisions.
