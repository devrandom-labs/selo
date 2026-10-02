# Corrected CESR dependency gate for Selo KEL acceptance

Status: required before `selo-kel` accepts untrusted KELs. Selo's current
dependency graph still uses `keri-rs` 0.0.15, `keri-codec` 0.9.0 and
`keri-events` 0.5.0. Corrected CESR versions are now published, but Selo has
not adopted them. Do not treat the storage transaction gate as an
authentication gate.

## Reproduced incompatibility

`scripts/keripy_a21_basic_attack.py` generates the exact signed fixture in
`crates/selo-kel/tests/corpus/invalid-basic-key.cesr`. The event has a
basic AID belonging to one key, a different controlling key and a valid
signature by the controller. The pinned keripy reader rejects the SAID-valid
body with `Mismatch prefix`. Against the published Selo dependency graph,
running the ignored Rust regression explicitly returned
`Ok(Committed(InMemoryAllPos(4)))`. It remains ignored only so the other
storage tests can run; it must be unignored and pass before release.

## Checked local migration

An isolated `/tmp/selo-a21-patched` copy used temporary Cargo path patches
to all five corrected CESR worktree crates. The production API adaptations
needed there were:

1. Supply a caller-selected `MessageLimits` to the two
   `EventMessage::parse` calls, with bounded `FrameLimits` and `JsonLimits`.
2. Supply the same `JsonLimits` to `KeriEvent::deserialize` during accepted
   fact construction.
3. Apply the parsing limit to the signed-fixture test helpers.

The patched copy passed `cargo test --workspace`, the explicitly ignored
wrong-key test via `cargo test -p selo-kel -- --ignored`, and strict
all-target/all-feature Clippy under `nix develop`. The actual Selo manifest
still uses only published packages; the copy is an API compatibility probe,
not a dependency override for release.

On the direct KEL branch, `audit_kel` now uses the same validation loop as
`load_kel` but returns the first rejected persisted envelope, its typed
reason and the last verified storage/KERI coordinate. It is read-only; it
neither deletes the rejected row nor advances a trusted head. A Fjall restart
test inserts a repeated inception as an accepted schema-1 fact at storage
version 2, then checks the exact original row, preceding sequence/SAID and
unchanged log. The [replay audit command](kel-replay-audit.md) exports that
first rejected row from a disposable Fjall copy. A quarantine store and
reviewed recovery migration are still required.

## Release sequence

1. **Complete:** CESR published `cesr-rs` 0.12.0, `cesr-stream` 0.7.0,
   `keri-events` 0.6.0, `keri-codec` 0.10.0 and `keri-rs` 0.1.0 in dependency
   order. No local path patch belongs in Selo's committed manifest.
2. Update Selo's published CESR versions and implement the explicit work
   limits at its wire boundaries. Preserve the one-mebibyte signed-frame
   policy and check truncation/remainder behavior.
3. Remove the `#[ignore]` from
   `basic_prefix_cannot_be_controlled_by_an_unrelated_signed_key`, run it
   alone and then run `nix flake check -L` on the published dependency graph.
4. Only then revisit A21's authentication acceptance and the Bombay host.
