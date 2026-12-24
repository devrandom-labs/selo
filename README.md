# Selo

**Selo** is a Rust [KERI](https://trustoverip.github.io/tswg-keri-specification/) identity platform — combining a single multi-role network binary (`selo-node`) for Witness, Registrar, Relay, Router, and Watcher infrastructure with a family of `#![no_std]` / `wasm32` client, verifier, and [Bombay](https://github.com/devrandom-labs/bombay) mesh libraries.

Built on DevRandom's published [`cesr`](https://github.com/devrandom-labs/cesr) sans-IO protocol stack (`cesr-rs 0.13`, `cesr-stream 0.8`, `keri-events 0.7`, `keri-codec 0.11`, `keri-rs 0.2`), [`mnesis`](https://github.com/devrandom-labs/mnesis) (`0.8`), and [`bombay-rs`](https://github.com/devrandom-labs/bombay) (`0.20`).

See [`docs/high-level-design.md`](docs/high-level-design.md) for the complete architecture, cloud/desktop topology, mobile wake protocol, and phased roadmap (`V0.1a` → `V0.3`).

---

## Core Design Principles

1. **Edge custody, zero per-user cloud agents:** Unlike `keria` + `signify-ts`, Selo never runs an always-on cloud agent daemon per user. Edge devices (phones, desktops, browsers, agent runtimes) own private keys and KEL authority; hosted `selo-node` provides shared multi-tenant Witnesses, Registrar, encrypted store-and-forward Relay, and Watcher services.
2. **Clean two-world client split:**
   - **Standalone verifiers & ordinary apps** (`selo-verify`, `selo-core`, future `selo-wasm` / `selo-ffi`) are pure `#![no_std]` + `alloc` / `wasm32` Rust libraries with **zero** `tokio`, `bombay`, `zenoh`, `fjall`, or `postgres` dependencies.
   - **Meshed actor nodes & agents** (`selo-bombay`, `selo-node`) run pure meshed `bombay::App` over mTLS Zenoh with **zero** HTTP/Axum embedded in core identity nodes.
3. **Opaque canonical wire framing:** KERI/CESR payloads travel as exact validated `CesrFrame` bytes across RPC boundaries so outer JSON envelopes never re-serialize canonical KERI JSON or break SAIDs and signatures.
4. **Post-quantum ready from Day 1:** Day-1 Root AIDs commit to pre-rotated next keys with 512-bit `BLAKE3-512` digests (`pq_pre_rotation_commitment`) so identities rotate seamlessly into `ML-DSA-65` / `SLH-DSA` without changing their AID, paired with `X-Wing` (`ML-KEM-768 + X25519`) + `AES-256-GCM` end-to-end encryption.
5. **Durable-before-receipt invariant:** Witnesses never sign or emit an `rct` until the event commitment has durably synced (`synchronous_commit = on` in Postgres / `Durability::SyncAll` in Fjall).

---

## Workspace Crates

| Crate | Target | Depends On | Must NOT Depend On | Role |
| :--- | :--- | :--- | :--- | :--- |
| **[`selo-verify`](crates/verify)** | `#![no_std]` + `alloc`, `wasm32` | `cesr-rs`, `cesr-stream`, `keri-events`, `keri-codec`, `keri-rs` | `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx` | Stateless verifier for KERI 1.0 and 2.00 key event logs (Ed25519, low-S ECDSA P-256, ML-DSA, SLH-DSA): witness thresholds, delegation, superseding recovery, receipts, signed discovery replies and queries, request timeliness, credential registries bound to a verified issuer log, and ACDC most-compact SAIDs. Pinned against `keripy` golden fixtures. |
| **[`selo-core`](crates/core)** | `#![no_std]` + `alloc`, `wasm32` | `selo-verify`, `serde` | `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx` | Role-branded identifiers (`ControllerAid`, `DeviceNodeAid`, `InfraNodeAid`, `EventSaid`, `CommandSaid`, …), validated `CesrFrame`, closed `WakeClass` enum, 2-phase `PendingRotation`, `Signer` port, software custody for Ed25519, low-S ECDSA P-256, ML-DSA-65/87 and SLH-DSA-SHAKE-128s/192s/256s rooted in one 32-byte seed (optionally stretched once from a `Salt` with keripy-compatible Argon2id), `BLAKE3-512` pre-rotation commitments, recovery kit, and X-Wing HPKE relay and push-teaser encryption. |
| **[`selo-bombay`](crates/bombay)** | `std` | `selo-core`, `selo-verify`, `bombay-rs` (`remote`) | `axum`, `fjall`, `mnesis-postgres`, `sqlx` | Bombay `MeshIdentity` / `IdentityPort` adapter, the typed request, reply, and refusal contracts of the `selo.witness`, `selo.registrar`, `selo.relay`, and `selo.watcher` actor protocols over opaque `CesrFrame`s, and the `SeloTopic` publish/subscribe contracts. |
| **[`selo-node`](crates/node)** | `std` (binary + lib) | `selo-core`, `selo-bombay`, `bombay-rs` (`durable`, `remote`), `mnesis-{fjall,postgres}` | `axum` | Single multi-role binary (`selo-node --role witness\|registrar\|relay\|watcher\|router\|all`). |

---

## Quick Examples

### Stateless Verification (`selo-verify`, `#![no_std]` + `alloc`)

```rust
use selo_verify::{VerificationPolicy, Verifier};

let policy = VerificationPolicy::standard().min_witnesses(2);
let verifier = Verifier::new(policy);
let kel = verifier.verify_kel_stream(cesr_kel_bytes)?;
println!("verified {} events at sn={}", kel.event_count(), kel.state().sn().value());

// Credential registry events are accepted only when the verified issuer log seals them.
let registry = verifier.incept_credential_registry(signed_vcp, &kel)?;
let credential = verifier.issue_credential(&registry, signed_iss, &kel)?;
let revoked = verifier.revoke_credential(&registry, &credential, signed_rev, &kel)?;

// An ACDC is accepted only when every claimed SAID matches its most compact form.
let compact = verifier.verify_acdc_said(acdc_bytes)?;
```

A KERI 2.00 stream counted under the CESR 2.00 code table is verified by selecting the genus on the policy:

```rust
use cesr::core::version::CesrVersion;
use selo_verify::{VerificationPolicy, Verifier};

let verifier = Verifier::new(VerificationPolicy::standard().with_genus(CesrVersion::V2));
```

### Software Custody (`selo-core`, `#![no_std]` + `alloc`)

A root salt is stretched once, when the identity enters custody. Every later key generation derives from the stretched seed, so signing never runs Argon2id again:

```rust
use selo_core::{
    InceptionConfig, KeyAlgorithm, PathConvention, RotationPlan, Salt, SaltyStretcher,
    SecretSeed, SoftwareCustody, Tier, incept,
};

let salt = Salt::generate()?;
// The keripy path of the first key; `SaltyStretcher` holds the same key at this path.
let path = SaltyStretcher::new(Salt::generate()?, Tier::Low, PathConvention::Keripy)
    .derivation_path(0, 0);
let seed = SecretSeed::stretch(&salt, &path, Tier::Low)?;

let custody = SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, seed)?;
let identity = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
```

The key a rotation commits to may use another algorithm, so an Ed25519 identifier rotates into `KeyAlgorithm::MlDsa65`, `MlDsa87`, or an `SlhDsaShake*` key and keeps its AID:

```rust
let plan = RotationPlan::new(command_id, KeyAlgorithm::MlDsa65);
```

### Multi-Role Infrastructure Binary (`selo-node`)

```sh
# Isolated cloud Witness (Postgres + Cloud HSM)
selo-node --role witness

# Personal sovereign Desktop Hub (local Fjall + embedded Router + intermittent Witness)
selo-node --role witness,router
```

---

## Development

All builds, tests, lints, formatting, and `no_std` checks run inside the pinned Nix environment (Rust `1.99.0`, edition `2024`):

```sh
nix develop -c cargo check --locked -p selo-verify -p selo-core --no-default-features
nix develop -c cargo test --locked --workspace --all-targets
nix develop -c cargo clippy --locked --workspace --all-targets -- -D warnings
nix flake check -L
```

---

## License & Contributing

Licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`); see [LICENSE](LICENSE). Commercial and proprietary licensing is reserved exclusively by DevRandom.

100% of copyright in this repository is held by DevRandom (Joel DSouza). External pull requests are **never** merged without a signed **Copyright Assignment Agreement** transferring full copyright ownership to DevRandom (contributors retain no ownership right or commercial veto over accepted contributions). See [CONTRIBUTING.md](CONTRIBUTING.md).
