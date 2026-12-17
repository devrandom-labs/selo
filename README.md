# Selo

**Selo** is a Rust [KERI](https://trustoverip.github.io/tswg-keri-specification/) identity platform — combining a single multi-role network binary (`selo-node`) for Witness, Registrar, Relay, Router, and Watcher infrastructure with a family of `#![no_std]` / `wasm32` client, verifier, and [Bombay](https://github.com/devrandom-labs/bombay) mesh libraries.

Built on DevRandom's published [`cesr`](https://github.com/devrandom-labs/cesr) sans-IO protocol stack (`cesr-rs 0.12`, `cesr-stream 0.7`, `keri-events 0.6`, `keri-codec 0.10`, `keri-rs 0.1`), [`mnesis`](https://github.com/devrandom-labs/mnesis) (`0.7`), and [`bombay-rs`](https://github.com/devrandom-labs/bombay) (`0.16`).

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
| **[`selo-verify`](crates/verify)** | `#![no_std]` + `alloc`, `wasm32` | `cesr-rs`, `cesr-stream`, `keri-events`, `keri-codec`, `keri-rs` | `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx` | Stateless KEL, signature, witness-threshold, and pre-rotation verifier (`38` pinned `keripy` golden `.cesr` fixtures). |
| **[`selo-core`](crates/core)** | `#![no_std]` + `alloc`, `wasm32` | `selo-verify`, `serde` | `mnesis`, `tokio`, `bombay`, `zenoh`, `axum`, `fjall`, `sqlx` | Validated `CesrFrame`, closed `WakeClass` enum, 2-phase `PendingRotation`, algorithm-agile `Signer` port, and `BLAKE3-512` pre-rotation commitments. |
| **[`selo-bombay`](crates/bombay)** | `std` | `selo-core`, `selo-verify`, `bombay-rs` (`remote`) | `axum`, `fjall`, `mnesis-postgres`, `sqlx` | Bombay `MeshIdentity` / `IdentityPort` adapter and typed opaque-`CesrFrame` mTLS Zenoh RPC contracts. |
| **[`selo-node`](crates/node)** | `std` (binary + lib) | `selo-core`, `selo-bombay`, `bombay-rs` (`durable`, `remote`), `mnesis-{fjall,postgres}` | `axum` | Single multi-role binary (`selo-node --role witness\|registrar\|relay\|watcher\|router\|all`). |

---

## Quick Examples

### Stateless Verification (`selo-verify`, `#![no_std]` + `alloc`)

```rust
use selo_verify::{VerificationPolicy, Verifier};

let policy = VerificationPolicy::standard().min_witnesses(2);
let kel = Verifier::new(policy).verify_kel_stream(cesr_kel_bytes)?;
println!("verified {} events at sn={}", kel.event_count(), kel.state().sn().value());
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
