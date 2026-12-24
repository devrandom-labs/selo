# Selo Operator Runbook

This runbook covers deploying, securing, monitoring, and operating `selo-node`, `selo-gateway`, and `selo-push` in self-hosted or cloud environments. `devrandom-labs/selo` is strictly vendor-neutral open-source software and contains zero cloud-provider IaC or proprietary deployment configuration.

## 1. Trust Zones & Firewall Boundaries

Selo enforces strict separation between public HTTP/REST edge traffic and private mTLS Zenoh mesh traffic:

| Trust Zone | Components | Listening Port | Transport & Authentication | Firewall Policy |
| --- | --- | --- | --- | --- |
| **Zone 1 — Public Edge** | TLS/L4 Reverse Proxy (Envoy, Caddy, Nginx, etc.) -> `selo-gateway` | TCP `443` (edge) -> `8080` (loopback/internal `selo-gateway`) | Public HTTPS terminated at edge proxy; `selo-gateway` runs strictly outbound-only `NetworkLayout::Client` over mTLS Zenoh (zero `.expose()`d actors, zero local DB). | Expose TCP `443` publicly at edge proxy only. Block direct internet access to `selo-gateway` and Zone 2 ports. |
| **Zone 2 — Private Mesh** | `selo-node` (`witness`, `witness,router`, `registrar,relay,router`, `all`), `selo-push` | TCP `7447` (mTLS Zenoh, `WireProfile::HighAssurance`) | Mutual TLS (deployment CA) + KERI Ed25519/PQ cryptographic envelope proofs + pinned non-transferable infrastructure roots (`--trusted-roots-file`) + protocol-scoped delegation grants. | Permit TCP `7447` only between authenticated mesh nodes and client routers. **Zero HTTP/Axum endpoints exist on `selo-node`.** |

### HTTP Boundary Law (`selo-gateway`)

- All HTTP/REST/OOBI/TEL/OAuth 2.1/OpenID4VP ingress lives strictly in `selo-gateway`, built on Axum + Tower (`DefaultBodyLimit` 512 KiB, `GlobalConcurrencyLimitLayer` 256, `TimeoutLayer` 30s).
- Public TLS termination, HTTP/2/3 multiplexing, DDoS rate limiting, and L4/header slowloris protection belong to the upstream reverse proxy in front of `selo-gateway`.
- Never place HTTP listeners inside `selo-node` or `bombay::http`.

## 2. Node Roles & Topologies

`selo-node` is a single multi-role binary selected via `--role` / `SELO_ROLES`:

| Role Profile | Hosted Actors & Entities | Recommended Network Mode | Storage Backend (CLI Daemon) |
| --- | --- | --- | --- |
| `witness` | `KelEntity`, `WitnessIngress`, `EscrowSweepActor`, `selo/witness/receipted` | `--network peer` | `fjall://<dir>` (`Durability::SyncAll`) |
| `witness,router` | Dedicated Witness + Bombay two-hop forwarding (`--tenant-scope` enforced; ideal for sovereign Desktop Hub) | `--network router` | `fjall://<dir>` (`Durability::SyncAll`) |
| `registrar,relay` | `HandleEntity`, `BadaDirectoryEntity`, `RegistrarIngress`, keyed `DeviceMailboxActor`, `selo/relay/wake` (requires `--witnesses`) | `--network peer` | `fjall://<dir>` (`Durability::SyncAll`) |
| `registrar,relay,router` | Service Hub + embedded mTLS Zenoh router (requires `--witnesses`) | `--network router` | `fjall://<dir>` (`Durability::SyncAll`) |
| `all` | Single-box witness + registrar + relay + router | `--network router` | `fjall://<dir>` (`Durability::SyncAll`) |

> **Storage Note:** The V0.1a `selo-node` CLI daemon enforces `fjall://<dir>` (`Durability::SyncAll`) and fails closed on `postgres://` URIs so no operator can launch a node without full live `MeshDirectory` persistence and startup BADA reconciliation. PostgreSQL storage (`PostgresNodeDurability`, `start_local_postgres_hub`, `start_meshed_postgres_hub`, compiled with `--features postgres`) is exposed through the `selo-node` Rust library API pending V0.1b `PostgresMeshDirectoryStore` wiring.

### Reference 3-Witness + Service Hub Production Topology

Run **3 isolated witnesses** (`w1`, `w2`, `w3`, separate storage volumes so `toad = 2` survives any single node outage) plus **1+ Service Hub** (`registrar,relay,router`). `selo-gateway` and `selo-push` are shipped as embeddable Rust libraries (`serve_gateway` / `build_gateway_router` and `start_push_worker`); because `selo-gateway` V0.2 holds OAuth authorization codes and its ephemeral challenge MAC key in process memory, run a single `selo-gateway` instance (or sticky-routed session affinity behind your edge proxy) per deployment.

For **Desktop Sovereignty (`toad = 3`)**, controllers include 2 cloud witnesses + their personal Desktop `selo-node --role witness,router`: while the Desktop is offline, `selo-node` detects `WitnessTailStatus::PendingTail`, refusing new handle claims, directory adds, OAuth authorizations, token exchanges, and OpenID4VP verifications while still allowing emergency `/end/role/cut` device revocations signed by the last fully witnessed prefix key.

## 3. CLI Flags & Environment Variables (`selo-node`)

Every flag can be supplied via CLI or its `SELO_*` environment variable:

| Flag | Environment Variable | Required / Default | Description |
| --- | --- | --- | --- |
| `--role` | `SELO_ROLES` | Required | `witness`, `witness,router`, `registrar,relay`, `registrar,relay,router`, or `all`. |
| `--store` | `SELO_STORE` | Required (or `--data-dir`) | `fjall://<path>` or local directory path (`postgres://` fails closed in V0.1a CLI daemon). |
| `--data-dir` | `SELO_DATA_DIR` | Optional | Fjall data directory when `--store` is omitted. |
| `--signer` | `SELO_SIGNER` | Required (or `--signer-seed-file`) | `seed-file://<path>` pointing to a `0600` non-transferable `Ed25519N` seed file. |
| `--signer-seed-file` | `SELO_SIGNER_SEED_FILE` | Optional | Path to 32 raw bytes or 64 hex chars (`chmod 0600` strictly enforced on Unix). |
| `--network` | `SELO_NETWORK` | Auto (`router` if `router` role active, else `peer`) | `router`, `peer`, or `client`. |
| `--listen` | `SELO_LISTEN` | Role-dependent | Repeatable or comma-separated `[tls/]host:port` bind addresses. |
| `--connect` | `SELO_CONNECT` | Optional | Repeatable or comma-separated `[tls/]host:port` upstream peer/router addresses. |
| `--tls-cert` | `SELO_TLS_CERT` | Required | PEM mTLS leaf certificate path. |
| `--tls-key` | `SELO_TLS_KEY` | Required | PEM mTLS private key path. |
| `--tls-ca` | `SELO_TLS_CA` | Required | PEM deployment root CA bundle path. |
| `--trusted-roots-file` | `SELO_TRUSTED_ROOTS_FILE` | Required | Newline-separated pinned non-transferable infrastructure AIDs (`#` comments allowed). |
| `--grants-file` | `SELO_GRANTS_FILE` | Optional | JSON bundle of host-signed protocol-scoped delegation grants (zero host private keys). |
| `--witnesses` | `SELO_WITNESSES` | Required for `registrar,relay*` | Repeatable or comma-separated witness `InfraNodeAid` pool members. |
| `--admission` | `SELO_ADMISSION` | `designated-only` | `designated-only` (production default) or `accept-any`. |
| `--deployment` | `SELO_DEPLOYMENT` | `selo` | Bombay deployment identifier. |
| `--tenant` | `SELO_TENANT` | `selo` | Bombay tenant identifier. |
| `--tenant-scope` | `SELO_TENANT_SCOPE` | Defaults to `--tenant` when forwarding is enabled | Mandatory tenant scope enforced on two-hop router forwarding. |
| `--verification-epoch` | `SELO_VERIFICATION_EPOCH` | `1` | Fixed deployment-wide verification epoch. |
| `--max-sessions` | `SELO_MAX_SESSIONS` | `64` | Maximum concurrent mTLS mesh sessions. |
| `--directory-refresh-secs` | `SELO_DIRECTORY_REFRESH_SECS` | `30` | Periodic refresh cadence for cached mesh key states. |
| `--directory-max-age-secs` | `SELO_DIRECTORY_MAX_AGE_SECS` | `300` | Maximum cached directory age before `KeyLookupError::Stale`. |
| `--ready-file` | `SELO_READY_FILE` | Optional | Path written atomically (`NamedTempFile` + `sync_all` + `persist`) once ready and removed on exit. |
| `--check-config` | — | `false` | Validate all flags, `0600` seed permissions, TLS files, trusted roots, and grants with zero disk writes or sockets. |

## 4. Secrets, Permissions & Readiness Lifecycle

1. **Seed File Hardening:** Store node seeds as 32 raw bytes or 64 hex characters with `chmod 0600` (owned by UID `65532` inside the OCI container). `selo-node` refuses startup if group or world permission bits (`0o077`) are set and wraps seed buffers in `Zeroizing`.
2. **Preflight Check:** Run `selo-node --check-config ...` before starting or rolling containers. It verifies every file, root pin, and grant bundle without creating directories or binding ports (exit code `0` on success, `2` on config error).
3. **Startup Ordering & Reconciliation:** Every meshed `selo-node` uses two-phase startup (`App::start_unexposed()` -> startup scan of all persisted `BadaDirectoryEntity` withdrawals -> `PreparedApp::expose_mesh()`). Revoked devices are evicted via `MeshControl::evict_principal_permanently` **before** the node accepts its first mesh RPC.
4. **Readiness & Health Probes:** Pass `--ready-file /run/selo/ready.json`. `selo-node` deletes any stale marker before opening storage, installs `SIGINT` and `SIGTERM` handlers before opening storage (PID-1 safe), and writes `{"aid": "...", "roles": "...", "listen": [...]}` atomically only after mesh exposure succeeds. On any durable store fault (`FailClosedShutdown`), `selo-node` deletes the readiness marker, drains actors, and exits non-zero so the orchestrator restarts or alerts immediately.

## 5. Emergency Revocation, Rotation & Recovery

- **Emergency Device Revocation (`/end/role/cut`):** A controller publishes a root-signed `/end/role/cut` BADA reply to `RegistrarIngress::publish_directory`. The Service Hub commits the withdrawal durably to `BadaDirectoryEntity`, removes the device from `MeshDirectorySnapshot`, and immediately invokes `MeshControl::evict_principal_permanently` across active Service Hub sessions (dedicated witnesses serve public-read KEL/receipt streams and do not enforce per-device directory cuts). Subsequent `selo-gateway` OAuth authorizations, RFC 8693 token exchanges, and OpenID4VP verifications query `RegistrarIngress::device_standing` and fail closed with `403 Forbidden`.
- **Lost Primary Device (Tier 2 Recovery Kit):** Reconstruct the pre-rotated `BLAKE3-512` next key from the controller's 2-secret `AES-256-GCM` Recovery Kit (`Argon2id` + 256-bit Secret Key), sign a KERI `rot` (or superseding recovery rotation), submit to the witness pool (`toad` receipts), and publish `/end/role/cut` for the lost device.
- **Backups:** For Fjall nodes, quiesce (`SIGTERM`, wait for clean exit) or take filesystem snapshots containing both `events/` and `side-tables/` atomically.

## 6. Reproducible OCI Images & Verification

Multi-arch (`linux/amd64`, `linux/arm64`) non-root (`65532:65532`) Nix OCI images compiled with `cargo-auditable` are published to `ghcr.io/devrandom-labs/selo-node` (and Docker Hub when configured) with keyless `cosign` signatures and GitHub SLSA Build Level 2 provenance:

```bash
# Verify keyless cosign signature (anchored to release tags)
cosign verify \
  --certificate-identity-regexp='^https://github.com/devrandom-labs/selo/.github/workflows/release-images.yml@refs/tags/v' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
  ghcr.io/devrandom-labs/selo-node:0.1.0

# Verify SLSA Build Level 2 provenance attestation
gh attestation verify oci://ghcr.io/devrandom-labs/selo-node:0.1.0 \
  --repo devrandom-labs/selo

# Inspect embedded cargo-auditable dependency tree directly inside the binary
cargo audit bin ./result/bin/selo-node
```
