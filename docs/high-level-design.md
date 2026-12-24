# Selo — High-Level Design

**Status:** Locked v2 — Complete High-Level Design (All Architecture Decisions Locked)
**Date:** December 16, 2026
**Owner:** Joel (DevRandom)
**Source Basis:** Selo — First-Principles Architecture & Market Design Brief

---

# 1. Executive Summary & Architectural Thesis

Selo is a complete KERI-based identity platform comprising both a hosted/self-hostable network application (`selo-node`) and a multi-platform ecosystem of client, verifier, and Bombay mesh libraries.

- **Edge custody (zero per-user cloud agents):** Unlike `keria` + `signify-ts`, Selo never runs an always-on cloud agent daemon per user. Edge devices (phones, desktops, browsers, agent runtimes) own key custody and Key Event Log (KEL) authority. Hosted Selo provides only shared, multi-tenant infrastructure: Witnesses, Registrar, encrypted store-and-forward Relay, and Watcher.
- **Pure Zenoh/Bombay-native core:** Hosted `selo-node` runs 100% pure meshed `bombay::App` over mTLS Zenoh with zero HTTP/Axum. Byte-for-byte CESR, KERI, and ACDC cryptographic payload compatibility is preserved via DevRandom's published `cesr` stack (`cesr-rs`, `cesr-stream`, `keri-events`, `keri-codec`, `keri-rs`), while basic HTTP+CESR / OOBI AID resolution lands via `selo-gateway` in V0.2, and full external `keripy` / GLEIF vLEI credential exchange (ACDC/TEL/IPEX) is scheduled for V0.3.
- **Clean two-world client split:** Bombay meshed apps (Cloud, Desktop, and Phone AI Agents) run real `bombay` actors over mTLS Zenoh via `selo-bombay`. Ordinary apps and standalone verifiers (Web, third-party Mobile, third-party Backends) never inherit Zenoh or Bombay — their client logic is pure sans-IO Rust functions (`selo-verify`, `selo-core`, `selo-ffi`/`selo-wasm`), speaking standard HTTPS/WebSocket once the stateless HTTP/WS, OOBI, and OAuth/OIDC gateway (`selo-gateway`) lands in V0.2.
- **Post-quantum ready from Day 1:** V0.1 ships Harvest-Now-Decrypt-Later (HNDL) proof confidentiality (`X-Wing ML-KEM-768 + X25519` + `AES-256-GCM`) and `BLAKE3-512` PQ-upgradeable pre-rotation commitments, enabling Day-1 AIDs to rotate seamlessly into FIPS 204 `ML-DSA-65` and FIPS 205 `SLH-DSA` in V0.2 without changing their AID.

---

## 2. Hosted Services, Runtime, Storage & Topology

### 2.1 Single Multi-Role Binary (`selo-node`)

- Infrastructure ships as **one multi-role Rust binary**: `selo-node --role witness|registrar|relay|watcher|router|all`, composed from cleanly separated internal domain crates (`selo-witness`, `selo-registrar`, `selo-relay`, `selo-watcher`).
- **Production isolation:** Each cloud node runs a single role on its own process, database, and signing keys (`--role witness` never shares state or keys with `--role registrar`). Desktop personal hubs and single-box self-hosters combine roles cleanly (e.g., `--role witness,router` or `--role all`).

### 2.2 Pure Meshed Bombay Runtime (Mode B — Zero HTTP)

`selo-node` runs `bombay-rs` with `feature = "durable"` and `feature = "remote"` (`App::new().store(store).identity(infra_id)`) and **does not enable HTTP or Axum**, cleanly honoring Bombay's compile-time rule forbidding `.identity(..)` combined with `App::serve(..)`.


| Role | Internal Bombay Representation | Core Responsibility |
| --- | --- | --- |
| **Witness** | `KelEntity` (`#[mnesis::aggregate]` keyed by KERI `Identifier`) + `WitnessRpc` (`.expose()`d remote actor) + `VerifierActor.workers(n).supervise()` + event-driven `EscrowActor` (`with_periodic` TTL eviction) | Validates events via `keri-rs`, persists KELs and `KeyStateSnapshot`, issues signed `rct` receipts, and serves verified key states. Idle AIDs passivate automatically. |
| **Registrar** | `HandleEntity` (`#[mnesis::aggregate]` keyed by normalized handle, e.g. `alice@selo.id`) + `RegistrarRpc` (`.expose()`d remote actor) | Serializes concurrent handle claims per aggregate ID (`Available` to `Claimed`; racing claims fail with `Decision::Rejected(HandleTaken)`) and stores BADA `rpy` discovery claims. |
| **Mailbox / Relay** | `RelayRpc` (`.expose()`d remote actor) backed by bounded FIFO table/keyspace | Dumb, end-to-end-encrypted (E2EE), bounded-TTL store-and-forward queue keyed by recipient AID (`(recipient_aid, seq_id)` + `(recipient_aid, envelope_said)` dedup). Never holds user keys or parses private payloads; emits typed `WakeSignal` events over the mesh to stateless `selo-push`. |
| **Watcher** *(V0.3)* | `WatcherEntity` / `WatcherRpc` subscribing to KEL feeds over the internal mesh | Independent duplicity monitoring and audit logging across witness pools. |


- **Thin `.expose()`d RPC facades:** Because `bombay-rs app.entity` is node-local while remote calls reach `.expose()`d `#[bombay::actor(remote)]` actors, each role exposes a thin remote actor delegating to its local `EntityRef`s.
- **Event-driven escrows (no HIO polling):** Out-of-order events, partial multisig shares, and unanchored delegations sit in a bounded-TTL `EscrowActor` that wakes immediately when `KelEntity` commits a new `sn`, eliminating `keripy`'s polled escrow loops.

### 2.3 Eliminating Circular Infrastructure Bootstrap

- Every meshed Bombay node requires a `NodeAid` and `MeshIdentity` at startup; using transferable AIDs (`E...`) for Witnesses would deadlock cold boot.
- **Resolution:** Every infrastructure node (Witness, Registrar, Relay, Watcher) uses a **non-transferable basic KERI prefix** (`B...` for Ed25519 or `1AAI...` for secp256r1; later PQ non-transferable codes) as its Bombay `NodeAid`. Because the public key is embedded directly in the prefix with no KEL, peers verify infrastructure proofs at boot against `deployment_roots`.

### 2.4 Two-Tier Storage Architecture (Cloud Postgres + Desktop/Mobile Fjall)

Selo uses one `mnesis-store` trait seam across two distinct storage tiers where each fits its runtime:

- **Tier 1 — Cloud (`selo-node` on GCP) -> PostgreSQL (`mnesis-postgres` + native SQL tables):**
    - **Canonical durable logs (`mnesis-postgres`):** Hosts `KelEntity`, `HandleEntity`, and Watcher streams with optimistic concurrency (`expected_version`), `SnapshotStore` (`keri_rs::KeyStateSnapshot` for O(1) rehydration), `WakeSource` subscriptions, and Cloud SQL automated backups + 7-day PITR.
    - **Operational state (native SQL tables in the same DB):** Bounded-TTL Witness escrows (keeping untrusted spam out of canonical KEL streams) and ephemeral delete-on-ack E2EE Relay queues (`(recipient_aid, seq_id)` + `(recipient_aid, envelope_said)` dedup).
    - **Disk-stateless Witness VMs:** Each cloud Witness VM holds zero durable state and zero private keys on disk and can be wiped or replaced in seconds. V0.1 runs 1 active VM per Witness AID (matching Bombay's node-local `KelEntity` serialization), while the Postgres schema enforces `UNIQUE (aid, sn)` + stored first-seen `rct` to support multi-replica horizontal scaling later without risking duplicity.
- **Tier 2 — Desktop & Mobile (Local Ledger + Optional Desktop Witness) -> Embedded Fjall (`mnesis-fjall` + Fjall keyspaces):**
    - Pure Rust embedded store (\~1–1.5 MB binary footprint, zero C/C++ NDK friction) persisting local controller KELs, cached peer key states, `PendingRotation`, local `ProcessedCommands` dedup ring, and optional intermittent Desktop Witness logs.
    - **Mandatory V0.1 Pre-Flight Gate (`mnesis-fjall SyncAll` Audit):** Audit `mnesis-fjall` 0.7.0 before wiring local custody/Desktop Witness and add/verify an explicit `DurabilityMode::SyncAll` (`PersistMode::SyncAll`) so writes hit disk before any Desktop Witness signs an `rct` or a controller promotes a `PendingRotation`.
- **Universal Witness Durability & `Uncertain` Recovery Invariant (Cloud & Desktop):**
    - A Witness must **never** sign or emit an `rct` until the event commitment has durably synced (`synchronous_commit = on` in Postgres / `PersistMode::SyncAll` in Fjall).
    - On `EntityError::Uncertain`, `WitnessRpc` never signs blindly and never reports unproven rejection — it calls `recover()` to inspect the committed stream at `sn`, signing only if the exact event SAID is confirmed committed.

### 2.5 Reference Cloud Network Topology & Trust Zones


| Component | Reference Role & Isolation |
| --- | --- |
| **3× Stateless Witness Nodes** (3 distinct regions/zones) | Lightweight stateless compute nodes (`1 GB` RAM class), Private VPC only (no public IPv4), `Network::peer`. |
| **3× Regional Witness Databases** (3 distinct regions/zones) | 3× isolated PostgreSQL instances (Private IP only, automated backups + 7-day PITR). Separate regional DBs ensure a maintenance window or zonal outage never breaks the 2-of-3 quorum. |
| **1× Public Cloud Hub Node** | Public ingress node (`2 GB` RAM class) with static external IPv4. Runs Registrar + Relay + `Network::router` (`.enable_forwarding()`). |
| **1× Hub Database** | Isolated PostgreSQL instance (Private IP only) for Registrar `HandleEntity` and Relay queues. |
| **3× HSM Witness Keys** | Hardware-backed KMS/HSM keys (`HsmSigner` / `CloudKmsSigner`). Private keys never enter VM RAM; direct upgrade path to HSM `ML-DSA-65` / `SLH-DSA` in V0.2. |


- **Trust Zone Isolation:**
    - **Zone 1 (Private Global GCP VPC):** Witness peering, internal receipt propagation, and Cloud SQL Private IPs — completely unreachable from the public internet.
    - **Zone 2 (Public Cloud Hub Router):** Accepts outbound mTLS `Network::client` (phones/laptops) and personal Desktop `Network::router` uplinks. `authorize_inbound` and `authorize_forwarding` enforce KERI AID verification, `keri-codec MessageLimits`/`JsonLimits`, and per-AID quotas, exposing only safe public RPCs (`WitnessSubmit`, `OobiLookup`, `RegistrarRpc`, `RelayRpc`).
- **Desktop Sovereign Router & Intermittent Witness (Zero VPN / Zero Tailscale):**
    - Desktop runs `Network::router` by default: listens on local LAN while dialing **outbound** over mTLS to the Cloud Hub Router (zero port forwarding, zero third-party VPN/Tailscale required; drops back to `Network::client` on restrictive corporate Wi-Fi).
    - Provides sub-millisecond LAN calls and offline operation when phone and laptop share Wi-Fi (zero cloud egress), while the Cloud Hub Router handles 5G/WAN traversal automatically. Phone clients configure failover priority `[desktop_lan, cloud_hub]`.
    - Desktop router dials only Trust Zone 2 and is strictly scoped to its owner's AIDs/tenant.
    - **Two honest KAACE witness quorum presets (solving single-GCP-org collusion risk):**
        - **Availability-first (3 Cloud + 1 Desktop, `toad = 3`):** Daily rotations succeed while the laptop sleeps; Desktop catches up on wake as a sovereign verifier/alarm.
        - **Sovereignty-first (2 Cloud + 1 Desktop, `toad = 3`):** Ideal for high-value Root AIDs — no root rotation can finalize while the Desktop is offline, even if the entire cloud org is compromised.
    - **Day-1 Witness Portability:** DevRandom's cloud pool is treated honestly as a convenience bootstrap pool; controllers can mix DevRandom witnesses with Desktop/self-hosted/community witnesses and rotate DevRandom out anytime via `rot`.

---

## 3. Workspace Crate DAG, Two-World Client Split & Wire Contracts

### 3.1 Workspace Crate & SDK Dependency Map


| Crate | Targets | Depends On | Must NOT Depend On | Responsibility |
| --- | --- | --- | --- | --- |
| **`selo-verify`** | `no_std + alloc`, `wasm32` | `cesr-rs`, `cesr-stream`, `keri-events`, `keri-codec`, `keri-rs` | `mnesis`, `tokio`, `bombay`, `zenoh` | Pure stateless verification of signatures, KELs, witness thresholds, delegation chains, and ACDC/TEL status. |
| **`selo-core`** | `no_std + alloc`, `wasm32` | `selo-verify`, `serde` | `tokio`, `bombay`, `zenoh`, `fjall` | Pure sans-IO controller functions (`incept`, `prepare_rotation`, `finalize_rotation`, `delegate`, `seal_relay`, `open_relay`), crash-safe 2-phase `PendingRotation`, algorithm-agile `Signer` port, `X-Wing` + `AES-256-GCM` E2EE & Push-Teaser crypto, Recovery Kit logic, and canonical `CesrFrame` types. |
| **`selo-ffi` / `selo-wasm`** *(V0.2)* | iOS/Android (UniFFI) & Browser (`wasm-bindgen`) | `selo-core`, `selo-verify` | `bombay`, `zenoh`, `tokio`, `fjall` | Thin bindings exporting pure `selo-core` and `selo-verify` functions to Swift, Kotlin, and TypeScript for ordinary non-Bombay apps. |
| **`selo-bombay`** | Rust Server, Desktop, and Phone Bombay Agents | `selo-core`, `bombay-rs` | `axum`, `fjall`, `postgres` | Implements `bombay::remote::MeshIdentity` + `IdentityPort` (verified against Bombay's conformance suite) and typed `RemoteRef` clients for Witness, Registrar, and Relay. |
| **`selo-node`** | Server & Desktop binary (`--role ...`) | `selo-core`, `selo-bombay`, `bombay-rs` (`durable`, `remote`), `mnesis-postgres` / `mnesis-fjall` | `axum` | Pure meshed Bombay Witness, Registrar, Relay, Router, and Watcher services (Postgres in cloud; Fjall on desktop/embedded). |
| **`selo-push`** *(V0.1b)* | Stateless edge worker (app-owned) | `selo-core`, `selo-bombay` | `fjall`, `selo-node` | Joins mesh as `Network::client`; holds app APNs `.p8` / FCM credentials and dispatches `WakeClass` notifications with burst collapsing and iOS background rate caps. |
| **`selo-gateway`***(V0.2)* | Stateless gateway binary | `selo-verify`, `selo-bombay`, `axum` | `fjall`, `postgres`, `selo-node` | Stateless HTTP/WS ingress into the `selo-node` mesh: HTTPS/WS API for ordinary `selo-wasm`/`selo-ffi` apps, OAuth 2.1 / OIDC / JWT / DPoP / Token Exchange / OpenID4VP 1.0, and basic HTTP+CESR / OOBI AID resolution for external KERI/Veridian verifiers. |


- **Provisional repository cleanup:** Retire `crates/selo-naming` completely (replaced by canonical `keri_events::{Identifier, Said}`). Salvage the 36 pinned `keripy` golden `.cesr` fixtures and crash-safe 2-phase rotation invariants from `crates/selo-kel`.

### 3.2 Canonical Wire Framing Law

- `#[bombay::actor(remote)]` serializes RPC envelopes as JSON; re-serializing canonical KERI event JSON through `serde_json` breaks SAIDs and cryptographic signatures.
- **Law:** All KERI/CESR payloads inside Bombay RPC calls (`WitnessRpc`, `RegistrarRpc`, `RelayRpc`) travel as **opaque validated `CesrFrame` bytes**, parsed once at the trust boundary via `keri_codec::EventMessage::parse`, while outer routing/status metadata uses typed Rust structs.

---

## 4. Key Custody, Post-Quantum Readiness, Multi-Device & Recovery

### 4.1 Multi-Device Topology (Root + Delegated Sub-AIDs)

- A user's primary device incepts a transferable **Root AID** (`icp`).
- Each additional device (laptop, secondary phone, browser) and cloud AI agent receives its own **Delegated AID (`dip`/`drt`)** whose private signing key is generated inside and never leaves that device's hardware enclave or cloud KMS.
- **Breach containment:** Losing or compromising a laptop or cloud agent requires revoking only that specific delegated sub-AID from the Root AID, with zero disruption to other devices and no requirement for all devices to be online simultaneously.

### 4.2 Hardware Custody & Post-Quantum Trajectory

- **Algorithm-agile `Signer` trait (never hardcoding P-256):**
    - **Apple iOS / macOS:** Hardware Secure Enclave (`ECDSA P-256` today; native `SecureEnclave.MLDSA65` / hybrid `MLDSA65xP256` and `XWing` HPKE on iOS 26 / macOS 26+).
    - **Android:** StrongBox / KeyMint (`ECDSA P-256` today; native KeyMint 5.0 `ML_DSA` on supported devices).
    - **Web:** Non-extractable **`WebCrypto P-256`** keys persisted in IndexedDB for direct signing (WebAuthn Passkeys wrap `authenticatorData + clientDataJSON` and cannot emit raw CESR signatures directly; WebAuthn PRF is strictly an optional passwordless unlock layer for encrypted sync/recovery blobs, never the sole recovery path).
- **V0.1 — HNDL-Proof Confidentiality & PQ-Upgradeable Identities:**
    - **Relay E2EE & Recovery Wrapping:** Hybrid **`X-Wing` (`ML-KEM-768 + X25519`, NIST FIPS 203)** + 256-bit symmetric AEAD (`AES-256-GCM` or `XChaCha20-Poly1305`) — zero 128-bit symmetric keys and zero bare classical ECDH.
    - **Pre-rotation digests: 512-bit digests (`BLAKE3-512`)** on Root AID pre-rotation commitments (`n`), giving 128+ bit quantum collision/preimage resistance and letting Day-1 identities pre-rotate directly into PQ signature keys later **without changing their AID**.
- **V0.2 — Native PQ Signatures (`cesr-rs`):**
    - Add **FIPS 204 `ML-DSA-65`** (daily/device hardware signing) and **FIPS 205 `SLH-DSA`** (conservative hash-only option for long-lived Root recovery keys) using variable-length CESR v2 indexed signature codes — avoiding upstream ToIP CESR v1.1 indexed table blockers.

### 4.3 Three-Tier Recovery Architecture (Protecting the Pre-Rotated Next Key)

Because active Secure Enclave / StrongBox keys are non-extractable, recovery protects the **pre-rotated next key** committed in the Root AID's `n` digest field (never exposed on the network until recovery):

1. **Tier 2 (Default <30s Onboarding) — 2-Secret Encrypted Recovery Kit:** Wraps the 256-bit pre-rotated recovery seed with `AES-256-GCM` using a 256-bit KEK derived from two independent secrets: `HKDF-SHA512(Argon2id(passphrase, salt) || 256-bit Printable/QR Secret Key)` (RFC 9106). Never encrypted with a bare user password, and the Secret Key is never stored alongside the cloud ciphertext.
1. **Tier 1 (Opt-in Pure Offline) — Paper / Hardware Recovery Card:** Raw 256-bit checksummed Crockford Base32 / 24-word card stored strictly offline — zero cloud exposure, unconditionally HNDL-proof.
1. **Tier 3 (V0.3 High-Assurance Upgrade) — KERI Native 2-of-3 Multisig / Guardian Recovery:** Rotate the Root AID's next-key threshold (`nt`) to 2-of-3 across devices or trusted guardians so recovery co-signs the recovery `rot` directly without ever reconstructing a single private key in one place.

### 4.4 Bidirectional Handle Verification

- Human-readable handles (`alice@selo.id` or custom domain `alice.example.com`) bind **bidirectionally**: the Registrar's `HandleEntity` claim (or DNS TXT `_selo.<domain>` / `https://<domain>/.well-known/selo-aid`) must match a controller-signed KERI `rpy` (BADA) record pointing back to the handle. Multiple conflicting records fail closed.
- Clients **TOFU-pin** the resolved AID on first contact: key rotations under the same AID pass seamlessly, while a compromised Registrar attempting to swap the AID triggers a hard mismatch error.

---

## 5. Phone Bombay AI Agent Wake Protocol

Real mobile OS enforcement (iOS 26 30s silent push caps / >3/hr throttling / force-quit drops / `0xdead10cc` file-lock kills / NSE Jetsam limits, plus Android FCM priority deprioritization / no-network-in-`onMessageReceived` / Android 15+ 6-hour rolling Foreground Service caps) makes naive background sockets or booting runtimes inside push extensions unviable.

### 5.1 Strict Process & File-Lock Isolation

- **Main App (Sole Owner of Bombay + Fjall):** Runs full `bombay-rs` in `Network::client` mode (`panic = "unwind"` matching UniFFI, Zenoh `shared-memory` disabled, `[desktop_lan, cloud_hub]` router failover) and opens its embedded `mnesis-fjall` ledger strictly inside the app's **private container** (never the shared iOS App Group).
- **iOS Notification Service Extension (NSE) & Android `FirebaseMessagingService`:** Link **only pure `selo-core`** (\~1–2 MB RAM). They **never** boot `bombay`, **never** open Zenoh sockets, and **never** touch `Fjall` — completely eliminating `0xdead10cc` kills, Fjall multi-process lock conflicts, Jetsam OOMs, and Android FCM network bans.

### 5.2 Relay-Always Delivery & Dedicated `X-Wing` Push-Decrypt Subkey

- **Relay-always for phone targets:** Every cloud or desktop command targeting a phone agent takes one uniform path through `RelayRpc::enqueue`, carrying an immutable deterministic **`command_id`** (canonical SAID of the inner command envelope).
- **Dual E2EE payload:** Each mobile-bound `RelayRpc::enqueue` carries:
    - `envelope` (arbitrary size, encrypted to the phone agent's `X-Wing` key) — stored in the Relay DB for the Main App to drain over mTLS Zenoh.
    - `push_teaser` (optional, <= 2 KB, encrypted to a dedicated **`X-Wing` Push-Decrypt Subkey** stored in iOS shared Keychain Access Group / Android Keystore) — travels inline inside the 4 KB APNs/FCM push payload.
- **Local preview decryption:** iOS NSE (serializing concurrent `didReceive` invocations on one queue) and Android `onMessageReceived` decrypt `push_teaser` locally in milliseconds via pure `selo-core` and render the exact user-facing notification (*"Research agent finished — approve PR merge?"*) with zero network I/O and zero metadata leaked to Apple or Google.

### 5.3 Stateless `selo-push` Worker & Closed `WakeClass` Policy

- `selo-node --role relay` holds zero APNs/FCM credentials and makes zero HTTP calls. When an envelope lands for a mobile AID, Relay emits a typed `WakeSignal` over the Bombay mesh to an app-owned stateless **`selo-push`** worker holding APNs `.p8` / FCM credentials. Third-party apps plug in their own `selo-push` with their own Apple/Google keys.
- Every enqueued Relay message declares a closed `WakeClass` enum (never a boolean):


| WakeClass | Wire Delivery (selo-push) | OS Behavior & Honest Guarantee | Intended Use |
| --- | --- | --- | --- |
| **`UserActionRequired`** | **iOS:** `apns-push-type: alert`, `apns-priority: 10`, `mutable-content: 1`, `apns-collapse-id`. **Android:** FCM `HIGH` priority data message posting visible notification immediately. | Survives Doze and iOS force-quit. User tap launches Main App -> connects `Network::client` -> drains Relay. | Multisig co-sign, delegation approval, human-in-the-loop agent checkpoint, urgent alert. |
| **`BackgroundSync`** | **iOS:** `apns-push-type: background`, `apns-priority: 5`, `content-available: 1`, **rate-capped in `selo-push` to <= 2 pushes/hour/device** with `apns-collapse-id`. **Android:** FCM `NORMAL` priority + `collapse_key`. | Explicitly best-effort. If deferred or force-quit, reconciled on next foreground open, `BGAppRefreshTask`, or `WorkManager` window. | Witness receipts, background KEL updates, non-urgent agent state sync. |


### 5.4 Ordered Idempotent Drain & Suspension Barrier

- **Active foreground-initiated agent turns:** Run inside iOS 26 `BGContinuedProcessingTask` (with live progress) or Android Foreground Service (respecting the 6-hour rolling `dataSync`/`mediaProcessing` cap and `Service.onTimeout`).
- **At-least-once ordered drain:** Main App calls `RelayRpc::fetch(after_seq_id)` -> decrypts -> checks durable local `ProcessedCommands` ledger (`command_id` TTL ring) -> if unseen, executes local Bombay actor and commits `(result, command_id)` locally **before** calling `RelayRpc::ack(up_to_seq_id)`. Crashes between execution and `ack` never double-execute.
- **Clean suspension barrier:** When iOS fires `expirationHandler` / `endBackgroundTask` or Android fires `Service.onTimeout`, Main App immediately calls `RunningApp::shutdown()` (withdrawing Zenoh routes cleanly), drops its Fjall handle (zero surviving file locks), and signals OS task completion.

---

## 6. Stateless HTTP, OOBI & OAuth 2.1 / OIDC Gateway (`selo-gateway`, V0.2+)

REST and standards-based web authentication remain completely outside `selo-node` and live in a separate stateless gateway binary (`selo-gateway`) joining the Bombay mesh as a `Network::client`:

- **Standard endpoints:** Serves `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/oauth/authorize`, `/oauth/token`, **OpenID4VP 1.0**, and HTTPS/WebSocket endpoints for ordinary `selo-wasm` and `selo-ffi` apps.
- **Basic HTTP+CESR & OOBI AID interop (V0.2):** Serves HTTP OOBI resolution (`/oobi/{aid}/{role}`) and raw CESR/KEL streams (preserving `CESR-ATTACHMENT` headers) by proxying over mTLS Zenoh to private Trust Zone 1 `WitnessRpc`, letting external `keripy` / Veridian verifiers resolve and verify Selo AIDs without exposing Witnesses publicly (full ACDC/TEL/IPEX credential exchange and an optional strict GLEIF vLEI profile using Ed25519 + BLAKE3-256 + 5 witnesses remain in V0.3).
- **KERI-to-OAuth 2.1 mapping:**
    - Verified KERI AID proofs mint short-lived **JWTs (`EdDSA` / `ES256`)** carrying `sub = <aid>` and a verifiable `key_state_said` claim.
    - **DPoP (RFC 9449)** sender-constrains tokens (`cnf.jkt`) directly to the device's non-extractable P-256 / PQ signing key.
    - **Token Exchange (RFC 8693)** maps directly onto KERI delegated AIDs (`dip`/`drt`) when an AI agent acts on behalf of a human principal.
- **V0.1 seam on `selo-node`:** Expose clean read/verify RPCs (`WitnessRpc::get_key_state`, `RegistrarRpc::resolve_handle`, `VerifierRpc::verify_challenge`) from Day 1 so `selo-gateway` plugs in later without modifying `selo-node` internals.
- **HTTP stack & middleware ownership (Axum / Tower only):** `selo-gateway` mounts its Axum `Router` onto `bombay::App::serve_client_ingress`, which is strictly a thin `axum::serve` bridge. All HTTP-level protections — request timeouts (`tower_http::timeout::TimeoutLayer`), body size limits (`tower_http::limit::RequestBodyLimitLayer` / `axum::extract::DefaultBodyLimit`), concurrency/rate limits (`tower::limit::ConcurrencyLimitLayer`), CORS, and tracing — live on the Axum `Router` using standard Axum/Tower/Hyper crates, and TLS plus TCP/header slowloris termination live at the edge proxy / ingress controller (Envoy/Nginx/Cloudflare/k8s ingress). Never hand-roll HTTP/1.1 header parsers, custom `AsyncRead`/`AsyncWrite` stream guards, or HTTP timeout state machines inside `bombay::http` or `selo-gateway`.

---

## 7. Phased Roadmap Cutline (V0.1a -> V0.1b -> V0.2 -> V0.3)


| Release | Core Deliverables | Exit Proof |
| --- | --- | --- |
| **V0.1a — Live Network & Rust/Desktop Mesh** | `selo-verify` & `selo-core` (`no_std + alloc`, `wasm32`: sans-IO controller, 2-phase `PendingRotation`, `X-Wing` + `AES-256-GCM`, `BLAKE3-512` pre-rotation, Tier 2 Recovery Kit, algorithm-agile `Signer`, 38 salvaged `keripy` fixtures; retire `selo-naming`); `mnesis-fjall SyncAll` pre-flight audit; `selo-bombay` (`MeshIdentity` + `IdentityPort` + opaque `CesrFrame` RPCs); `selo-node` (stateless regional Witnesses + isolated Postgres + Hub + HSM signer seam + Nix OCI packaging), plus Desktop `Network::router` and optional intermittent Desktop Witness. | `selo-bombay` passes Bombay's `IdentityPort` conformance suite; two Rust/Desktop nodes onboard in <30s, register a handle, rotate keys against a 3-witness pool, and revoke a delegated agent AID mid-task. |
| **V0.1b — Phone Bombay AI Agents & Wake Pipeline** | Mobile Bombay (`selo-bombay` + UniFFI, `Network::client`, `panic = "unwind"`, `shared-memory` disabled) + private-container `mnesis-fjall` + Swift/Kotlin Secure Enclave / StrongBox P-256 `Signer`; Relay-always wake stack (`X-Wing` Push-Decrypt Subkey, pure `selo-core` iOS NSE & Android `onMessageReceived` teaser decryption, stateless `selo-push` worker with `WakeClass`, clean OS suspension barrier). | Cloud/Desktop agent enqueues a command to a force-quit iPhone and Doze Android phone -> decrypted preview arrives -> tap wakes Main App, drains Relay with `command_id` dedup, and runs the local Bombay actor cleanly. |
| **V0.2 — PQ Signatures, Ordinary App SDKs & selo-gateway** | FIPS 204 `ML-DSA-65` + FIPS 205 `SLH-DSA` in `cesr-rs` + native iOS 26 Secure Enclave / Android KeyMint 5 PQ signing; `selo-gateway` (HTTPS/WS endpoints for `selo-wasm`/`selo-ffi`, OAuth 2.1, OIDC, JWT, DPoP, Token Exchange, OpenID4VP 1.0, plus basic HTTP+CESR / OOBI AID resolution for external KERI/Veridian verifiers); `selo-wasm` (WebCrypto P-256 controller + TS Verifier) and pure sans-IO `selo-ffi` for non-Bombay apps. | Day-1 Root AID pre-rotates cleanly into `ML-DSA-65` with zero AID change; browser app signs in via `selo-wasm` + `selo-gateway` and receives a DPoP-bound JWT verified by a stateless third-party backend; external KERI/Veridian verifier resolves a Selo AID and KEL over HTTP OOBI via `selo-gateway`. |
| **V0.3 — Credentials, Multisig Guardians & Ambient Watcher** | Full ACDC / TEL / IPEX issuance, presentation, and revocation; Tier 3 KERI 2-of-3 multisig / guardian recovery & weighted org thresholds; dedicated `selo-node --role watcher` service; full external `keripy` / GLEIF vLEI credential exchange (ACDC/TEL/IPEX over `selo-gateway`) and optional strict vLEI profile (Ed25519 + BLAKE3-256 + 5-witness pool) if prioritized. | Delegated agent presents a revocable capability ACDC verified offline by `selo-verify`; Watcher detects and logs simulated witness duplicity. |


---

## 8. Developer Experience (DX) Examples (All 4 Personas)

### 8.1 Standalone Verifier (`selo-verify` — Rust or TS/WASM, Zero Runtime Baggage)

```
use selo_verify::{VerificationPolicy, Verifier, VerifiedEnvelope};
// Pure, stateless, no_std + alloc / wasm32 — zero Tokio, Bombay, Zenoh, or DB deps.
let policy = VerificationPolicy::standard().min_witnesses(2);
let verified: VerifiedEnvelope = Verifier::new(policy)
    .verify_signed_message(&kel_cesr_bytes, &signed_envelope_bytes)?;
assert_eq!(verified.signer_aid(), &expected_aid);
```
### 8.2 Bombay Mesh & Phone AI Agent Developer (`selo-bombay` + `bombay-rs`)

```
use bombay::prelude::*;
use selo_bombay::{SeloMeshIdentity, WakeClass};
// Identical Bombay model on Server, Desktop (Network::router), and Phone (Network::client).
let identity = SeloMeshIdentity::open(local_fjall_store, hardware_signer, hub_router_cfg)?;
let app = App::new()
    .identity(identity)
    .actor(CodeReviewAgent::default().expose())
    .start()
    .await?;
// Relay-always delivery to a sleeping phone agent with deterministic command_id dedup:
let receipt = app
    .selo_relay(hub_aid)
    .enqueue_encrypted(phone_aid, command_envelope, push_teaser, WakeClass::UserActionRequired)
    .await?;
```
### 8.3 Ordinary App Builder (`selo-wasm` / `selo-ffi` — Pure Functions, Zero Zenoh)


```
// Browser (selo-wasm + WebCrypto non-extractable P-256) — zero Zenoh or Bombay.
import { createIdentity } from "@devrandom/selo-wasm";

const { identity, recoveryKit, inceptionFrame } = await createIdentity({
  handle: "alice@selo.id",
  signer: webCryptoP256Signer,
});

// Pure sans-IO output sent over standard HTTPS to selo-gateway (V0.2+):
const receipts = await seloGateway.submitEvent(inceptionFrame);
```
### 8.4 Self-Host / Cloud / Desktop Operator (`selo-node` — Single Multi-Role Binary)

```
# Cloud disk-stateless Witness backed by regional Cloud SQL Postgres + Cloud HSM:
selo-node --role witness \
  --store postgres://witness@10.0.1.5/selo_w1?sslmode=require \
  --signer gcp-hsm://projects/selo/locations/us-central1/keyRings/wit/cryptoKeys/w1 \
  --network peer --listen tls/10.0.1.10:7447 --connect tls/10.0.1.2:7447
# Personal sovereign Desktop Hub (local Fjall + embedded Router + intermittent Witness):
selo-node --role witness,router \
  --store fjall://$HOME/.local/share/selo \
  --signer key-enclave://local \
  --network router --listen tls/0.0.0.0:7447 --connect tls/hub.selo.id:7447
```
---

## 9. Rejected Alternatives & Rationale


| Rejected Alternative | Why It Was Rejected |
| --- | --- |
| **`keria` per-user cloud agent & `keripy` HIO polled escrows** | High per-tenant RAM/ops cost, availability coupling, broken offline-first UX, and unnecessary polling overhead. Replaced by edge custody, shared `selo-node` infrastructure, and Bombay event-driven actors/entities. |
| **Mode A (local-only Bombay + `App::serve`) or embedding Axum inside `selo-node`** | Fights `bombay-rs`'s compile-time `.identity()` vs. `.serve()` boundary, drags HTTP dependencies into core identity nodes, and forfeits native mTLS Zenoh messaging across the cluster. HTTP/REST belongs exclusively in `selo-gateway` (V0.2+). |
| **Embedded Fjall on Cloud Witness VMs** | Makes cloud VMs stateful, requires `e2-small` (2 GB) VMs for LSM compaction headroom, and adds operational backup burden. Regional Cloud SQL Postgres + Cloud HSM lets cloud Witnesses run disk-statelessly on `e2-micro` with automatic WAL durability and 7-day PITR. |
| **Single shared Cloud SQL instance for all 3 Witnesses** | Collapses the 2-of-3 witness quorum into a single point of failure during every maintenance window or zonal blip. Three separate regional `db-f1-micro` instances cost roughly the same as one `db-g1-small` while preserving quorum availability. |
| **Storing Witness escrows or Relay queues in `mnesis`** | Untrusted escrows would let spammers bloat permanent KEL history; Relay messages are ephemeral delete-on-ack blobs ill-suited to an append-only event store. |
| **`selo-lite` separate mini-runtime / Zenoh in ordinary apps (`zenoh-ts`, `zenoh-plugin-remote-api`)** | Ordinary apps and verifiers only need pure sans-IO functions (plus `selo-gateway` REST in V0.2), while phone AI agents need real `bombay` actors anyway — eliminating any middle tier. |
| **Requiring Tailscale / third-party VPN for Desktop Router access** | Duplicates what Selo's own Cloud Hub Router already provides; Desktop `Network::router` handles LAN natively and dials outbound to Cloud Hub for 5G/WAN traversal automatically. |
| **Direct-first calls to Phone Agents or booting Bombay/Fjall inside iOS NSE / Android FCM** | Direct calls race OS background sleep; booting Bombay/Zenoh/Fjall in push extensions triggers iOS `0xdead10cc`, Fjall multi-process lock conflicts, Jetsam OOMs, and Android FCM network bans. Replaced by Relay-always delivery + inline `X-Wing` Push-Decrypt Subkey + pure `selo-core` teaser decryption. |
| **Bare-password encrypted cloud backups or WebAuthn Passkeys for direct CESR signing** | Bare passwords fail offline brute-force and HNDL; WebAuthn wraps metadata that breaks raw CESR signatures. Replaced by 2-secret `AES-256-GCM` Recovery Kits (`Argon2id` + 256-bit Secret Key), `X-Wing` E2EE, and non-extractable WebCrypto/hardware enclave signing. |
| **Day-1 `keripy` / GLEIF HTTP+CESR wire compatibility & stock `zenoh-plugin-rest`** | External HTTP+CESR interop is deferred from V0.1, with basic HTTP+CESR / OOBI AID resolution landing in `selo-gateway` in V0.2 and full vLEI/IPEX credential exchange in V0.3+, while stock `zenoh-plugin-rest` remains rejected because it lacks `POST`, wraps JSON envelopes, and strips `CESR-ATTACHMENT` headers. |


---

## 10. Implementation Pre-Flight Gates (V0.1a Entry)

Prior to merging production code for V0.1a, three concrete pre-flight gates must be satisfied:

- **Gate 1 (`mnesis-fjall` 0.7.0 Durability Audit):** Audit `mnesis-fjall` 0.7.0 to ensure explicit `DurabilityMode::SyncAll` (`PersistMode::SyncAll`) is enforced before any Desktop Witness signs an `rct` or a controller promotes a `PendingRotation`.
- **Gate 2 (Repository Cleanup & Pinned Fixtures):** Retire provisional `crates/selo-naming` and preserve the 36 pinned `keripy` golden `.cesr` test fixtures and crash-safe rotation invariants from `crates/selo-kel`.
- **Gate 3 (Bombay Identity Conformance):** Verify that `selo-bombay` passes the complete `bombay::testing::conformance::identity` test suite before joining live mesh nodes.
