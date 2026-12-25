//! Multi-process V0.1a adversarial chaos & exit-proof suite (`#60`, `HLD §7`).
//!
//! Spawns real isolated `selo-node` child processes over real loopback mTLS Zenoh:
//! - `hub`: `selo-node --role registrar,relay,router --network router`
//! - `w1`, `w2`: `selo-node --role witness --network peer`
//! - `w3`: `selo-node --role witness,router --network router` (Desktop Sovereign Witness)
//!
//! Proves all six Issue `#60` scenarios end-to-end across real process `SIGKILL` crashes and
//! durable Fjall `SyncAll` restarts:
//! - (a) `<30s` onboarding, handle claim, and 3-witness `toad=2` rotation;
//! - (b) 1-of-3 witness `SIGKILL` + rotation continues (`toad=2`) + killed witness restarts
//!   durably and recovers missed rotation on client resubmission;
//! - (c) Desktop sovereignty (`2 Cloud + 1 Desktop`, `toad=3`) detects `PendingTail` while
//!   Desktop is offline, refuses handle claims & `/end/role/add`, permits emergency
//!   `/end/role/cut`, then completes once Desktop returns;
//! - (d) Delegated agent AID revoked via `/end/role/cut` fails RPCs with an authoritative
//!   refusal immediately AND remains permanently evicted after `SIGKILL` + restart of `hub`
//!   via startup BADA reconciliation;
//! - (e) Tier 2 2-secret Recovery Kit (`Argon2id` + `HKDF-SHA512` + `AES-256-GCM`) recovers
//!   a lost primary device via its pre-rotated `BLAKE3-512` next key across live witnesses;
//! - (f) Relay `SIGKILL` between `fetch_batch` and `ack_up_to` proves durable redelivery and
//!   deterministic `command_said` deduplication (zero double execution).

#[allow(
    dead_code,
    reason = "reuses shared deterministic TLS, seed, and mTLS helpers across node test binaries"
)]
mod mesh_support;

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::num::{NonZeroU64, NonZeroUsize};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bombay::ports::identity::{
    AuthorityTime, DeploymentId, DiscoveryEpoch, GrantParent, IdentityNameError, NodeAid,
    PrincipalAid, TenantId, VerificationEpoch,
};
use bombay::prelude::App;
use bombay::remote::{
    ConnectionEndpoints, CredentialSource, Network, RemoteCallError, RemoteRef, RemoteRefusal,
    WireProfile,
};
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount as _;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use mesh_support::{Fallible, TestOutcome, custody, infra_aid, infra_key, infra_node};
use selo_actors::{
    DeviceMailboxActor, HANDLE_CLAIM_ROUTE, RegistrarIngress, WitnessIngress, WitnessPoolClient,
    WitnessTailStatus, canonical_handle_claim_payload,
};
use selo_bombay::{
    DEVICE_DIRECTORY_ROLE, DEVICE_MAILBOX_PROTOCOL, DeviceDirectoryPublication, DeviceStanding,
    DeviceStandingQuery, EnqueueDisposition, HIGH_ASSURANCE_MESH_WIRE_LIMITS, HandleClaim,
    HandleResolution, MailboxCursor, MailboxEnqueue, MailboxFetch, MailboxFetchLimit,
    NormalizedHandle, REGISTRAR_PROTOCOL, RegistrarRefusal, SeloMeshConfig, SeloMeshIdentity,
    VerifiedKelDirectory, WITNESS_PROTOCOL, WitnessAck, device_mesh_node,
};
use selo_core::{
    Argon2Params, CesrFrame, CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeContext,
    EnvelopeSaid, EventSaid, InceptionConfig, InfraNodeAid, KeyAlgorithm, RecoveryCard,
    RecoveryPassphrase, RecoverySecretKey, RotationCommandId, RotationPlan, SecretSeed, SenderAid,
    SenderSigningSlot, Signer, SoftwareCustody, SoftwareKeyPair, TryCryptoRng, TryRng, UnwrapErr,
    WakeClass, XWingKeyPair, XWingKeyPurpose, delegate_incept, finalize_rotation, incept, interact,
    open_recovery_kit, prepare_rotation, seal_recovery_kit, seal_relay,
};
use selo_node::{
    FileDelegationSource, IssueGrantSpec, LiveDirectoryConfig, LiveKeyDirectory,
    MeshDirectorySnapshot, NodeAuthorityConfig, NodeMeshAuthority, NodeRoleProfile, RoutingMode,
    SignedGrantBundle, encode_grant_chain, issue_signed_grant, save_grant_bundle,
};
use selo_verify::{VerificationPolicy, VerifiedKel, Verifier};
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_selo-node");
const DEPLOYMENT: &str = "selo";
const TENANT: &str = "selo";
const STEP_TIMEOUT: Duration = Duration::from_secs(20);
const READY_TIMEOUT: Duration = Duration::from_secs(20);

const HUB_SEED: u8 = 0xC1;
const W1_SEED: u8 = 0xC2;
const W2_SEED: u8 = 0xC3;
const W3_SEED: u8 = 0xC4;
const CLIENT_SEED: u8 = 0xC5;
const TLS_SEED: u8 = 0x59;

type ClientMesh =
    SeloMeshIdentity<SoftwareKeyPair, LiveKeyDirectory, FileDelegationSource, NodeMeshAuthority>;
type DeviceMesh = SeloMeshIdentity<
    SoftwareCustody,
    Arc<VerifiedKelDirectory>,
    FileDelegationSource,
    NodeMeshAuthority,
>;

async fn within<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(STEP_TIMEOUT, work)
        .await
        .map_err(|_elapsed| format!("timed out after {STEP_TIMEOUT:?} in {label}").into())
}

fn free_loopback_port() -> Fallible<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_seed_file(dir: &Path, name: &str, seed_byte: u8) -> Fallible<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, [seed_byte; 32])?;
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

fn parse_mesh_name<N: TryFrom<Box<str>, Error = IdentityNameError>>(raw: &str) -> Fallible<N> {
    N::try_from(Box::from(raw)).map_err(|err| format!("invalid mesh name {raw}: {err:?}").into())
}

fn grant_id_for(tag: u8) -> Fallible<String> {
    Ok(digest(DigestCode::Blake3_256, &[b'g', b'r', tag])?.to_qb64())
}

struct SpawnedNode {
    child: Child,
    ready_file: PathBuf,
}

impl SpawnedNode {
    async fn spawn(label: &str, mut cmd: Command, ready_file: PathBuf) -> Fallible<Self> {
        let _ = fs::remove_file(&ready_file);
        let stderr_path = ready_file.with_extension("stderr.log");
        let stderr_file = fs::File::create(&stderr_path)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if ready_file.exists() {
                let raw = fs::read_to_string(&ready_file)?;
                if raw.contains("\"aid\"") {
                    return Ok(Self { child, ready_file });
                }
            }
            if let Some(status) = child.try_wait()? {
                let stderr_buf = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "{label} exited early with {status} before ready file: {stderr_buf}"
                )
                .into());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stderr_buf = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "{label} did not write ready file within {READY_TIMEOUT:?}: {stderr_buf}"
                )
                .into());
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn kill_hard(mut self) -> Fallible<()> {
        let _ = self.child.kill();
        let _ = self.child.wait()?;
        let _ = fs::remove_file(&self.ready_file);
        Ok(())
    }
}

impl Drop for SpawnedNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.ready_file);
    }
}

struct DeterministicRng(u64);

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn fill_chunk(&mut self, dst: &mut [u8]) {
        let mut written = 0_usize;
        while written < dst.len() {
            let mut input = [0_u8; 16];
            input[..8].copy_from_slice(b"selo-chs");
            input[8..].copy_from_slice(&self.0.to_le_bytes());
            self.0 = self.0.wrapping_add(1);
            let block = digest(DigestCode::Blake3_512, &input)
                .map_or_else(|_| vec![0x5A_u8; 64], |d| d.raw().to_vec());
            let take = (dst.len() - written).min(block.len());
            dst[written..written + take].copy_from_slice(&block[..take]);
            written += take;
        }
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0_u8; 4];
        self.fill_chunk(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0_u8; 8];
        self.fill_chunk(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_chunk(dst);
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

struct ChaosCluster {
    root: TempDir,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    roots_file: PathBuf,
    hub_port: u16,
    w3_port: u16,
    w1_aid: InfraNodeAid,
    w2_aid: InfraNodeAid,
    w3_aid: InfraNodeAid,
    hub_node: NodeAid,
    w1_node: NodeAid,
    w2_node: NodeAid,
    w3_node: NodeAid,
    trusted_roots: BTreeSet<InfraNodeAid>,
    hub_grants_file: PathBuf,
    client_grants_file: PathBuf,
}

fn write_witness_grant_bundle(
    path: &Path,
    deployment: &DeploymentId,
    subject: &PrincipalAid,
    witnesses: &[(u8, &NodeAid)],
    operations: &[&str],
    id_base: u8,
    expires_at: AuthorityTime,
) -> Fallible<SignedGrantBundle> {
    let mut bundle = SignedGrantBundle::default();
    let ops: Vec<String> = operations.iter().map(|op| (*op).to_owned()).collect();
    for (idx, (seed, node)) in witnesses.iter().enumerate() {
        let host_key = infra_key(*seed)?;
        let host_principal = PrincipalAid::from((*node).clone());
        let grant = issue_signed_grant(
            &IssueGrantSpec {
                deployment: deployment.clone(),
                grant_id: grant_id_for(id_base + u8::try_from(idx)?)?,
                parent: GrantParent::Root,
                issuer: host_principal,
                subject: subject.clone(),
                target_node: (*node).clone(),
                tenant: TENANT.to_owned(),
                protocol: WITNESS_PROTOCOL.to_owned(),
                operations: ops.clone(),
                issuer_revision: 0,
                expires_at,
            },
            &host_key,
            None,
        )?;
        bundle
            .chains
            .push(encode_grant_chain(node, WITNESS_PROTOCOL, &[grant])?);
    }
    save_grant_bundle(path, &bundle)?;
    Ok(bundle)
}

fn write_client_grant_bundle(
    path: &Path,
    deployment: &DeploymentId,
    client_principal: &PrincipalAid,
    hub_node: &NodeAid,
    witnesses: &[(u8, &NodeAid)],
    expires_at: AuthorityTime,
) -> Fallible<()> {
    let mut client_bundle = write_witness_grant_bundle(
        path,
        deployment,
        client_principal,
        witnesses,
        &["submit", "query_kel_range", "query_receipt_range"],
        20,
        expires_at,
    )?;
    let hub_key = infra_key(HUB_SEED)?;
    let reg_grant = issue_signed_grant(
        &IssueGrantSpec {
            deployment: deployment.clone(),
            grant_id: grant_id_for(30)?,
            parent: GrantParent::Root,
            issuer: PrincipalAid::from(hub_node.clone()),
            subject: client_principal.clone(),
            target_node: hub_node.clone(),
            tenant: TENANT.to_owned(),
            protocol: REGISTRAR_PROTOCOL.to_owned(),
            operations: vec![
                "claim_handle".to_owned(),
                "publish_directory".to_owned(),
                "resolve_handle".to_owned(),
                "resolve_trusted_senders".to_owned(),
                "device_standing".to_owned(),
            ],
            issuer_revision: 0,
            expires_at,
        },
        &hub_key,
        None,
    )?;
    client_bundle.chains.push(encode_grant_chain(
        hub_node,
        REGISTRAR_PROTOCOL,
        &[reg_grant],
    )?);
    save_grant_bundle(path, &client_bundle)?;
    Ok(())
}

impl ChaosCluster {
    fn prepare() -> Fallible<Self> {
        let root = TempDir::new()?;
        let tls = mesh_support::tls::LoopbackTls::issue(TLS_SEED)?;
        let (ca_path, cert_path, key_path) = tls.write_pem_files(root.path())?;
        let (hub_port, w3_port) = (free_loopback_port()?, free_loopback_port()?);
        let (hub_aid, w1_aid, w2_aid, w3_aid, client_aid) = (
            infra_aid(HUB_SEED)?,
            infra_aid(W1_SEED)?,
            infra_aid(W2_SEED)?,
            infra_aid(W3_SEED)?,
            infra_aid(CLIENT_SEED)?,
        );
        let (hub_node, w1_node, w2_node, w3_node, client_node) = (
            infra_node(HUB_SEED)?,
            infra_node(W1_SEED)?,
            infra_node(W2_SEED)?,
            infra_node(W3_SEED)?,
            infra_node(CLIENT_SEED)?,
        );
        let trusted_roots = BTreeSet::from([
            hub_aid,
            w1_aid.clone(),
            w2_aid.clone(),
            w3_aid.clone(),
            client_aid,
        ]);
        let roots_file = root.path().join("trusted-roots.txt");
        let roots_body = trusted_roots
            .iter()
            .map(InfraNodeAid::to_qb64)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&roots_file, roots_body)?;

        for (name, seed) in [
            ("hub.seed", HUB_SEED),
            ("w1.seed", W1_SEED),
            ("w2.seed", W2_SEED),
            ("w3.seed", W3_SEED),
        ] {
            let _ = write_seed_file(root.path(), name, seed)?;
        }

        let deployment: DeploymentId = parse_mesh_name(DEPLOYMENT)?;
        let expires_at = AuthorityTime(unix_now_secs().saturating_add(86_400));
        let witness_entries = [
            (W1_SEED, &w1_node),
            (W2_SEED, &w2_node),
            (W3_SEED, &w3_node),
        ];

        let hub_principal = PrincipalAid::from(hub_node.clone());
        let hub_grants_file = root.path().join("hub-grants.json");
        let _ = write_witness_grant_bundle(
            &hub_grants_file,
            &deployment,
            &hub_principal,
            &witness_entries,
            &["query_kel_range", "query_receipt_range"],
            10,
            expires_at,
        )?;
        let client_grants_file = root.path().join("client-grants.json");
        write_client_grant_bundle(
            &client_grants_file,
            &deployment,
            &PrincipalAid::from(client_node),
            &hub_node,
            &witness_entries,
            expires_at,
        )?;

        Ok(Self {
            root,
            ca_path,
            cert_path,
            key_path,
            roots_file,
            hub_port,
            w3_port,
            w1_aid,
            w2_aid,
            w3_aid,
            hub_node,
            w1_node,
            w2_node,
            w3_node,
            trusted_roots,
            hub_grants_file,
            client_grants_file,
        })
    }

    fn base_node_command(
        &self,
        role: &str,
        data_name: &str,
        seed_name: &str,
    ) -> (Command, PathBuf) {
        let data_dir = self.root.path().join(data_name);
        let ready_file = self.root.path().join(format!("{data_name}.ready.json"));
        let mut cmd = Command::new(BIN_PATH);
        cmd.arg("--role")
            .arg(role)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--signer-seed-file")
            .arg(self.root.path().join(seed_name))
            .arg("--tls-cert")
            .arg(&self.cert_path)
            .arg("--tls-key")
            .arg(&self.key_path)
            .arg("--tls-ca")
            .arg(&self.ca_path)
            .arg("--trusted-roots-file")
            .arg(&self.roots_file)
            .arg("--ready-file")
            .arg(&ready_file)
            .arg("--deployment")
            .arg(DEPLOYMENT)
            .arg("--tenant")
            .arg(TENANT);
        (cmd, ready_file)
    }

    async fn spawn_hub(&self) -> Fallible<SpawnedNode> {
        let (mut cmd, ready_file) =
            self.base_node_command("registrar,relay,router", "hub-data", "hub.seed");
        let witnesses_arg = format!(
            "{},{},{}",
            self.w1_aid.to_qb64(),
            self.w2_aid.to_qb64(),
            self.w3_aid.to_qb64()
        );
        cmd.arg("--network")
            .arg("router")
            .arg("--listen")
            .arg(format!("127.0.0.1:{}", self.hub_port))
            .arg("--witnesses")
            .arg(witnesses_arg)
            .arg("--grants-file")
            .arg(&self.hub_grants_file)
            .arg("--tenant-scope")
            .arg(TENANT);
        SpawnedNode::spawn("hub", cmd, ready_file).await
    }

    async fn spawn_cloud_witness(&self, index: u8) -> Fallible<SpawnedNode> {
        let (name, seed) = match index {
            1 => ("w1-data", "w1.seed"),
            2 => ("w2-data", "w2.seed"),
            other => return Err(format!("unexpected cloud witness index {other}").into()),
        };
        let (mut cmd, ready_file) = self.base_node_command("witness", name, seed);
        cmd.arg("--network")
            .arg("peer")
            .arg("--connect")
            .arg(format!("127.0.0.1:{}", self.hub_port))
            .arg("--admission")
            .arg("accept-any");
        SpawnedNode::spawn(name, cmd, ready_file).await
    }

    async fn spawn_desktop_witness(&self) -> Fallible<SpawnedNode> {
        let (mut cmd, ready_file) = self.base_node_command("witness,router", "w3-data", "w3.seed");
        cmd.arg("--network")
            .arg("router")
            .arg("--listen")
            .arg(format!("127.0.0.1:{}", self.w3_port))
            .arg("--connect")
            .arg(format!("127.0.0.1:{}", self.hub_port))
            .arg("--admission")
            .arg("accept-any")
            .arg("--tenant-scope")
            .arg(TENANT);
        SpawnedNode::spawn("w3-desktop", cmd, ready_file).await
    }

    fn client_mesh_config(&self) -> Fallible<SeloMeshConfig> {
        let endpoints = ConnectionEndpoints {
            addresses: vec![format!("127.0.0.1:{}", self.hub_port)],
            certificate: CredentialSource::File(self.cert_path.clone()),
            private_key: CredentialSource::File(self.key_path.clone()),
        };
        let network = Network::client(endpoints, CredentialSource::File(self.ca_path.clone()))
            .with_wire_profile(WireProfile::HighAssurance);
        Ok(SeloMeshConfig {
            deployment: parse_mesh_name(DEPLOYMENT)?,
            tenant: parse_mesh_name(TENANT)?,
            network,
            discovery_epoch: DiscoveryEpoch::Volatile,
            discovery_ttl_millis: NonZeroU64::new(30_000).ok_or("nz")?,
            proof_ttl_ticks: NonZeroU64::new(60).ok_or("nz")?,
            wire_limits: HIGH_ASSURANCE_MESH_WIRE_LIMITS,
        })
    }

    fn client_identity(&self) -> Fallible<ClientMesh> {
        let (_tx, rx) = watch::channel(Arc::new(MeshDirectorySnapshot::default()));
        let live_dir = LiveKeyDirectory::new(
            LiveDirectoryConfig {
                verification_epoch: VerificationEpoch(1),
                trusted_infra_roots: self.trusted_roots.clone(),
                topic_grants: Vec::new(),
                topic_subscribers: BTreeMap::new(),
                max_record_age: Duration::from_secs(300),
            },
            rx.clone(),
        );
        let client_node = infra_node(CLIENT_SEED)?;
        let grant_issuers = self
            .trusted_roots
            .iter()
            .filter_map(|aid| {
                selo_bombay::infra_mesh_node(aid)
                    .ok()
                    .map(PrincipalAid::from)
            })
            .collect();
        let authority = NodeMeshAuthority::new(
            NodeAuthorityConfig {
                deployment: parse_mesh_name(DEPLOYMENT)?,
                profile: NodeRoleProfile::AllRoles,
                self_principal: PrincipalAid::from(client_node),
                grant_issuers,
                issuer_revision: 0,
                authority_expires_at: AuthorityTime(unix_now_secs().saturating_add(86_400)),
                tenant_scope: Some(parse_mesh_name::<TenantId>(TENANT)?),
            },
            rx,
        );
        let delegations = FileDelegationSource::from_file(&self.client_grants_file)?;
        Ok(SeloMeshIdentity::bootstrap_infra(
            infra_key(CLIENT_SEED)?,
            live_dir,
            delegations,
            authority,
            self.client_mesh_config()?,
            &self.trusted_roots,
        )?)
    }

    fn device_identity(
        &self,
        device: &DeviceNodeAid,
        device_custody: SoftwareCustody,
        controller_stream: &[u8],
        device_stream: &[u8],
        grant_tag: u8,
    ) -> Fallible<DeviceMesh> {
        let verifier = Verifier::new(VerificationPolicy::standard());
        let ctrl_kel = verifier.verify_kel_stream(controller_stream)?;
        let mut directory = VerifiedKelDirectory::new(
            verifier,
            self.trusted_roots.clone(),
            VerificationEpoch(1),
            AuthorityTime(unix_now_secs()),
        );
        let _ctrl_principal = directory.register_kel(controller_stream)?;
        let _dev_principal = directory.register_delegated_kel(device_stream, &ctrl_kel)?;

        let device_node = device_mesh_node(device)?;
        let device_principal = PrincipalAid::from(device_node.clone());
        let hub_principal = PrincipalAid::from(self.hub_node.clone());
        let hub_key = infra_key(HUB_SEED)?;
        let deployment: DeploymentId = parse_mesh_name(DEPLOYMENT)?;
        let expires_at = AuthorityTime(unix_now_secs().saturating_add(86_400));

        let relay_grant = issue_signed_grant(
            &IssueGrantSpec {
                deployment: deployment.clone(),
                grant_id: grant_id_for(grant_tag)?,
                parent: GrantParent::Root,
                issuer: hub_principal.clone(),
                subject: device_principal.clone(),
                target_node: self.hub_node.clone(),
                tenant: TENANT.to_owned(),
                protocol: DEVICE_MAILBOX_PROTOCOL.to_owned(),
                operations: vec![
                    "enqueue".to_owned(),
                    "fetch_batch".to_owned(),
                    "ack_up_to".to_owned(),
                ],
                issuer_revision: 0,
                expires_at,
            },
            &hub_key,
            None,
        )?;
        let mut bundle = SignedGrantBundle::default();
        bundle.chains.push(encode_grant_chain(
            &self.hub_node,
            DEVICE_MAILBOX_PROTOCOL,
            &[relay_grant],
        )?);
        let bundle_path = self
            .root
            .path()
            .join(format!("device-grants-{grant_tag}.json"));
        save_grant_bundle(&bundle_path, &bundle)?;
        let delegations = FileDelegationSource::from_file(&bundle_path)?;

        let (_tx, rx) = watch::channel(Arc::new(MeshDirectorySnapshot::default()));
        let grant_issuers = BTreeSet::from([hub_principal]);
        let authority = NodeMeshAuthority::new(
            NodeAuthorityConfig {
                deployment,
                profile: NodeRoleProfile::ServiceHub {
                    routing: RoutingMode::DirectOnly,
                },
                self_principal: device_principal,
                grant_issuers,
                issuer_revision: 0,
                authority_expires_at: expires_at,
                tenant_scope: Some(parse_mesh_name::<TenantId>(TENANT)?),
            },
            rx,
        );
        Ok(SeloMeshIdentity::new(
            device_node,
            device_custody,
            Some(0),
            Arc::new(directory),
            delegations,
            authority,
            self.client_mesh_config()?,
        )?)
    }

    fn witness_prefixes(&self) -> Vec<keri_events::BasicPrefix<'static>> {
        vec![
            self.w1_aid.as_basic_prefix().clone(),
            self.w2_aid.as_basic_prefix().clone(),
            self.w3_aid.as_basic_prefix().clone(),
        ]
    }
}

fn build_signed_reply(
    controller: &ControllerAid,
    establishment_sn: u16,
    establishment_said: &EventSaid,
    controller_custody: &SoftwareCustody,
    route: &str,
    payload: &str,
    second: u8,
) -> Fallible<CesrFrame> {
    let render = |size: usize, said: &str| {
        format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"2026-10-01T00:00:{second:02}.000000+00:00","r":"{route}","a":{payload}}}"#
        )
    };
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder).len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder).as_bytes(),
    )?
    .to_qb64();
    let body = render(size, &said).into_bytes();
    let signature = controller_custody.sign_indexed(&body, 0, None)?;
    let sequence = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(u128::from(establishment_sn).to_be_bytes().to_vec())?
        .build()?;
    let group = TransIdxSigGroups::from_groups(&[(
        MatterBuilder::new().from_qualified_base64(controller.to_qb64().as_bytes())?,
        MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
        establishment_said.as_said().as_matter().clone(),
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
    )])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body;
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(CesrFrame::new(Bytes::from(wire))?)
}

fn build_handle_claim(
    controller: &ControllerAid,
    est_sn: u16,
    est_said: &EventSaid,
    cust: &SoftwareCustody,
    handle: &NormalizedHandle,
    second: u8,
) -> Fallible<HandleClaim> {
    let payload = canonical_handle_claim_payload(controller, handle);
    let root_signed_reply = build_signed_reply(
        controller,
        est_sn,
        est_said,
        cust,
        HANDLE_CLAIM_ROUTE,
        &payload,
        second,
    )?;
    Ok(HandleClaim {
        handle: handle.clone(),
        controller: controller.clone(),
        root_signed_reply,
    })
}

fn build_device_role_pub(
    controller: &ControllerAid,
    est_sn: u16,
    est_said: &EventSaid,
    cust: &SoftwareCustody,
    route: &str,
    device: &DeviceNodeAid,
    second: u8,
) -> Fallible<DeviceDirectoryPublication> {
    let payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        controller.to_qb64(),
        DEVICE_DIRECTORY_ROLE,
        device.to_qb64(),
    );
    let root_signed_reply =
        build_signed_reply(controller, est_sn, est_said, cust, route, &payload, second)?;
    Ok(DeviceDirectoryPublication {
        controller: controller.clone(),
        root_signed_reply,
    })
}

async fn submit_to_witnesses(
    witnesses: &[&RemoteRef<WitnessIngress, ClientMesh>],
    frame: &CesrFrame,
) -> Fallible<()> {
    for (idx, witness) in witnesses.iter().enumerate() {
        let mut last_err = String::new();
        let mut ok = false;
        for _attempt in 0..20 {
            match within(&format!("submit_w{idx}"), witness.submit(frame.clone())).await {
                Ok(Ok(Ok(WitnessAck::Receipted { .. }))) => {
                    ok = true;
                    break;
                }
                Ok(Ok(Ok(other))) => {
                    last_err = format!("unexpected ack {other:?}");
                }
                Ok(Ok(Err(refusal))) => {
                    last_err = format!("witness refusal {refusal:?}");
                }
                Ok(Err(mesh_err)) => {
                    last_err = format!("mesh error {mesh_err:?}");
                }
                Err(timeout_err) => {
                    last_err = format!("timeout {timeout_err}");
                }
            }
            sleep(Duration::from_millis(100)).await;
        }
        if !ok {
            return Err(format!("witness {idx} failed to receipt frame: {last_err}").into());
        }
    }
    Ok(())
}

fn verify_kel_tip_said(kel: &VerifiedKel) -> Fallible<EventSaid> {
    let last = kel.events().last().ok_or("empty verified KEL")?;
    Ok(EventSaid::new(
        last.coordinate().said().clone().into_static(),
    ))
}

struct ClusterRemotes {
    w1: RemoteRef<WitnessIngress, ClientMesh>,
    w2: RemoteRef<WitnessIngress, ClientMesh>,
    w3: RemoteRef<WitnessIngress, ClientMesh>,
    pool: WitnessPoolClient<ClientMesh>,
    registrar: RemoteRef<RegistrarIngress, ClientMesh>,
}

async fn wait_device_standing(
    registrar: &RemoteRef<RegistrarIngress, ClientMesh>,
    controller: &ControllerAid,
    device: &DeviceNodeAid,
    expected: DeviceStanding,
) -> Fallible<()> {
    for _ in 0..40 {
        if let Ok(Ok(standing)) = registrar
            .device_standing(DeviceStandingQuery {
                controller: controller.clone(),
                device: device.clone(),
            })
            .await
            && standing == expected
        {
            return Ok(());
        }
        sleep(Duration::from_millis(100)).await;
    }
    Err(format!("device standing did not reach {expected:?}").into())
}

async fn wait_fetch_batch(
    mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    device: &DeviceNodeAid,
    fetch: MailboxFetch,
) -> Fallible<selo_bombay::MailboxBatch> {
    for _ in 0..40 {
        if let Ok(Ok(batch)) = mailbox.fetch_batch(device.clone(), fetch).await {
            return Ok(batch);
        }
        sleep(Duration::from_millis(100)).await;
    }
    Err("mailbox fetch_batch did not succeed within retry window".into())
}

async fn wait_enqueue_ok(
    mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    device: &DeviceNodeAid,
    req: &MailboxEnqueue,
) -> Fallible<()> {
    for _ in 0..40 {
        if let Ok(Ok(ack)) = mailbox.enqueue(device.clone(), req.clone()).await {
            assert_eq!(ack.disposition, EnqueueDisposition::Enqueued);
            return Ok(());
        }
        sleep(Duration::from_millis(100)).await;
    }
    Err("mailbox enqueue did not succeed within retry window".into())
}

struct RotationSpec<'a> {
    prior: &'a VerifiedKel,
    witnesses: &'a [&'a RemoteRef<WitnessIngress, ClientMesh>],
    pool: &'a WitnessPoolClient<ClientMesh>,
    aid: &'a ControllerAid,
    toad: u32,
    cmd_byte: u8,
}

async fn rotate_and_finalize(
    controller: &mut selo_core::ControllerLedger,
    cust: &mut SoftwareCustody,
    spec: RotationSpec<'_>,
) -> Fallible<(CesrFrame, VerifiedKel)> {
    let cmd = RotationCommandId::new([spec.cmd_byte; 16])?;
    let plan = RotationPlan::new(cmd, KeyAlgorithm::Ed25519).with_witness_changes(
        Vec::new(),
        Vec::new(),
        Some(spec.toad),
    );
    let staged = prepare_rotation(controller, cust, spec.prior, &plan)?;
    let frame = staged.rotation_frame().clone();
    submit_to_witnesses(spec.witnesses, &frame).await?;
    let resolved = within("resolve_rotated", spec.pool.resolve_verified_kel(spec.aid)).await??;
    assert_eq!(resolved.tail_status, WitnessTailStatus::Clean);
    let _ = finalize_rotation(controller, cust, &resolved.verified, cmd)?;
    Ok((frame, resolved.verified))
}

async fn scenario_a_onboarding_and_rotation(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
) -> Fallible<(
    ControllerAid,
    selo_core::ControllerLedger,
    SoftwareCustody,
    VerifiedKel,
)> {
    let start = Instant::now();
    let mut alice_custody = custody(0x11)?;
    let cfg = InceptionConfig::from_custody(&alice_custody)?
        .with_witnesses(cluster.witness_prefixes(), Some(2));
    let mut alice = incept(&alice_custody, &cfg)?;
    submit_to_witnesses(
        &[&remotes.w1, &remotes.w2, &remotes.w3],
        &alice.inception_frame,
    )
    .await?;
    let resolved_0 = within(
        "resolve_alice_sn0",
        remotes.pool.resolve_verified_kel(&alice.aid),
    )
    .await??;
    assert_eq!(resolved_0.verified.state().sn().value(), 0);
    let icp_said = verify_kel_tip_said(&resolved_0.verified)?;

    let handle = NormalizedHandle::parse("alice@selo.id")?;
    let claim = build_handle_claim(&alice.aid, 0, &icp_said, &alice_custody, &handle, 1)?;
    let claim_receipt =
        within("claim_alice_handle", remotes.registrar.claim_handle(claim)).await???;
    assert_eq!(claim_receipt.controller, alice.aid);
    let lookup = within(
        "resolve_alice_handle",
        remotes.registrar.resolve_handle(handle),
    )
    .await???;
    assert!(matches!(lookup, HandleResolution::Claimed { .. }));

    let (_f1, kel_1) = rotate_and_finalize(
        &mut alice.controller,
        &mut alice_custody,
        RotationSpec {
            prior: &resolved_0.verified,
            witnesses: &[&remotes.w1, &remotes.w2, &remotes.w3],
            pool: &remotes.pool,
            aid: &alice.aid,
            toad: 2,
            cmd_byte: 0xA1,
        },
    )
    .await?;
    assert_eq!(kel_1.state().sn().value(), 1);
    assert!(start.elapsed() < Duration::from_secs(30));
    Ok((alice.aid, alice.controller, alice_custody, kel_1))
}

async fn scenario_a_and_b_onboarding_rotation_and_killed_witness(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
    w3_proc: SpawnedNode,
) -> Fallible<SpawnedNode> {
    let (aid, mut controller, mut alice_custody, kel_1) =
        Box::pin(scenario_a_onboarding_and_rotation(cluster, remotes)).await?;

    // Scenario (b): SIGKILL w3 -> toad=2 rotation continues on w1+w2 -> restart w3 -> catch-up!
    w3_proc.kill_hard()?;
    let (frame_2, kel_2) = rotate_and_finalize(
        &mut controller,
        &mut alice_custody,
        RotationSpec {
            prior: &kel_1,
            witnesses: &[&remotes.w1, &remotes.w2],
            pool: &remotes.pool,
            aid: &aid,
            toad: 2,
            cmd_byte: 0xA2,
        },
    )
    .await?;
    assert_eq!(kel_2.state().sn().value(), 2);

    let w3_restarted = cluster.spawn_desktop_witness().await?;
    submit_to_witnesses(&[&remotes.w3], &frame_2).await?;
    let w3_range = within(
        "w3_caught_up_range",
        remotes.w3.query_kel_range(selo_bombay::KelRangeQuery {
            subject: aid,
            from_sn: selo_core::SequenceNo::new(0),
            limit: selo_bombay::KelRangeLimit::new(16)?,
        }),
    )
    .await???;
    assert_eq!(w3_range.frames().frames().len(), 3);
    Ok(w3_restarted)
}

struct SovereignSetup {
    aid: ControllerAid,
    controller: selo_core::ControllerLedger,
    custody: SoftwareCustody,
    dev_aid: DeviceNodeAid,
    icp_said: EventSaid,
    kel_1: VerifiedKel,
    pooled_receipts: Vec<CesrFrame>,
}

async fn setup_sovereign_controller(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
) -> Fallible<SovereignSetup> {
    let sov_custody = custody(0x21)?;
    let cfg = InceptionConfig::from_custody(&sov_custody)?
        .with_witnesses(cluster.witness_prefixes(), Some(3));
    let mut sov = incept(&sov_custody, &cfg)?;
    let dev_custody = custody(0x22)?;
    let dev = delegate_incept(
        sov.aid.clone(),
        &dev_custody,
        &InceptionConfig::from_custody(&dev_custody)?,
    )?;
    submit_to_witnesses(
        &[&remotes.w1, &remotes.w2, &remotes.w3],
        &sov.inception_frame,
    )
    .await?;
    let sov_kel_0 = within(
        "resolve_sov_sn0",
        remotes.pool.resolve_verified_kel(&sov.aid),
    )
    .await??;
    let sov_icp_said = verify_kel_tip_said(&sov_kel_0.verified)?;
    let anchor = interact(
        &mut sov.controller,
        &sov_custody,
        &sov_kel_0.verified,
        vec![dev.anchor_seal.clone()],
    )?;
    submit_to_witnesses(
        &[&remotes.w1, &remotes.w2, &remotes.w3],
        &anchor.interaction_frame,
    )
    .await?;
    let sov_kel_1 = within(
        "resolve_sov_sn1",
        remotes.pool.resolve_verified_kel(&sov.aid),
    )
    .await??;
    sov.controller.observe_kel(&sov_kel_1.verified)?;
    let add_dev = build_device_role_pub(
        &sov.aid,
        0,
        &sov_icp_said,
        &sov_custody,
        "/end/role/add",
        &dev.aid,
        10,
    )?;
    let _added = within("sov_add_dev", remotes.registrar.publish_directory(add_dev))
        .await?
        .map_err(|err| format!("sov_add_dev mesh: {err:?}"))?
        .map_err(|err| format!("sov_add_dev refusal: {err:?}"))?;
    wait_device_standing(
        &remotes.registrar,
        &sov.aid,
        &dev.aid,
        DeviceStanding::Listed,
    )
    .await?;
    Ok(SovereignSetup {
        aid: sov.aid,
        controller: sov.controller,
        custody: sov_custody,
        dev_aid: dev.aid,
        icp_said: sov_icp_said,
        kel_1: sov_kel_1.verified,
        pooled_receipts: sov_kel_1.pooled_receipts,
    })
}

async fn verify_pending_tail_guards(
    remotes: &ClusterRemotes,
    setup: &SovereignSetup,
    sov_handle: &NormalizedHandle,
) -> Fallible<()> {
    let seeded = BTreeMap::from([(setup.aid.clone(), setup.pooled_receipts.clone())]);
    let pending = within(
        "resolve_sov_pending_tail",
        remotes
            .pool
            .resolve_verified_kel_with_seeds(&setup.aid, &seeded),
    )
    .await??;
    assert_eq!(pending.verified.state().sn().value(), 1);
    assert!(matches!(
        pending.tail_status,
        WitnessTailStatus::PendingTail { highest_seen_sn } if highest_seen_sn.value() == 2
    ));

    let pending_claim = build_handle_claim(
        &setup.aid,
        0,
        &setup.icp_said,
        &setup.custody,
        sov_handle,
        11,
    )?;
    let claim_attempt = within(
        "refuse_claim_under_pending_tail",
        remotes.registrar.claim_handle(pending_claim),
    )
    .await??;
    assert_eq!(claim_attempt, Err(RegistrarRefusal::Unavailable));

    // F8: `/end/role/add` under `PendingTail` MUST also fail closed with `Unavailable`.
    let pending_add_dev_custody = custody(0x23)?;
    let pending_add_dev = delegate_incept(
        setup.aid.clone(),
        &pending_add_dev_custody,
        &InceptionConfig::from_custody(&pending_add_dev_custody)?,
    )?;
    let pending_add = build_device_role_pub(
        &setup.aid,
        0,
        &setup.icp_said,
        &setup.custody,
        "/end/role/add",
        &pending_add_dev.aid,
        11,
    )?;
    let add_attempt = within(
        "refuse_add_under_pending_tail",
        remotes.registrar.publish_directory(pending_add),
    )
    .await??;
    assert_eq!(add_attempt, Err(RegistrarRefusal::Unavailable));

    let emergency_cut = build_device_role_pub(
        &setup.aid,
        0,
        &setup.icp_said,
        &setup.custody,
        "/end/role/cut",
        &setup.dev_aid,
        12,
    )?;
    let _cut_ok = within(
        "emergency_cut_under_pending_tail",
        remotes.registrar.publish_directory(emergency_cut),
    )
    .await?
    .map_err(|err| format!("emergency_cut mesh: {err:?}"))?
    .map_err(|err| format!("emergency_cut refusal: {err:?}"))?;
    wait_device_standing(
        remotes_reg(remotes),
        &setup.aid,
        &setup.dev_aid,
        DeviceStanding::Withdrawn,
    )
    .await
}

const fn remotes_reg(remotes: &ClusterRemotes) -> &RemoteRef<RegistrarIngress, ClientMesh> {
    &remotes.registrar
}

async fn scenario_c_desktop_sovereignty_toad3(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
    w3_proc: SpawnedNode,
) -> Fallible<SpawnedNode> {
    let mut setup = Box::pin(setup_sovereign_controller(cluster, remotes)).await?;

    // SIGKILL Desktop witness `w3`: toad=3 rotation only receives 2 receipts -> PendingTail!
    w3_proc.kill_hard()?;
    let cmd_sov = RotationCommandId::new([0xC1; 16])?;
    let plan = RotationPlan::new(cmd_sov, KeyAlgorithm::Ed25519).with_witness_changes(
        Vec::new(),
        Vec::new(),
        Some(3),
    );
    let staged = prepare_rotation(
        &mut setup.controller,
        &mut setup.custody,
        &setup.kel_1,
        &plan,
    )?;
    submit_to_witnesses(&[&remotes.w1, &remotes.w2], staged.rotation_frame()).await?;

    let sov_handle = NormalizedHandle::parse("sovereign@selo.id")?;
    Box::pin(verify_pending_tail_guards(remotes, &setup, &sov_handle)).await?;

    // Restart Desktop witness `w3` and submit `sn=2`: toad=3 satisfied (`Clean`)!
    let w3_back = cluster.spawn_desktop_witness().await?;
    submit_to_witnesses(&[&remotes.w3], staged.rotation_frame()).await?;
    let clean_2 = within(
        "resolve_sov_sn2_clean",
        remotes.pool.resolve_verified_kel(&setup.aid),
    )
    .await??;
    assert_eq!(clean_2.verified.state().sn().value(), 2);
    assert_eq!(clean_2.tail_status, WitnessTailStatus::Clean);
    let _ = finalize_rotation(
        &mut setup.controller,
        &mut setup.custody,
        &clean_2.verified,
        cmd_sov,
    )?;
    let rot_said = verify_kel_tip_said(&clean_2.verified)?;
    let final_claim =
        build_handle_claim(&setup.aid, 2, &rot_said, &setup.custody, &sov_handle, 15)?;
    let final_ok = within(
        "claim_after_desktop_reunion",
        remotes.registrar.claim_handle(final_claim),
    )
    .await?
    .map_err(|err| format!("final_claim mesh: {err:?}"))?
    .map_err(|err| format!("final_claim refusal: {err:?}"))?;
    assert_eq!(final_ok.controller, setup.aid);
    Ok(w3_back)
}

struct HouseholdStreams {
    ctrl_aid: ControllerAid,
    ctrl_icp_said: EventSaid,
    ctrl_custody: SoftwareCustody,
    agent_aid: DeviceNodeAid,
    relay_dev_aid: DeviceNodeAid,
    relay_dev_custody: SoftwareCustody,
    ctrl_stream: Vec<u8>,
    agent_stream: Vec<u8>,
    relay_dev_stream: Vec<u8>,
    relay_dev_kel: VerifiedKel,
}

async fn establish_delegated_household(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
) -> Fallible<HouseholdStreams> {
    let ctrl_custody = custody(0x31)?;
    let cfg = InceptionConfig::from_custody(&ctrl_custody)?
        .with_witnesses(cluster.witness_prefixes(), Some(2));
    let mut ctrl = incept(&ctrl_custody, &cfg)?;
    let agent_custody = custody(0x32)?;
    let agent = delegate_incept(
        ctrl.aid.clone(),
        &agent_custody,
        &InceptionConfig::from_custody(&agent_custody)?,
    )?;
    let relay_dev_custody = custody(0x33)?;
    let relay_dev = delegate_incept(
        ctrl.aid.clone(),
        &relay_dev_custody,
        &InceptionConfig::from_custody(&relay_dev_custody)?,
    )?;
    let all_w = [&remotes.w1, &remotes.w2, &remotes.w3];
    submit_to_witnesses(&all_w, &ctrl.inception_frame).await?;
    let ctrl_kel_0 = within(
        "resolve_ctrl_sn0",
        remotes.pool.resolve_verified_kel(&ctrl.aid),
    )
    .await??;
    let ctrl_icp_said = verify_kel_tip_said(&ctrl_kel_0.verified)?;
    let anchor = interact(
        &mut ctrl.controller,
        &ctrl_custody,
        &ctrl_kel_0.verified,
        vec![agent.anchor_seal.clone(), relay_dev.anchor_seal.clone()],
    )?;
    submit_to_witnesses(&all_w, &anchor.interaction_frame).await?;
    submit_to_witnesses(&all_w, &agent.inception_frame).await?;
    submit_to_witnesses(&all_w, &relay_dev.inception_frame).await?;

    let ctrl_res = within(
        "resolve_ctrl_sn1",
        remotes.pool.resolve_verified_kel(&ctrl.aid),
    )
    .await??;
    let agent_res = within(
        "resolve_agent_kel",
        remotes.pool.resolve_verified_delegated_kel(
            &ControllerAid::new(agent.aid.as_identifier().clone())?,
            ctrl_res.verified.clone(),
        ),
    )
    .await??;
    let relay_res = within(
        "resolve_relay_dev_kel",
        remotes.pool.resolve_verified_delegated_kel(
            &ControllerAid::new(relay_dev.aid.as_identifier().clone())?,
            ctrl_res.verified.clone(),
        ),
    )
    .await??;

    for (dev_aid, sec) in [(&agent.aid, 20_u8), (&relay_dev.aid, 21_u8)] {
        let add_pub = build_device_role_pub(
            &ctrl.aid,
            0,
            &ctrl_icp_said,
            &ctrl_custody,
            "/end/role/add",
            dev_aid,
            sec,
        )?;
        let _ = within(
            "add_household_dev",
            remotes.registrar.publish_directory(add_pub),
        )
        .await???;
    }

    let collect_bytes = |frames: &[CesrFrame]| -> Vec<u8> {
        frames
            .iter()
            .flat_map(|f| f.as_bytes().iter().copied())
            .collect()
    };
    Ok(HouseholdStreams {
        ctrl_aid: ctrl.aid,
        ctrl_icp_said,
        ctrl_custody,
        agent_aid: agent.aid,
        relay_dev_aid: relay_dev.aid,
        relay_dev_custody,
        ctrl_stream: collect_bytes(&ctrl_res.frames),
        agent_stream: collect_bytes(&agent_res.frames),
        relay_dev_stream: collect_bytes(&relay_res.frames),
        relay_dev_kel: relay_res.verified,
    })
}

fn build_crash_safe_enqueue(hh: &HouseholdStreams) -> Fallible<(CommandSaid, MailboxEnqueue)> {
    let mut rng = UnwrapErr(DeterministicRng::new(77));
    let xwing = XWingKeyPair::generate(XWingKeyPurpose::RelayEnvelope, &mut rng)?;
    let sender_aid = SenderAid::from(hh.relay_dev_aid.clone());
    let command_said = CommandSaid::derive(&sender_aid, &hh.relay_dev_aid, b"crash-safe-cmd-1")?;
    let slot = SenderSigningSlot::from_verified_kel(&hh.relay_dev_custody, &hh.relay_dev_kel)?;
    let sealed = seal_relay(
        &EnvelopeContext::new(
            sender_aid.clone(),
            hh.relay_dev_aid.clone(),
            command_said.clone(),
            WakeClass::UserActionRequired,
        ),
        xwing.public_key(),
        &slot,
        b"execute-once-payload",
        &mut rng,
    )?;
    let envelope_said = EnvelopeSaid::derive(&sealed)?;
    Ok((
        command_said.clone(),
        MailboxEnqueue {
            recipient_node: hh.relay_dev_aid.clone(),
            sender_aid,
            command_said: command_said.clone(),
            envelope_said,
            wake_class: WakeClass::UserActionRequired,
            collapse_key: Some(command_said),
            sealed_envelope: sealed,
            push_teaser: None,
        },
    ))
}

async fn wait_authoritative_revocation_refusal(
    label: &str,
    mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    device: &DeviceNodeAid,
    fetch: MailboxFetch,
) -> Fallible<()> {
    let mut last_outcome = String::new();
    for _ in 0..60 {
        match within(label, mailbox.fetch_batch(device.clone(), fetch)).await? {
            Err(RemoteCallError::Denied(_))
            | Ok(Err(selo_bombay::RelayRefusal::UnauthorizedCaller)) => {
                return Ok(());
            }
            Err(RemoteCallError::Refused(RemoteRefusal::Unreachable)) => {
                last_outcome = String::from("transient Refused(Unreachable)");
            }
            Err(RemoteCallError::Uncertain(u)) => {
                last_outcome = format!("transient Uncertain({u:?})");
            }
            Err(RemoteCallError::Refused(other)) => {
                return Err(format!("{label}: unexpected Refused({other:?})").into());
            }
            Err(RemoteCallError::Protection(err)) => {
                return Err(format!("{label}: local protection error {err:?}").into());
            }
            Ok(Err(other)) => {
                return Err(format!("{label}: unexpected RelayRefusal({other:?})").into());
            }
            Ok(Ok(batch)) => {
                return Err(format!(
                    "{label}: revoked agent unexpectedly succeeded with {} items",
                    batch.items().len()
                )
                .into());
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    Err(
        format!("{label}: did not observe authoritative revocation refusal (last: {last_outcome})")
            .into(),
    )
}

async fn verify_post_hub_restart_revocation_and_dedup(
    remotes: &ClusterRemotes,
    hh: &HouseholdStreams,
    agent_mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    relay_mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    command_said: &CommandSaid,
    executed: &mut BTreeSet<CommandSaid>,
    fetch_eight: MailboxFetch,
) -> Fallible<()> {
    wait_device_standing(
        &remotes.registrar,
        &hh.ctrl_aid,
        &hh.agent_aid,
        DeviceStanding::Withdrawn,
    )
    .await?;
    // F8 + M9: Confirm live reconnect on healthy sibling `relay_mailbox` FIRST, then prove
    // `agent_mailbox` receives an authoritative revocation refusal (NOT transient `Uncertain`).
    let batch2 = wait_fetch_batch(relay_mailbox, &hh.relay_dev_aid, fetch_eight).await?;
    assert_eq!(batch2.items().len(), 1);
    assert_eq!(&batch2.items()[0].command_said, command_said);
    assert!(!executed.insert(batch2.items()[0].command_said.clone()));

    wait_authoritative_revocation_refusal(
        "agent_after_hub_restart",
        agent_mailbox,
        &hh.agent_aid,
        fetch_eight,
    )
    .await?;

    let _acked = within(
        "ack_after_restart",
        relay_mailbox.ack_up_to(hh.relay_dev_aid.clone(), batch2.items()[0].seq),
    )
    .await???;
    let batch3 = within(
        "fetch_after_ack",
        relay_mailbox.fetch_batch(hh.relay_dev_aid.clone(), fetch_eight),
    )
    .await???;
    assert_eq!(batch3.items(), []);
    Ok(())
}

async fn revoke_agent_mid_task(
    remotes: &ClusterRemotes,
    hh: &HouseholdStreams,
    agent_mailbox: &RemoteRef<DeviceMailboxActor, DeviceMesh>,
    fetch_eight: MailboxFetch,
) -> Fallible<()> {
    let _ = wait_fetch_batch(agent_mailbox, &hh.agent_aid, fetch_eight).await?;
    let cut_agent = build_device_role_pub(
        &hh.ctrl_aid,
        0,
        &hh.ctrl_icp_said,
        &hh.ctrl_custody,
        "/end/role/cut",
        &hh.agent_aid,
        22,
    )?;
    let _ = within("cut_agent", remotes.registrar.publish_directory(cut_agent)).await???;
    wait_device_standing(
        &remotes.registrar,
        &hh.ctrl_aid,
        &hh.agent_aid,
        DeviceStanding::Withdrawn,
    )
    .await?;
    wait_authoritative_revocation_refusal(
        "agent_post_cut_rpc",
        agent_mailbox,
        &hh.agent_aid,
        fetch_eight,
    )
    .await
}

async fn scenario_d_and_f_revocation_and_relay_crash(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
    hub_proc: SpawnedNode,
) -> Fallible<SpawnedNode> {
    let hh = Box::pin(establish_delegated_household(cluster, remotes)).await?;
    let fetch_eight = MailboxFetch {
        after: MailboxCursor::Start,
        limit: MailboxFetchLimit::new(8)?,
    };

    let agent_app = Box::pin(within(
        "start_agent_app",
        App::new()
            .identity(cluster.device_identity(
                &hh.agent_aid,
                custody(0x32)?,
                &hh.ctrl_stream,
                &hh.agent_stream,
                40,
            )?)
            .start(),
    ))
    .await??;
    let agent_mailbox = agent_app.remote::<DeviceMailboxActor>(cluster.hub_node.clone());
    Box::pin(revoke_agent_mid_task(
        remotes,
        &hh,
        &agent_mailbox,
        fetch_eight,
    ))
    .await?;

    // Scenario (f): Start `relay_dev`, enqueue E2EE envelope, fetch_batch, SIGKILL hub before ack!
    let relay_app = Box::pin(within(
        "start_relay_dev_app",
        App::new()
            .identity(cluster.device_identity(
                &hh.relay_dev_aid,
                custody(0x33)?,
                &hh.ctrl_stream,
                &hh.relay_dev_stream,
                41,
            )?)
            .start(),
    ))
    .await??;
    let relay_mailbox = relay_app.remote::<DeviceMailboxActor>(cluster.hub_node.clone());
    let (command_said, enqueue_req) = build_crash_safe_enqueue(&hh)?;
    wait_enqueue_ok(&relay_mailbox, &hh.relay_dev_aid, &enqueue_req).await?;
    let dup_ack = within(
        "enqueue_duplicate_before_crash",
        relay_mailbox.enqueue(hh.relay_dev_aid.clone(), enqueue_req),
    )
    .await???;
    assert_eq!(dup_ack.disposition, EnqueueDisposition::Deduplicated);

    let batch1 = within(
        "fetch_before_sigkill",
        relay_mailbox.fetch_batch(hh.relay_dev_aid.clone(), fetch_eight),
    )
    .await???;
    assert_eq!(batch1.items().len(), 1);
    let mut executed = BTreeSet::new();
    assert!(executed.insert(batch1.items()[0].command_said.clone()));

    // SIGKILL `hub` and restart on the SAME Fjall directory!
    hub_proc.kill_hard()?;
    let hub_restarted = cluster.spawn_hub().await?;
    verify_post_hub_restart_revocation_and_dedup(
        remotes,
        &hh,
        &agent_mailbox,
        &relay_mailbox,
        &command_said,
        &mut executed,
        fetch_eight,
    )
    .await?;

    within("shutdown_agent", agent_app.shutdown()).await??;
    within("shutdown_relay_dev", relay_app.shutdown()).await??;
    Ok(hub_restarted)
}

async fn scenario_e_tier2_recovery_kit(
    cluster: &ChaosCluster,
    remotes: &ClusterRemotes,
) -> Fallible<()> {
    let mut active_seed = [0x41_u8; 32];
    let mut recovery_seed = [0x42_u8; 32];
    let mut deriv_seed = [0x43_u8; 32];
    let active_kp = SoftwareKeyPair::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut active_seed)?,
    )?;
    let recovery_card = RecoveryCard::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut recovery_seed)?,
    )?;
    let mut next_seed_copy = [0x42_u8; 32];
    let next_kp = SoftwareKeyPair::from_seed(
        KeyAlgorithm::Ed25519,
        SecretSeed::from_bytes(&mut next_seed_copy)?,
    )?;
    let primary_custody = SoftwareCustody::with_initial_keys(
        active_kp,
        next_kp,
        SecretSeed::from_bytes(&mut deriv_seed)?,
    )?;

    let cfg = InceptionConfig::from_custody(&primary_custody)?
        .with_witnesses(cluster.witness_prefixes(), Some(2));
    let mut incepted = incept(&primary_custody, &cfg)?;
    submit_to_witnesses(
        &[&remotes.w1, &remotes.w2, &remotes.w3],
        &incepted.inception_frame,
    )
    .await?;

    // Seal Tier 2 2-Secret Recovery Kit (Argon2id + HKDF-SHA512 + CMT-4 AES-256-GCM).
    let mut pass_bytes = *b"correct-horse-battery-staple-selo-v01a";
    let passphrase = RecoveryPassphrase::from_utf8_bytes(&mut pass_bytes)?;
    let mut rng = UnwrapErr(DeterministicRng::new(901));
    let secret_key = RecoverySecretKey::generate(&mut rng)?;
    let kit = seal_recovery_kit(
        incepted.aid.clone(),
        &recovery_card,
        &passphrase,
        &secret_key,
        Argon2Params::constrained(),
        &mut rng,
    )?;
    // Simulate total loss of primary device!
    drop(primary_custody);
    drop(recovery_card);

    // Recover pre-rotated key from Recovery Kit on a fresh device and rotate across live witnesses!
    let opened = open_recovery_kit(&kit, &incepted.aid, &passphrase, &secret_key)?;
    let resolved_0 = within(
        "resolve_rec_sn0",
        remotes.pool.resolve_verified_kel(&incepted.aid),
    )
    .await??;
    assert_eq!(
        opened.matches_kel_next_commitments(&resolved_0.verified)?,
        selo_core::CommitmentMatch::Matched
    );
    let mut fresh_deriv = [0x44_u8; 32];
    let mut recovered_custody = SoftwareCustody::for_recovery(
        0,
        opened.into_keypair(),
        SecretSeed::from_bytes(&mut fresh_deriv)?,
    )?;
    let cmd_rec = RotationCommandId::new([0xE1; 16])?;
    let plan = RotationPlan::new(cmd_rec, KeyAlgorithm::Ed25519).with_witness_changes(
        Vec::new(),
        Vec::new(),
        Some(2),
    );
    let staged = prepare_rotation(
        &mut incepted.controller,
        &mut recovered_custody,
        &resolved_0.verified,
        &plan,
    )?;
    submit_to_witnesses(
        &[&remotes.w1, &remotes.w2, &remotes.w3],
        staged.rotation_frame(),
    )
    .await?;
    let resolved_1 = within(
        "resolve_rec_sn1",
        remotes.pool.resolve_verified_kel(&incepted.aid),
    )
    .await??;
    assert_eq!(resolved_1.verified.state().sn().value(), 1);
    let _ = finalize_rotation(
        &mut incepted.controller,
        &mut recovered_custody,
        &resolved_1.verified,
        cmd_rec,
    )?;
    Ok(())
}

#[test]
fn cli_preflight_validates_config_and_rejects_insecure_seed_permissions() -> TestOutcome {
    let cluster = ChaosCluster::prepare()?;
    let (mut ok_cmd, ready_file) = cluster.base_node_command("witness", "check-dir", "w1.seed");
    ok_cmd
        .arg("--network")
        .arg("peer")
        .arg("--connect")
        .arg(format!("127.0.0.1:{}", cluster.hub_port))
        .arg("--check-config");
    let ok_out = ok_cmd.output()?;
    assert!(
        ok_out.status.success(),
        "--check-config must exit 0: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(
        !cluster.root.path().join("check-dir").exists(),
        "--check-config must not create storage directory"
    );
    assert!(
        !ready_file.exists(),
        "--check-config must not write ready file"
    );

    #[cfg(unix)]
    {
        let bad_seed = cluster.root.path().join("world-readable.seed");
        fs::write(&bad_seed, [0x99_u8; 32])?;
        fs::set_permissions(&bad_seed, fs::Permissions::from_mode(0o644))?;
        let (mut bad_cmd, _) =
            cluster.base_node_command("witness", "check-bad", "world-readable.seed");
        bad_cmd
            .arg("--network")
            .arg("peer")
            .arg("--connect")
            .arg(format!("127.0.0.1:{}", cluster.hub_port))
            .arg("--check-config");
        let bad_out = bad_cmd.output()?;
        assert_eq!(
            bad_out.status.code(),
            Some(2),
            "0644 seed file must be rejected with exit code 2"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v01a_multiprocess_chaos_six_scenarios_end_to_end() -> TestOutcome {
    let cluster = ChaosCluster::prepare()?;
    let hub_proc = cluster.spawn_hub().await?;
    let w1_proc = cluster.spawn_cloud_witness(1).await?;
    let w2_proc = cluster.spawn_cloud_witness(2).await?;
    let w3_proc = cluster.spawn_desktop_witness().await?;

    let client_app = within(
        "start_client_app",
        App::new().identity(cluster.client_identity()?).start(),
    )
    .await??;
    let w1 = client_app.remote::<WitnessIngress>(cluster.w1_node.clone());
    let w2 = client_app.remote::<WitnessIngress>(cluster.w2_node.clone());
    let w3 = client_app.remote::<WitnessIngress>(cluster.w3_node.clone());
    let pool = WitnessPoolClient::new(
        vec![w1.clone(), w2.clone(), w3.clone()],
        NonZeroUsize::new(2),
    );
    let registrar = client_app.remote::<RegistrarIngress>(cluster.hub_node.clone());
    let remotes = ClusterRemotes {
        w1,
        w2,
        w3,
        pool,
        registrar,
    };

    let w3_proc = Box::pin(scenario_a_and_b_onboarding_rotation_and_killed_witness(
        &cluster, &remotes, w3_proc,
    ))
    .await
    .map_err(|err| format!("scenario (a)+(b) failed: {err}"))?;
    let w3_proc = Box::pin(scenario_c_desktop_sovereignty_toad3(
        &cluster, &remotes, w3_proc,
    ))
    .await
    .map_err(|err| {
        let hub_log = fs::read_to_string(cluster.root.path().join("hub-data.ready.stderr.log"))
            .unwrap_or_default();
        format!("scenario (c) failed: {err}\n--- hub stderr ---\n{hub_log}")
    })?;
    let hub_proc = Box::pin(scenario_d_and_f_revocation_and_relay_crash(
        &cluster, &remotes, hub_proc,
    ))
    .await
    .map_err(|err| format!("scenario (d)+(f) failed: {err}"))?;
    Box::pin(scenario_e_tier2_recovery_kit(&cluster, &remotes))
        .await
        .map_err(|err| format!("scenario (e) failed: {err}"))?;

    within("shutdown_client_app", client_app.shutdown()).await??;
    drop(w3_proc);
    drop(w2_proc);
    drop(w1_proc);
    drop(hub_proc);
    Ok(())
}
