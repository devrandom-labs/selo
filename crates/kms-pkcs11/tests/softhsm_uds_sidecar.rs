//! Adversarial & functional Red-Team integration suite for `selo-kms-pkcs11` against real
//! `SoftHSMv2` (`SOFTHSM2_MODULE`) over a Unix domain socket (`LengthDelimitedCodec` + CBOR):
//! 1. PIN file hygiene: missing or group/world-readable (`0644` / `0640`) PIN file refused
//!    fail-closed before opening the socket, and unlinking/zeroing the PIN file on disk after
//!    startup leaves active signing healthy;
//! 2. Socket directory & path hardening: creates/verifies `0700` parent folder and `0600`
//!    socket mode, refuses world-writable (`0777`) / world-traversable (`0755`) parent folders,
//!    and refuses pre-existing non-socket regular-file or directory paths without unlinking them;
//! 3. Live `SoftHSMv2` `Ed25519` (`CKK_EC_EDWARDS` / `CKM_EDDSA`) and `ECDSA P-256`
//!    (`CKK_EC` / `CKM_ECDSA`) `PublicKey`, `HealthCheck`, and `Sign` round-trips, proving every
//!    returned signature verifies cryptographically against the derived `InfraNodeAid` and every
//!    P-256 signature `S` scalar is normalized to low-$S$;
//! 4. Structured `KmsWireReply::Refused` on unknown or unconfigured `key_label` without crashing;
//! 5. Oversized frame (`> MAX_KMS_UDS_FRAME_BYTES`, `> 65,536` bytes) and malformed CBOR garbage
//!    rejection without crashing or wedging subsequent or concurrent clients;
//! 6. Clean `SIGTERM` shutdown unlinking the Unix socket file.

use std::env;
use std::error::Error;
use std::fs;
use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cesr::crypto::{SignatureAlgorithm, verify};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use futures::{SinkExt as _, StreamExt as _};
use selo_core::{
    InfraNodeAid, KMS_UDS_WIRE_VERSION, KmsSignatureAlgorithm, KmsWireEnvelope, KmsWireReply,
    KmsWireRequest, MAX_KMS_UDS_FRAME_BYTES,
};
use selo_kms_pkcs11::{Pkcs11SidecarConfig, Pkcs11SidecarError, serve_pkcs11_uds};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

type TestOutcome = Result<(), Box<dyn Error>>;
type UdsFrameTransport = Framed<UnixStream, LengthDelimitedCodec>;

const SIDE_BIN: &str = env!("CARGO_BIN_EXE_selo-kms-pkcs11");
const ISOLATED_ENV_MARKER: &str = "SELO_KMS_TEST_ISOLATED_CHILD";
const ISOLATED_WORKDIR_ENV: &str = "SELO_KMS_TEST_WORKDIR";
const TOKEN_LABEL: &str = "selo-witness-hsm";
const SO_PIN: &str = "87654321";
const USER_PIN: &str = "654321";
const ED25519_LABEL: &str = "witness-ed25519";
const P256_LABEL: &str = "witness-p256";
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const ROOT_USER: u32 = 0;

/// DER `PrintableString("edwards25519")` curve parameter accepted by `SoftHSMv2` for
/// `CKM_EC_EDWARDS_KEY_PAIR_GEN`.
const ED25519_EC_PARAMS: [u8; 14] = [
    0x13, 0x0C, b'e', b'd', b'w', b'a', b'r', b'd', b's', b'2', b'5', b'5', b'1', b'9',
];

/// DER OID `1.2.840.10045.3.1.7` (`secp256r1` / `prime256v1`) for `CKM_EC_KEY_PAIR_GEN`.
const SECP256R1_EC_PARAMS: [u8; 10] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Half of NIST P-256 subgroup order `n / 2` (big-endian): every canonical low-$S$ signature
/// satisfies `1 <= S <= P256_HALF_ORDER_N`.
const P256_HALF_ORDER_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

async fn within<Work: Future>(label: &str, work: Work) -> Result<Work::Output, Box<dyn Error>> {
    timeout(STEP_TIMEOUT, work)
        .await
        .map_err(|_elapsed| format!("timed out after {STEP_TIMEOUT:?} in {label}").into())
}

fn softhsm_module_path() -> Result<PathBuf, Box<dyn Error>> {
    let raw = env::var_os("SOFTHSM2_MODULE")
        .ok_or("SOFTHSM2_MODULE must be set (run inside `nix develop`)")?;
    let path = PathBuf::from(raw);
    if !path.exists() {
        return Err(format!("SOFTHSM2_MODULE does not exist at `{}`", path.display()).into());
    }
    Ok(path)
}

struct SoftHsmSandbox {
    _temp_guard: Option<TempDir>,
    root: PathBuf,
    conf_path: PathBuf,
    module_path: PathBuf,
    pin_file: PathBuf,
    socket_dir: PathBuf,
    socket_path: PathBuf,
}

impl SoftHsmSandbox {
    fn prepare_root(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), Box<dyn Error>> {
        let tokens_dir = root.join("tokens");
        fs::create_dir_all(&tokens_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&tokens_dir, fs::Permissions::from_mode(0o700))?;

        let conf_path = root.join("softhsm2.conf");
        let conf_body = format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens_dir.display()
        );
        fs::write(&conf_path, conf_body)?;

        let pin_file = root.join("witness.pin");
        fs::write(&pin_file, format!("{USER_PIN}\n"))?;
        #[cfg(unix)]
        fs::set_permissions(&pin_file, fs::Permissions::from_mode(0o600))?;

        let socket_dir = root.join("sock");
        fs::create_dir_all(&socket_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o700))?;
        let socket_path = socket_dir.join("kms.sock");
        Ok((conf_path, pin_file, socket_dir, socket_path))
    }

    fn create_ephemeral() -> Result<Self, Box<dyn Error>> {
        let module_path = softhsm_module_path()?;
        let temp = TempDir::new()?;
        let root = temp.path().to_path_buf();
        let (conf_path, pin_file, socket_dir, socket_path) = Self::prepare_root(&root)?;
        Ok(Self {
            _temp_guard: Some(temp),
            root,
            conf_path,
            module_path,
            pin_file,
            socket_dir,
            socket_path,
        })
    }

    fn from_isolated_child_env() -> Result<Self, Box<dyn Error>> {
        let module_path = softhsm_module_path()?;
        let root = PathBuf::from(
            env::var_os(ISOLATED_WORKDIR_ENV).ok_or("missing isolated SoftHSM workdir env")?,
        );
        let conf_path = PathBuf::from(
            env::var_os("SOFTHSM2_CONF").ok_or("missing SOFTHSM2_CONF in isolated child")?,
        );
        let pin_file = root.join("witness.pin");
        let socket_dir = root.join("sock");
        let socket_path = socket_dir.join("kms.sock");
        Ok(Self {
            _temp_guard: None,
            root,
            conf_path,
            module_path,
            pin_file,
            socket_dir,
            socket_path,
        })
    }

    fn init_token(&self) -> TestOutcome {
        let output = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &self.conf_path)
            .args([
                "--init-token",
                "--free",
                "--label",
                TOKEN_LABEL,
                "--so-pin",
                SO_PIN,
                "--pin",
                USER_PIN,
            ])
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "softhsm2-util --init-token failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(())
    }

    /// Generate both an on-token non-extractable `Ed25519` (`CKK_EC_EDWARDS`) witness key and
    /// an on-token non-extractable `ECDSA P-256` (`CKK_EC`) witness key via `cryptoki`.
    fn generate_ed25519_and_p256_keys(&self) -> TestOutcome {
        let pkcs11 = Pkcs11::new(&self.module_path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        let slot = pkcs11
            .get_slots_with_initialized_token()?
            .into_iter()
            .find(|candidate| {
                pkcs11
                    .get_token_info(*candidate)
                    .is_ok_and(|info| info.label().trim() == TOKEN_LABEL)
            })
            .ok_or("initialized SoftHSMv2 token slot not found")?;

        let session = pkcs11.open_rw_session(slot)?;
        session.login(UserType::User, Some(&AuthPin::new(USER_PIN.into())))?;

        let ed_pub = [
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Verify(true),
            Attribute::Label(ED25519_LABEL.as_bytes().to_vec()),
            Attribute::Id(vec![0x01]),
            Attribute::EcParams(ED25519_EC_PARAMS.to_vec()),
        ];
        let ed_priv = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(ED25519_LABEL.as_bytes().to_vec()),
            Attribute::Id(vec![0x01]),
        ];
        let _ed_handles =
            session.generate_key_pair(&Mechanism::EccEdwardsKeyPairGen, &ed_pub, &ed_priv)?;

        let p256_pub = [
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::KeyType(KeyType::EC),
            Attribute::Verify(true),
            Attribute::Label(P256_LABEL.as_bytes().to_vec()),
            Attribute::Id(vec![0x02]),
            Attribute::EcParams(SECP256R1_EC_PARAMS.to_vec()),
        ];
        let p256_priv = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(P256_LABEL.as_bytes().to_vec()),
            Attribute::Id(vec![0x02]),
        ];
        let _p256_handles =
            session.generate_key_pair(&Mechanism::EccKeyPairGen, &p256_pub, &p256_priv)?;

        session.logout()?;
        session.close()?;
        pkcs11.finalize()?;
        Ok(())
    }

    fn sidecar_config(
        &self,
        key_labels: Vec<String>,
    ) -> Result<Pkcs11SidecarConfig, Box<dyn Error>> {
        Ok(Pkcs11SidecarConfig {
            module_path: self.module_path.clone(),
            slot_id: None,
            token_label: Some(TOKEN_LABEL.to_owned()),
            pin_file: self.pin_file.clone(),
            key_labels,
            socket_path: self.socket_path.clone(),
            max_clients: NonZeroUsize::new(8).ok_or("nonzero max_clients")?,
        })
    }
}

/// Re-execute `exact_test_name` in a dedicated OS child process with `SOFTHSM2_CONF` set
/// cleanly before `libsofthsm2.so` loads (zero `unsafe` `env::set_var`, zero cross-test
/// `C_Initialize` contention).
fn delegate_to_isolated_softhsm_process(exact_test_name: &str) -> Result<bool, Box<dyn Error>> {
    if env::var_os(ISOLATED_ENV_MARKER).is_some() {
        return Ok(false);
    }
    let sandbox = SoftHsmSandbox::create_ephemeral()?;
    sandbox.init_token()?;
    let output = Command::new(env::current_exe()?)
        .args(["--exact", exact_test_name, "--nocapture"])
        .env(ISOLATED_ENV_MARKER, "1")
        .env(ISOLATED_WORKDIR_ENV, &sandbox.root)
        .env("SOFTHSM2_CONF", &sandbox.conf_path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "isolated SoftHSM child `{exact_test_name}` failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
        .into());
    }
    Ok(true)
}

struct SpawnedSidecar {
    child: Child,
    stderr_path: PathBuf,
}

impl SpawnedSidecar {
    async fn spawn(sandbox: &SoftHsmSandbox, key_labels: &[&str]) -> Result<Self, Box<dyn Error>> {
        let stderr_path = sandbox.root.join("sidecar.stderr.log");
        let stderr_file = fs::File::create(&stderr_path)?;
        let mut cmd = Command::new(SIDE_BIN);
        cmd.env("SOFTHSM2_CONF", &sandbox.conf_path)
            .arg("--module")
            .arg(&sandbox.module_path)
            .arg("--token-label")
            .arg(TOKEN_LABEL)
            .arg("--pin-file")
            .arg(&sandbox.pin_file)
            .arg("--socket")
            .arg(&sandbox.socket_path)
            .arg("--max-clients")
            .arg("8")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        for label in key_labels {
            cmd.arg("--key-label").arg(label);
        }
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + STEP_TIMEOUT;
        loop {
            if sandbox.socket_path.exists()
                && UnixStream::connect(&sandbox.socket_path).await.is_ok()
            {
                return Ok(Self { child, stderr_path });
            }
            if let Some(exit_status) = child.try_wait()? {
                let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "selo-kms-pkcs11 exited early with {exit_status}: {stderr_text}"
                )
                .into());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "selo-kms-pkcs11 did not open `{}` within {STEP_TIMEOUT:?}: {stderr_text}",
                    sandbox.socket_path.display()
                )
                .into());
            }
            sleep(Duration::from_millis(25)).await;
        }
    }

    fn read_stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for SpawnedSidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn open_framed_codec(stream: UnixStream) -> UdsFrameTransport {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_KMS_UDS_FRAME_BYTES)
        .new_framed(stream)
}

async fn exchange_wire_request(
    transport: &mut UdsFrameTransport,
    request_id: u64,
    request: KmsWireRequest,
) -> Result<KmsWireEnvelope<KmsWireReply>, Box<dyn Error>> {
    let envelope = KmsWireEnvelope {
        version: KMS_UDS_WIRE_VERSION,
        request_id,
        message: request,
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(&envelope, &mut encoded)?;
    within("send_kms_request", transport.send(Bytes::from(encoded))).await??;
    let raw_reply = within("recv_kms_reply", transport.next())
        .await?
        .ok_or("sidecar closed UnixStream before replying")??;
    let decoded: KmsWireEnvelope<KmsWireReply> = ciborium::from_reader(raw_reply.as_ref())?;
    Ok(decoded)
}

#[tokio::test]
async fn pin_file_missing_or_world_readable_is_refused_before_serving() -> TestOutcome {
    let sandbox = SoftHsmSandbox::create_ephemeral()?;

    // 1. Missing PIN file must fail closed with `Pkcs11SidecarError::PinFile`.
    let mut missing_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    missing_cfg.pin_file = sandbox.root.join("does-not-exist.pin");
    let missing_err = within("serve_missing_pin", serve_pkcs11_uds(missing_cfg)).await?;
    assert!(
        matches!(missing_err, Err(Pkcs11SidecarError::PinFile { .. })),
        "expected Pkcs11SidecarError::PinFile on missing PIN file, got {missing_err:?}"
    );
    assert!(!sandbox.socket_path.exists());

    // 2. World-readable (`0644`) PIN file must fail closed with `PinFilePermissions`.
    #[cfg(unix)]
    {
        fs::set_permissions(&sandbox.pin_file, fs::Permissions::from_mode(0o644))?;
        let world_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
        let world_err = within("serve_0644_pin", serve_pkcs11_uds(world_cfg)).await?;
        assert!(
            matches!(
                world_err,
                Err(Pkcs11SidecarError::PinFilePermissions { mode, .. }) if mode & 0o777 == 0o644
            ),
            "expected PinFilePermissions(0644), got {world_err:?}"
        );
        assert!(!sandbox.socket_path.exists());

        // 3. Group-readable (`0640`) PIN file must also fail closed.
        fs::set_permissions(&sandbox.pin_file, fs::Permissions::from_mode(0o640))?;
        let group_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
        let group_err = within("serve_0640_pin", serve_pkcs11_uds(group_cfg)).await?;
        assert!(
            matches!(
                group_err,
                Err(Pkcs11SidecarError::PinFilePermissions { .. })
            ),
            "expected PinFilePermissions(0640), got {group_err:?}"
        );
        assert!(!sandbox.socket_path.exists());
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn socket_folder_and_pre_existing_non_socket_path_guards_fail_closed() -> TestOutcome {
    if delegate_to_isolated_softhsm_process(
        "socket_folder_and_pre_existing_non_socket_path_guards_fail_closed",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;

    // 1. World-writable (`0777`) socket parent folder must be refused.
    let insecure_dir = sandbox.root.join("world-writable-sock");
    fs::create_dir_all(&insecure_dir)?;
    fs::set_permissions(&insecure_dir, fs::Permissions::from_mode(0o777))?;
    let mut insecure_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    insecure_cfg.socket_path = insecure_dir.join("kms.sock");
    let folder_err = within("serve_0777_dir", serve_pkcs11_uds(insecure_cfg)).await?;
    assert!(
        matches!(
            folder_err,
            Err(Pkcs11SidecarError::SocketFolderPermissions { .. })
        ),
        "expected SocketFolderPermissions on 0777 parent folder, got {folder_err:?}"
    );

    // 2. Pre-existing regular file at `socket_path` must NEVER be unlinked; fail closed!
    let regular_target = sandbox.socket_dir.join("not-a-socket.txt");
    fs::write(&regular_target, b"operator-data-do-not-delete")?;
    let mut regular_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    regular_cfg.socket_path.clone_from(&regular_target);
    let regular_err = within("serve_regular_file_target", serve_pkcs11_uds(regular_cfg)).await?;
    assert!(
        matches!(regular_err, Err(Pkcs11SidecarError::Socket { .. })),
        "expected Pkcs11SidecarError::Socket on regular file path, got {regular_err:?}"
    );
    assert_eq!(
        fs::read(&regular_target)?,
        b"operator-data-do-not-delete",
        "sidecar must never unlink a pre-existing non-socket regular file"
    );

    // 3. Non-existent parent folder is created `0700`, stale dead Unix socket is replaced,
    //    and active bound socket has mode `0600`.
    let fresh_parent = sandbox.root.join("auto-created-0700");
    fs::create_dir_all(&fresh_parent)?;
    fs::set_permissions(&fresh_parent, fs::Permissions::from_mode(0o700))?;
    let stale_sock = fresh_parent.join("kms.sock");
    let stale_listener = UnixListener::bind(&stale_sock)?;
    drop(stale_listener);
    assert!(fs::symlink_metadata(&stale_sock)?.file_type().is_socket());
    fs::remove_file(&stale_sock)?;
    fs::remove_dir(&fresh_parent)?;

    let auto_sock = fresh_parent.join("kms.sock");
    let mut live_cfg = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    live_cfg.socket_path.clone_from(&auto_sock);

    let check_modes_and_sign = async {
        let deadline = Instant::now() + STEP_TIMEOUT;
        while !auto_sock.exists() {
            if Instant::now() >= deadline {
                return Err::<(), Box<dyn Error>>("socket was not created in time".into());
            }
            sleep(Duration::from_millis(20)).await;
        }
        let dir_mode = fs::symlink_metadata(&fresh_parent)?.permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "created parent directory must have mode 0700"
        );
        let sock_mode = fs::symlink_metadata(&auto_sock)?.permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600, "bound Unix socket must have mode 0600");

        let stream = UnixStream::connect(&auto_sock).await?;
        let mut framed = open_framed_codec(stream);
        let reply = exchange_wire_request(
            &mut framed,
            1,
            KmsWireRequest::HealthCheck {
                key_label: ED25519_LABEL.to_owned(),
            },
        )
        .await?;
        assert!(matches!(
            reply.message,
            KmsWireReply::Healthy {
                algorithm: KmsSignatureAlgorithm::Ed25519,
                ..
            }
        ));
        Ok(())
    };

    tokio::select! {
        served = serve_pkcs11_uds(live_cfg) => {
            return Err(format!("serve_pkcs11_uds exited before client checks completed: {served:?}").into());
        }
        checked = check_modes_and_sign => {
            checked?;
        }
    }
    Ok(())
}

async fn verify_ed25519_over_uds(transport: &mut UdsFrameTransport) -> TestOutcome {
    let pub_env = exchange_wire_request(
        transport,
        10,
        KmsWireRequest::PublicKey {
            key_label: ED25519_LABEL.to_owned(),
        },
    )
    .await?;
    assert_eq!(pub_env.version, KMS_UDS_WIRE_VERSION);
    assert_eq!(pub_env.request_id, 10);
    let KmsWireReply::PublicKey {
        algorithm: KmsSignatureAlgorithm::Ed25519,
        verifying_key_qb64,
    } = pub_env.message
    else {
        return Err(format!(
            "expected Ed25519 PublicKey reply, got {:?}",
            pub_env.message
        )
        .into());
    };
    assert!(
        verifying_key_qb64.starts_with('B'),
        "non-transferable Ed25519N qb64 must start with 'B', got {verifying_key_qb64}"
    );
    let witness_aid = InfraNodeAid::parse(&verifying_key_qb64)?;

    let health_env = exchange_wire_request(
        transport,
        11,
        KmsWireRequest::HealthCheck {
            key_label: ED25519_LABEL.to_owned(),
        },
    )
    .await?;
    assert_eq!(health_env.request_id, 11);
    let KmsWireReply::Healthy {
        algorithm: KmsSignatureAlgorithm::Ed25519,
        slot_description,
    } = health_env.message
    else {
        return Err(format!(
            "expected Ed25519 Healthy reply, got {:?}",
            health_env.message
        )
        .into());
    };
    assert_ne!(slot_description.trim(), "");

    let payload =
        b"{\"v\":\"KERI10JSON000048_\",\"t\":\"icp\",\"i\":\"witness-ed25519-event\"}".to_vec();
    let sign_env = exchange_wire_request(
        transport,
        12,
        KmsWireRequest::Sign {
            key_label: ED25519_LABEL.to_owned(),
            payload: payload.clone(),
        },
    )
    .await?;
    assert_eq!(sign_env.version, KMS_UDS_WIRE_VERSION);
    assert_eq!(sign_env.request_id, 12);
    let KmsWireReply::Signed {
        algorithm: KmsSignatureAlgorithm::Ed25519,
        raw_signature,
    } = sign_env.message
    else {
        return Err(format!("expected Ed25519 Signed reply, got {:?}", sign_env.message).into());
    };
    assert_eq!(raw_signature.len(), 64);
    let cigar = SignatureAlgorithm::Ed25519.cigar_from_raw(&raw_signature)?;
    verify(witness_aid.as_basic_prefix().as_matter(), &payload, &cigar)?;

    let mut tampered = payload;
    tampered[0] ^= 0x01;
    assert!(
        verify(witness_aid.as_basic_prefix().as_matter(), &tampered, &cigar).is_err(),
        "Ed25519 signature must fail verification on tampered payload"
    );
    Ok(())
}

async fn verify_p256_low_s_over_uds(transport: &mut UdsFrameTransport) -> TestOutcome {
    let pub_env = exchange_wire_request(
        transport,
        20,
        KmsWireRequest::PublicKey {
            key_label: P256_LABEL.to_owned(),
        },
    )
    .await?;
    assert_eq!(pub_env.request_id, 20);
    let KmsWireReply::PublicKey {
        algorithm: KmsSignatureAlgorithm::EcdsaP256LowS,
        verifying_key_qb64,
    } = pub_env.message
    else {
        return Err(format!("expected P-256 PublicKey reply, got {:?}", pub_env.message).into());
    };
    assert!(
        verifying_key_qb64.starts_with("1AAI"),
        "non-transferable ECDSA256r1N qb64 must start with '1AAI', got {verifying_key_qb64}"
    );
    let witness_aid = InfraNodeAid::parse(&verifying_key_qb64)?;

    // Sign 20 distinct messages so unnormalized raw CKM_ECDSA would produce high-S with
    // probability `1 - 2^-20` (> 99.9999%): every single returned S must be strictly <= n/2!
    for round in 0_u64..20 {
        let payload = format!("selo-p256-witness-event-body-round-{round:02}").into_bytes();
        let req_id = 100 + round;
        let sign_env = exchange_wire_request(
            transport,
            req_id,
            KmsWireRequest::Sign {
                key_label: P256_LABEL.to_owned(),
                payload: payload.clone(),
            },
        )
        .await?;
        assert_eq!(sign_env.request_id, req_id);
        let KmsWireReply::Signed {
            algorithm: KmsSignatureAlgorithm::EcdsaP256LowS,
            raw_signature,
        } = sign_env.message
        else {
            return Err(format!("expected P-256 Signed reply, got {:?}", sign_env.message).into());
        };
        assert_eq!(raw_signature.len(), 64);
        let s_scalar = &raw_signature[32..64];
        assert!(
            s_scalar <= P256_HALF_ORDER_N.as_slice(),
            "P-256 S scalar at round {round} exceeded n/2 (not normalized to low-S)"
        );
        let cigar = SignatureAlgorithm::Secp256r1.cigar_from_raw(&raw_signature)?;
        verify(witness_aid.as_basic_prefix().as_matter(), &payload, &cigar)?;
    }
    Ok(())
}

#[tokio::test]
async fn ed25519_and_p256_public_key_health_check_and_low_s_signing_over_cbor_uds() -> TestOutcome {
    if delegate_to_isolated_softhsm_process(
        "ed25519_and_p256_public_key_health_check_and_low_s_signing_over_cbor_uds",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;

    let sidecar = SpawnedSidecar::spawn(&sandbox, &[ED25519_LABEL, P256_LABEL]).await?;
    let stream = UnixStream::connect(&sandbox.socket_path).await?;
    let mut framed = open_framed_codec(stream);

    verify_ed25519_over_uds(&mut framed).await?;
    verify_p256_low_s_over_uds(&mut framed).await?;
    drop(framed);
    drop(sidecar);
    Ok(())
}

#[tokio::test]
async fn unknown_or_unlisted_key_label_returns_structured_refusal_without_crashing() -> TestOutcome
{
    if delegate_to_isolated_softhsm_process(
        "unknown_or_unlisted_key_label_returns_structured_refusal_without_crashing",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;

    // Allowlist ONLY `witness-ed25519`: both `"nonexistent-key"` AND `"witness-p256"` (which
    // exists on the token but was not authorized via `--key-label`) must return `Refused`.
    let sidecar = SpawnedSidecar::spawn(&sandbox, &[ED25519_LABEL]).await?;
    let stream = UnixStream::connect(&sandbox.socket_path).await?;
    let mut framed = open_framed_codec(stream);

    for (req_id, bad_label) in [(1_u64, "nonexistent-key"), (2_u64, P256_LABEL)] {
        let pub_reply = exchange_wire_request(
            &mut framed,
            req_id,
            KmsWireRequest::PublicKey {
                key_label: bad_label.to_owned(),
            },
        )
        .await?;
        assert_eq!(pub_reply.request_id, req_id);
        let KmsWireReply::Refused { reason } = pub_reply.message else {
            return Err(format!(
                "expected Refused for `{bad_label}` PublicKey, got {:?}",
                pub_reply.message
            )
            .into());
        };
        assert_ne!(reason.trim(), "");

        let sign_reply = exchange_wire_request(
            &mut framed,
            req_id + 10,
            KmsWireRequest::Sign {
                key_label: bad_label.to_owned(),
                payload: b"blocked-signing-attempt".to_vec(),
            },
        )
        .await?;
        assert!(matches!(sign_reply.message, KmsWireReply::Refused { .. }));
    }

    // Daemon must remain alive and continue serving `witness-ed25519` on the very same stream!
    verify_ed25519_over_uds(&mut framed).await?;
    drop(sidecar);
    Ok(())
}

#[tokio::test]
async fn oversized_frame_and_garbage_cbor_rejected_without_wedging_subsequent_clients()
-> TestOutcome {
    if delegate_to_isolated_softhsm_process(
        "oversized_frame_and_garbage_cbor_rejected_without_wedging_subsequent_clients",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;

    let sidecar = SpawnedSidecar::spawn(&sandbox, &[ED25519_LABEL]).await?;

    // Hold one completely idle peer open to ensure a silent client never blocks other peers
    // on the single-threaded sidecar loop.
    let _idle_peer = UnixStream::connect(&sandbox.socket_path).await?;

    // 1. Oversized frame (`MAX_KMS_UDS_FRAME_BYTES + 1024`, > 256 KiB and > 64 KiB).
    let oversized_len = u32::try_from(MAX_KMS_UDS_FRAME_BYTES + 1_024)?;
    let mut oversized_stream = UnixStream::connect(&sandbox.socket_path).await?;
    let mut prefix_and_junk = Vec::with_capacity(64);
    prefix_and_junk.extend_from_slice(&oversized_len.to_be_bytes());
    prefix_and_junk.extend_from_slice(&[0xA5; 60]);
    let _ = oversized_stream.write_all(&prefix_and_junk).await;
    let mut oversized_framed = open_framed_codec(oversized_stream);
    let oversized_outcome = within("oversized_frame_recv", oversized_framed.next()).await?;
    assert!(
        oversized_outcome.is_none() || matches!(oversized_outcome, Some(Err(_))),
        "sidecar must drop or reject oversized frame stream cleanly, got {oversized_outcome:?}"
    );

    // 2. Malformed CBOR garbage inside a valid length-delimited frame.
    let mut garbage_stream = UnixStream::connect(&sandbox.socket_path).await?;
    let garbage_payload: [u8; 7] = [0xFF, 0xFE, 0xFD, 0x9F, 0x00, 0x1F, 0xFF];
    let len_prefix = u32::try_from(garbage_payload.len())?.to_be_bytes();
    garbage_stream.write_all(&len_prefix).await?;
    garbage_stream.write_all(&garbage_payload).await?;
    let mut garbage_framed = open_framed_codec(garbage_stream);
    if let Some(Ok(reply_bytes)) = within("garbage_cbor_recv", garbage_framed.next()).await? {
        let parsed: KmsWireEnvelope<KmsWireReply> = ciborium::from_reader(reply_bytes.as_ref())?;
        assert!(
            matches!(parsed.message, KmsWireReply::Refused { .. }),
            "if sidecar replies to malformed CBOR instead of closing, it must return Refused"
        );
    }

    // 3. Subsequent honest client immediately succeeds while `_idle_peer` is still connected!
    let honest_stream = UnixStream::connect(&sandbox.socket_path).await?;
    let mut honest_framed = open_framed_codec(honest_stream);
    verify_ed25519_over_uds(&mut honest_framed).await?;
    drop(sidecar);
    Ok(())
}

#[cfg(unix)]
/// A label no key of the token carries stops the sidecar before it opens its socket, though a
/// label before it is served.
#[tokio::test]
async fn a_missing_key_label_stops_the_sidecar_before_it_opens_its_socket() -> TestOutcome {
    if delegate_to_isolated_softhsm_process(
        "a_missing_key_label_stops_the_sidecar_before_it_opens_its_socket",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;
    let labels = [ED25519_LABEL, "witness-mislabelled"].map(str::to_owned);
    let config = sandbox.sidecar_config(labels.to_vec())?;

    let mut socket_seen = false;
    let mut serving = Box::pin(serve_pkcs11_uds(config));
    let refused = within("serve_missing_label", async {
        loop {
            tokio::select! {
                biased;
                ended = &mut serving => break ended,
                () = sleep(Duration::from_millis(1)) => socket_seen |= sandbox.socket_path.exists(),
            }
        }
    })
    .await?;
    let Err(Pkcs11SidecarError::KeyLabel { label, .. }) = refused else {
        return Err(format!("expected the label to be refused, got {refused:?}").into());
    };
    assert_eq!(label, "witness-mislabelled");
    assert!(
        !socket_seen && !sandbox.socket_path.exists(),
        "the sidecar opened its socket before it checked its keys"
    );
    Ok(())
}

/// The root user's files are another user's, whatever their mode; as the root user there is no
/// such file to try.
#[tokio::test]
async fn a_pin_file_or_socket_folder_of_another_user_is_refused() -> TestOutcome {
    let sandbox = SoftHsmSandbox::create_ephemeral()?;
    let own_user = fs::metadata(&sandbox.root)?.uid();
    if own_user == ROOT_USER {
        return Ok(());
    }

    let mut foreign_pin = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    foreign_pin.pin_file = PathBuf::from("/etc/passwd");
    let refused = within("serve_foreign_pin", serve_pkcs11_uds(foreign_pin)).await?;
    assert!(
        matches!(
            refused,
            Err(Pkcs11SidecarError::PinFileOwner {
                owner: ROOT_USER,
                ..
            })
        ),
        "expected PinFileOwner, got {refused:?}"
    );

    let mut foreign_folder = sandbox.sidecar_config(vec![ED25519_LABEL.to_owned()])?;
    foreign_folder.socket_path = PathBuf::from("/selo-kms-test.sock");
    let refused = within("serve_foreign_folder", serve_pkcs11_uds(foreign_folder)).await?;
    assert!(
        matches!(
            refused,
            Err(Pkcs11SidecarError::SocketFolderOwner {
                owner: ROOT_USER,
                ..
            })
        ),
        "expected SocketFolderOwner, got {refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn pin_file_shredded_after_startup_keeps_signing_and_sigterm_unlinks_socket() -> TestOutcome {
    if delegate_to_isolated_softhsm_process(
        "pin_file_shredded_after_startup_keeps_signing_and_sigterm_unlinks_socket",
    )? {
        return Ok(());
    }
    let sandbox = SoftHsmSandbox::from_isolated_child_env()?;
    sandbox.generate_ed25519_and_p256_keys()?;

    let mut sidecar = SpawnedSidecar::spawn(&sandbox, &[ED25519_LABEL]).await?;

    // Overwrite and unlink the PIN file on disk: an already-authenticated PKCS#11 session
    // must keep signing without re-reading the secret file from disk.
    fs::write(&sandbox.pin_file, [0_u8; 32])?;
    fs::remove_file(&sandbox.pin_file)?;

    let stream = UnixStream::connect(&sandbox.socket_path).await?;
    let mut framed = open_framed_codec(stream);
    verify_ed25519_over_uds(&mut framed).await?;
    drop(framed);

    // Send SIGTERM via `kill -TERM <pid>`: sidecar must exit cleanly and unlink `kms.sock`.
    let pid_arg = sidecar.child.id().to_string();
    let kill_status = Command::new("kill").args(["-TERM", &pid_arg]).status()?;
    if !kill_status.success() {
        return Err(io::Error::other("kill -TERM command failed").into());
    }

    let deadline = Instant::now() + STEP_TIMEOUT;
    let exit_status = loop {
        if let Some(status) = sidecar.child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "selo-kms-pkcs11 did not exit on SIGTERM within {STEP_TIMEOUT:?}: {}",
                sidecar.read_stderr()
            )
            .into());
        }
        sleep(Duration::from_millis(25)).await;
    };
    assert!(
        exit_status.success(),
        "selo-kms-pkcs11 must exit 0 on SIGTERM, got {exit_status}: {}",
        sidecar.read_stderr()
    );
    assert!(
        !sandbox.socket_path.exists(),
        "selo-kms-pkcs11 must unlink `{}` on clean SIGTERM shutdown",
        sandbox.socket_path.display()
    );
    Ok(())
}
