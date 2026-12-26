//! Wave `S4-B2` Red-Team verification for `selo-node` CLI extensions (`--store postgres://...`,
//! `--migrate-on-start` / `--migrate-only`, `--signer {software,seed-file://...,uds-kms://...,gcp-kms://...}`,
//! `--expected-witness-aid`, `<transport>=<witness>` `WitnessBindings`, `--gateway-aids`,
//! `--open-timeout-ms`, `--otlp-endpoint`) and pure-`ring` outbound OTLP/HTTP protobuf trace
//! and metric export ([`selo_node::init_otlp_telemetry`]).

#[allow(dead_code, reason = "reuses the shared loopback TLS and key fixtures")]
mod mesh_support;

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use keri_events::BasicPrefix;
use mesh_support::tls::{LoopbackTls, free_port};
use mesh_support::{HUB_SEED, infra_aid};
use opentelemetry::trace::{Span, Tracer};
use opentelemetry::{KeyValue, global};
use rustix::process::{Pid, Signal, kill_process};
use selo_bombay::{
    SeloIdentityError, WitnessBindingError, bootstrap_infra_node_aid, bootstrap_witness_infra_aid,
};
use selo_core::{
    InceptionConfig, InfraNodeAid, KeyAlgorithm, KeyTransferability, SecretSeed, Signer,
    SoftwareCustody, SoftwareKeyPair, incept,
};
use selo_node::{
    CliAction, CliError, DaemonCliConfig, MigrationMode, OtlpTelemetryConfig, OtlpTelemetryError,
    SignerSource, StoreTarget, WitnessSignerTarget, init_otlp_telemetry, parse_cli_from,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

type TestOutcome = Result<(), Box<dyn Error>>;

const DAEMON_TIMEOUT: Duration = Duration::from_secs(90);
const DAEMON_POLL: Duration = Duration::from_millis(50);

const BASE_WITNESS_ARGS: [&str; 14] = [
    "selo-node",
    "--role",
    "witness",
    "--connect",
    "127.0.0.1:7447",
    "--tls-cert",
    "/etc/tls/cert.pem",
    "--tls-key",
    "/etc/tls/key.pem",
    "--tls-ca",
    "/etc/tls/ca.pem",
    "--trusted-roots-file",
    "/etc/selo/roots.txt",
    "--check-config",
];

fn non_transferable_key(
    algorithm: KeyAlgorithm,
    seed_byte: u8,
) -> Result<SoftwareKeyPair, Box<dyn Error>> {
    let mut seed = [seed_byte; 32];
    Ok(SoftwareKeyPair::from_seed_with_transferability(
        algorithm,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed)?,
    )?)
}

fn mesh_infra_aid(algorithm: KeyAlgorithm, seed_byte: u8) -> Result<InfraNodeAid, Box<dyn Error>> {
    let pair = non_transferable_key(algorithm, seed_byte)?;
    Ok(bootstrap_infra_node_aid(&pair)?)
}

fn witness_infra_aid(
    algorithm: KeyAlgorithm,
    seed_byte: u8,
) -> Result<InfraNodeAid, Box<dyn Error>> {
    let pair = non_transferable_key(algorithm, seed_byte)?;
    let verkey = pair.current_verifying_key()?;
    Ok(bootstrap_witness_infra_aid(&verkey)?)
}

/// Non-transferable `MlDsa87N` basic prefix: syntactically a non-transferable [`InfraNodeAid`],
/// yet NOT an admitted witness receipt key (`Ed25519N | ECDSA256r1N | MlDsa65N`).
fn non_witness_basic_mldsa87n_aid(seed_byte: u8) -> Result<InfraNodeAid, Box<dyn Error>> {
    let pair = non_transferable_key(KeyAlgorithm::MlDsa87, seed_byte)?;
    let verkey = pair.current_verifying_key()?;
    let prefix = BasicPrefix::from_matter(verkey.as_matter().clone().into_static());
    Ok(InfraNodeAid::new(prefix)?)
}

fn transferable_controller_qb64(seed_byte: u8) -> Result<String, Box<dyn Error>> {
    let mut seed = [seed_byte; 32];
    let custody =
        SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
    let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
    Ok(incepted.aid.to_qb64())
}

fn parse_checked(extra: &[&str]) -> Result<DaemonCliConfig, CliError> {
    let action = parse_cli_from(
        BASE_WITNESS_ARGS
            .iter()
            .copied()
            .chain(extra.iter().copied()),
    )?;
    match action {
        CliAction::CheckConfig(cfg) | CliAction::RunDaemon(cfg) => Ok(*cfg),
    }
}

fn assert_genuine_cli_rejection(extra: &[&str], context: &str) -> Result<CliError, Box<dyn Error>> {
    match parse_checked(extra) {
        Ok(cfg) => Err(format!("expected CLI rejection for {context}, got Ok({cfg:?})").into()),
        Err(CliError::UnservedOption { option }) => Err(format!(
            "CLI rejection for {context} hit Stage-1 UnservedOption({option}) stub instead of domain validation"
        )
        .into()),
        Err(err) => Ok(err),
    }
}

#[test]
fn cli_parses_software_uds_kms_and_gcp_kms_witness_signers() -> TestOutcome {
    // 1. `--signer software` shares `--signer-seed-file` for both mesh transport and witness receipts.
    let software_cfg = parse_checked(&[
        "--signer",
        "software",
        "--signer-seed-file",
        "/run/secrets/node-seed",
    ])?;
    assert_eq!(
        software_cfg.signer,
        SignerSource::SeedFile(PathBuf::from("/run/secrets/node-seed"))
    );
    assert_eq!(
        software_cfg.witness_signer,
        WitnessSignerTarget::Software {
            seed_file: PathBuf::from("/run/secrets/node-seed"),
        }
    );

    // 2. Separate `--signer seed-file://...` overrides the witness receipt key while keeping
    //    `--signer-seed-file` for the node's Bombay mesh transport identity.
    let split_seed_cfg = parse_checked(&[
        "--signer-seed-file",
        "/run/secrets/transport-seed",
        "--signer",
        "seed-file:///run/secrets/witness-seed",
    ])?;
    assert_eq!(
        split_seed_cfg.signer,
        SignerSource::SeedFile(PathBuf::from("/run/secrets/transport-seed"))
    );
    assert_eq!(
        split_seed_cfg.witness_signer,
        WitnessSignerTarget::Software {
            seed_file: PathBuf::from("/run/secrets/witness-seed"),
        }
    );

    // 3. `--signer uds-kms:///run/selo/kms.sock?key_label=wit-pq` with post-quantum `MlDsa65N`
    //    `--expected-witness-aid` and explicit `--kms-request-timeout-ms`.
    let mldsa_witness = witness_infra_aid(KeyAlgorithm::MlDsa65, 0x31)?;
    let mldsa_qb64 = mldsa_witness.to_qb64();
    let uds_cfg = parse_checked(&[
        "--signer-seed-file",
        "/run/secrets/transport-seed",
        "--signer",
        "uds-kms:///run/selo/kms.sock?key_label=wit-pq",
        "--expected-witness-aid",
        &mldsa_qb64,
        "--kms-request-timeout-ms",
        "2500",
    ])?;
    assert_eq!(
        uds_cfg.signer,
        SignerSource::SeedFile(PathBuf::from("/run/secrets/transport-seed"))
    );
    assert_eq!(
        uds_cfg.witness_signer,
        WitnessSignerTarget::UdsKms {
            socket_path: PathBuf::from("/run/selo/kms.sock"),
            key_label: "wit-pq".to_owned(),
            expected_witness_aid: mldsa_witness,
            request_timeout: Duration::from_millis(2_500),
        }
    );

    // 4. `--signer gcp-kms://projects/.../cryptoKeyVersions/1` with FIPS 140-3 HSM `ECDSA256r1N`
    //    `--expected-witness-aid` and optional `?endpoint=` override.
    let p256_witness = witness_infra_aid(KeyAlgorithm::Secp256r1, 0x32)?;
    let p256_qb64 = p256_witness.to_qb64();
    let gcp_cfg = parse_checked(&[
        "--signer-seed-file",
        "/run/secrets/transport-seed",
        "--signer",
        "gcp-kms://projects/selo-prod/locations/us-central1/keyRings/wit/cryptoKeys/w1/cryptoKeyVersions/1?endpoint=https://127.0.0.1:8443",
        "--expected-witness-aid",
        &p256_qb64,
        "--kms-request-timeout-ms",
        "4000",
    ])?;
    assert_eq!(
        gcp_cfg.witness_signer,
        WitnessSignerTarget::GcpKms {
            key_version_name:
                "projects/selo-prod/locations/us-central1/keyRings/wit/cryptoKeys/w1/cryptoKeyVersions/1"
                    .to_owned(),
            expected_witness_aid: p256_witness,
            endpoint_override: Some("https://127.0.0.1:8443".to_owned()),
            request_timeout: Duration::from_millis(4_000),
        }
    );
    Ok(())
}

#[test]
fn cli_rejects_malformed_kms_signers_missing_expected_aid_and_non_witness_aids() -> TestOutcome {
    let valid_ed25519 = witness_infra_aid(KeyAlgorithm::Ed25519, 0x41)?.to_qb64();
    let non_basic_controller = transferable_controller_qb64(0x42)?;
    let non_witness_basic = non_witness_basic_mldsa87n_aid(0x43)?.to_qb64();

    // Missing `--expected-witness-aid` on `uds-kms://` and `gcp-kms://` must fail closed.
    let _ = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--signer",
            "uds-kms:///run/selo/kms.sock?key_label=wit-1",
        ],
        "uds-kms without --expected-witness-aid",
    )?;
    let _ = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--signer",
            "gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
        ],
        "gcp-kms without --expected-witness-aid",
    )?;

    // Missing `--signer-seed-file` when `--signer` is KMS (node still requires a local mesh transport key).
    let _ = assert_genuine_cli_rejection(
        &[
            "--signer",
            "uds-kms:///run/selo/kms.sock?key_label=wit-1",
            "--expected-witness-aid",
            &valid_ed25519,
        ],
        "uds-kms without --signer-seed-file",
    )?;

    // Non-basic transferable AID, non-witness `MlDsa87N` basic AID, and garbage text in `--expected-witness-aid`.
    for (label, bad_aid) in [
        ("transferable controller AID", non_basic_controller.as_str()),
        ("non-witness MlDsa87N basic AID", non_witness_basic.as_str()),
        ("malformed AID text", "not-a-valid-aid"),
    ] {
        let _ = assert_genuine_cli_rejection(
            &[
                "--signer-seed-file",
                "/tmp/seed",
                "--signer",
                "uds-kms:///run/selo/kms.sock?key_label=wit-1",
                "--expected-witness-aid",
                bad_aid,
            ],
            label,
        )?;
    }

    // Malformed `uds-kms://` and `gcp-kms://` URIs must fail closed.
    for (label, bad_uri) in [
        ("uds-kms missing key_label", "uds-kms:///run/selo/kms.sock"),
        (
            "uds-kms empty key_label",
            "uds-kms:///run/selo/kms.sock?key_label=",
        ),
        ("uds-kms empty socket path", "uds-kms://?key_label=wit-1"),
        ("gcp-kms empty resource", "gcp-kms://"),
        (
            "gcp-kms missing cryptoKeyVersions segment",
            "gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k",
        ),
    ] {
        let _ = assert_genuine_cli_rejection(
            &[
                "--signer-seed-file",
                "/tmp/seed",
                "--signer",
                bad_uri,
                "--expected-witness-aid",
                &valid_ed25519,
            ],
            label,
        )?;
    }

    // Unknown signer scheme must NEVER be ignored even when `--signer-seed-file` is present,
    // and must redact embedded secret tokens!
    let unknown_err = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--signer",
            "vault-kms://hsm.internal/wit?token=super_secret_token",
        ],
        "unknown vault-kms:// signer scheme alongside --signer-seed-file",
    )?;
    let rendered = unknown_err.to_string();
    assert!(
        !rendered.contains("super_secret_token"),
        "signer error must redact URI credentials/query tokens: {rendered}"
    );
    Ok(())
}

#[test]
fn cli_parses_witness_transport_bindings_and_rejects_duplicates_or_malformed_specs() -> TestOutcome
{
    let transport_1 = mesh_infra_aid(KeyAlgorithm::Ed25519, 0x51)?;
    let witness_pq_1 = witness_infra_aid(KeyAlgorithm::MlDsa65, 0x52)?;
    let transport_2 = mesh_infra_aid(KeyAlgorithm::Secp256r1, 0x53)?;
    let witness_2 = witness_infra_aid(KeyAlgorithm::Ed25519, 0x54)?;
    let bare_witness_3 = mesh_infra_aid(KeyAlgorithm::Ed25519, 0x55)?;

    let binding_1 = format!("{}={}", transport_1.to_qb64(), witness_pq_1.to_qb64());
    let binding_2 = format!("{}={}", transport_2.to_qb64(), witness_2.to_qb64());
    let bare_3 = bare_witness_3.to_qb64();

    let cfg = parse_checked(&[
        "--signer-seed-file",
        "/tmp/seed",
        "--witnesses",
        &binding_1,
        "--witnesses",
        &format!("{binding_2},{bare_3}"),
    ])?;
    assert_eq!(cfg.witnesses.len(), 3);
    assert_eq!(
        cfg.witnesses.witness_for_transport(&transport_1),
        Some(&witness_pq_1)
    );
    assert_eq!(
        cfg.witnesses.transport_for_witness(&witness_pq_1),
        Some(&transport_1)
    );
    assert_eq!(
        cfg.witnesses.witness_for_transport(&transport_2),
        Some(&witness_2)
    );
    assert_eq!(
        cfg.witnesses.witness_for_transport(&bare_witness_3),
        Some(&bare_witness_3)
    );

    // Duplicate transport node -> ConflictingWitnessPeers(DuplicateTransport).
    let dup_transport_second = format!("{}={}", transport_1.to_qb64(), witness_2.to_qb64());
    let dup_transport_err = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--witnesses",
            &binding_1,
            "--witnesses",
            &dup_transport_second,
        ],
        "duplicate transport in --witnesses",
    )?;
    assert!(matches!(
        dup_transport_err,
        CliError::ConflictingWitnessPeers(WitnessBindingError::DuplicateTransport { .. })
    ));

    // Duplicate witness across two distinct transports -> ConflictingWitnessPeers(DuplicateWitness).
    let dup_witness_second = format!("{}={}", transport_2.to_qb64(), witness_pq_1.to_qb64());
    let dup_witness_err = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--witnesses",
            &binding_1,
            "--witnesses",
            &dup_witness_second,
        ],
        "duplicate witness in --witnesses",
    )?;
    assert!(matches!(
        dup_witness_err,
        CliError::ConflictingWitnessPeers(WitnessBindingError::DuplicateWitness { .. })
    ));

    // Malformed `<transport>=<witness>` specs, `MlDsa65N` transport (> 256B Bombay `NodeAid`),
    // transferable AID, and non-witness `MlDsa87N` witness AID must all fail closed!
    let controller_aid = transferable_controller_qb64(0x56)?;
    let non_witness_mldsa87 = non_witness_basic_mldsa87n_aid(0x57)?.to_qb64();
    let pq_as_transport = format!("{}={}", witness_pq_1.to_qb64(), witness_2.to_qb64());
    let transferable_witness = format!("{}={controller_aid}", transport_1.to_qb64());
    let non_witness_rhs = format!("{}={non_witness_mldsa87}", transport_1.to_qb64());
    let trailing_eq = format!("{}=", transport_1.to_qb64());
    let leading_eq = format!("={}", witness_2.to_qb64());
    let double_eq = format!("{}={}=extra", transport_1.to_qb64(), witness_2.to_qb64());

    for (label, bad_spec) in [
        (
            "MlDsa65N transport exceeds 256B NodeAid",
            pq_as_transport.as_str(),
        ),
        (
            "transferable controller on witness side",
            transferable_witness.as_str(),
        ),
        (
            "non-witness MlDsa87N on witness side",
            non_witness_rhs.as_str(),
        ),
        ("trailing equals", trailing_eq.as_str()),
        ("leading equals", leading_eq.as_str()),
        ("double equals", double_eq.as_str()),
    ] {
        let err = assert_genuine_cli_rejection(
            &["--signer-seed-file", "/tmp/seed", "--witnesses", bad_spec],
            label,
        )?;
        assert!(
            matches!(err, CliError::InvalidWitnessPeer { .. }),
            "expected InvalidWitnessPeer for {label}, got {err:?}"
        );
    }
    Ok(())
}

/// The refusal of a witness for the kind of its key keeps the reason it was refused for.
#[test]
fn cli_keeps_why_a_key_names_no_witness() -> TestOutcome {
    let transport = mesh_infra_aid(KeyAlgorithm::Ed25519, 0x58)?.to_qb64();
    let no_witness = non_witness_basic_mldsa87n_aid(0x59)?.to_qb64();
    let entry = format!("{transport}={no_witness}");
    let kms_signer = [
        "--signer",
        "uds-kms:///run/selo/kms.sock?key_label=wit-1",
        "--expected-witness-aid",
        &no_witness,
    ];
    for (option, named) in [
        ("--witnesses", ["--witnesses", &entry].as_slice()),
        ("--expected-witness-aid", kms_signer.as_slice()),
    ] {
        let options = [["--signer-seed-file", "/tmp/seed"].as_slice(), named].concat();
        let refused = assert_genuine_cli_rejection(&options, option)?;
        let cause = refused.source().and_then(Error::source);
        let kept = cause.and_then(|cause| cause.downcast_ref::<Box<SeloIdentityError>>());
        assert!(
            matches!(
                kept.map(AsRef::as_ref),
                Some(SeloIdentityError::UnsupportedInfraKey)
            ),
            "{option} dropped the key's refusal from {refused:?}"
        );
    }
    Ok(())
}

#[test]
fn cli_parses_gateway_aids_open_timeout_otlp_endpoint_and_migration_modes() -> TestOutcome {
    let gw_1 = mesh_infra_aid(KeyAlgorithm::Ed25519, 0x61)?;
    let gw_2 = mesh_infra_aid(KeyAlgorithm::Secp256r1, 0x62)?;
    let gateways_arg = format!("{},{}", gw_1.to_qb64(), gw_2.to_qb64());

    let pg_serve = parse_checked(&[
        "--signer-seed-file",
        "/tmp/seed",
        "--store",
        "postgres://selo:secret@10.0.1.5:5432/selo_w1",
        "--migrate-on-start",
        "--gateway-aids",
        &gateways_arg,
        "--open-timeout-ms",
        "3500",
        "--otlp-endpoint",
        "https://otel.selo.internal:4318",
    ])?;
    assert!(matches!(pg_serve.store, StoreTarget::Postgres { .. }));
    assert_eq!(pg_serve.migration, MigrationMode::MigrateThenServe);
    assert_eq!(pg_serve.gateway_aids, BTreeSet::from([gw_1, gw_2]));
    assert_eq!(pg_serve.open_timeout, Duration::from_millis(3_500));
    assert_eq!(
        pg_serve.otlp_endpoint.as_deref(),
        Some("https://otel.selo.internal:4318")
    );

    let pg_exit = parse_checked(&[
        "--signer-seed-file",
        "/tmp/seed",
        "--store",
        "postgresql://selo:secret@10.0.1.5:5432/selo_w1",
        "--migrate-only",
    ])?;
    assert_eq!(pg_exit.migration, MigrationMode::MigrateThenExit);

    let pg_default = parse_checked(&[
        "--signer-seed-file",
        "/tmp/seed",
        "--store",
        "postgres://selo:secret@10.0.1.5:5432/selo_w1",
    ])?;
    assert_eq!(pg_default.migration, MigrationMode::ValidateOnly);
    Ok(())
}

#[test]
fn cli_rejects_invalid_gateway_aids_open_timeout_otlp_endpoint_and_migration_conflicts()
-> TestOutcome {
    // Conflicting migration flags (`--migrate-on-start` + `--migrate-only`) fail closed.
    let conflict_err = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--store",
            "postgres://selo:secret@10.0.1.5:5432/selo_w1",
            "--migrate-on-start",
            "--migrate-only",
        ],
        "conflicting --migrate-on-start and --migrate-only",
    )?;
    assert!(matches!(conflict_err, CliError::Clap(_)));

    // PostgreSQL migration flags against a local Fjall store must fail closed.
    let _ = assert_genuine_cli_rejection(
        &[
            "--signer-seed-file",
            "/tmp/seed",
            "--store",
            "fjall:///var/lib/selo",
            "--migrate-on-start",
        ],
        "--migrate-on-start with Fjall store",
    )?;

    // Out-of-range `--open-timeout-ms` (`< 100` or `> 600_000`) fails closed.
    for out_of_range in ["99", "600001"] {
        let err = assert_genuine_cli_rejection(
            &[
                "--signer-seed-file",
                "/tmp/seed",
                "--open-timeout-ms",
                out_of_range,
            ],
            "out-of-range --open-timeout-ms",
        )?;
        assert!(matches!(err, CliError::Clap(_)));
    }

    // Invalid `--gateway-aids` (transferable controller AID, >256B `MlDsa65N` non-mesh AID, or garbage).
    let controller_aid = transferable_controller_qb64(0x63)?;
    let mldsa_non_mesh = witness_infra_aid(KeyAlgorithm::MlDsa65, 0x64)?.to_qb64();
    for (label, bad_gw) in [
        (
            "transferable controller in --gateway-aids",
            controller_aid.as_str(),
        ),
        (
            "MlDsa65N non-mesh NodeAid in --gateway-aids",
            mldsa_non_mesh.as_str(),
        ),
        ("malformed --gateway-aids", "bad-gateway-aid"),
    ] {
        let _ = assert_genuine_cli_rejection(
            &["--signer-seed-file", "/tmp/seed", "--gateway-aids", bad_gw],
            label,
        )?;
    }

    // Invalid `--otlp-endpoint` schemes / empty strings fail closed.
    for bad_otlp in [
        "",
        "ftp://127.0.0.1:4318",
        "grpc://127.0.0.1:4317",
        "not-a-url",
    ] {
        let _ = assert_genuine_cli_rejection(
            &[
                "--signer-seed-file",
                "/tmp/seed",
                "--otlp-endpoint",
                bad_otlp,
            ],
            "invalid --otlp-endpoint",
        )?;
    }
    Ok(())
}

#[test]
fn init_otlp_telemetry_rejects_empty_or_non_http_collector_endpoints() -> TestOutcome {
    for bad_endpoint in [
        "",
        "not a url",
        "ftp://collector.selo.internal:4318",
        "grpc://collector.selo.internal:4317",
        "ws://127.0.0.1:4318",
        "http://",
        "https://",
    ] {
        let cfg = OtlpTelemetryConfig {
            endpoint: bad_endpoint.to_owned(),
            service_name: "selo-node-test".to_owned(),
            export_interval: Duration::from_secs(30),
            export_timeout: Duration::from_secs(2),
        };
        match init_otlp_telemetry(&cfg) {
            Ok(_guard) => {
                return Err(
                    format!("expected init_otlp_telemetry to reject `{bad_endpoint}`").into(),
                );
            }
            Err(OtlpTelemetryError::Unserved) => {
                return Err(format!(
                    "init_otlp_telemetry(`{bad_endpoint}`) hit Stage-1 Unserved stub instead of URL validation"
                )
                .into());
            }
            Err(_validated_err) => {}
        }
    }
    Ok(())
}

#[derive(Debug)]
struct CapturedOtlpPost {
    path: String,
    content_type: String,
    body: Vec<u8>,
}

async fn read_one_http_post(mut stream: TcpStream) -> Result<CapturedOtlpPost, String> {
    let mut buf = Vec::with_capacity(4_096);
    let header_end = loop {
        let mut chunk = [0_u8; 2_048];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|err| err.to_string())?;
        if read == 0 {
            return Err("collector socket closed before HTTP header terminator".to_owned());
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 65_536 {
            return Err("HTTP header exceeded 64 KiB".to_owned());
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|err| err.to_string())?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing HTTP request line".to_owned())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_owned())?;
    let path = parts
        .next()
        .ok_or_else(|| "missing HTTP path".to_owned())?
        .to_owned();
    if method != "POST" {
        return Err(format!("expected POST request, got `{method}`"));
    }

    let mut content_length: usize = 0;
    let mut content_type = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse()
                    .map_err(|err: std::num::ParseIntError| err.to_string())?;
            } else if name.trim().eq_ignore_ascii_case("content-type") {
                content_type = value.trim().to_ascii_lowercase();
            }
        }
    }

    let body_offset = header_end + 4;
    let total_needed = body_offset
        .checked_add(content_length)
        .ok_or_else(|| "HTTP body length overflow".to_owned())?;
    while buf.len() < total_needed {
        let mut chunk = [0_u8; 4_096];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|err| err.to_string())?;
        if read == 0 {
            return Err("collector socket closed mid-body".to_owned());
        }
        buf.extend_from_slice(&chunk[..read]);
    }
    let body = buf[body_offset..total_needed].to_vec();

    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|err| err.to_string())?;
    stream.shutdown().await.map_err(|err| err.to_string())?;

    Ok(CapturedOtlpPost {
        path,
        content_type,
        body,
    })
}

/// An OTLP collector on the loopback interface that keeps what is posted to it.
struct Collector {
    endpoint: String,
    posts: mpsc::Receiver<CapturedOtlpPost>,
    accepting: JoinHandle<()>,
}

impl Collector {
    async fn listen() -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/", listener.local_addr()?);
        let (sender, posts) = mpsc::channel::<CapturedOtlpPost>(64);
        let accepting = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                if let Ok(captured) = read_one_http_post(stream).await
                    && sender.send(captured).await.is_err()
                {
                    break;
                }
            }
        });
        Ok(Self {
            endpoint,
            posts,
            accepting,
        })
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|win| win == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn init_otlp_telemetry_exports_protobuf_traces_and_metrics_on_guard_shutdown() -> TestOutcome
{
    let mut collector = Collector::listen().await?;
    let cfg = OtlpTelemetryConfig {
        endpoint: collector.endpoint.clone(),
        service_name: "selo-node-otlp-redteam".to_owned(),
        export_interval: Duration::from_secs(60),
        export_timeout: Duration::from_secs(5),
    };
    let guard = init_otlp_telemetry(&cfg)?;
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "init_otlp_telemetry must install the pure-ring rustls CryptoProvider"
    );

    let tracer = global::tracer("selo.witness");
    let mut span = tracer.start("witness.receipt_commit");
    span.set_attribute(KeyValue::new("selo.sn", 7_i64));
    span.end();

    let meter = global::meter("selo.witness");
    let counter = meter.u64_counter("selo.witness.receipts_issued").build();
    counter.add(3, &[KeyValue::new("role", "witness")]);

    tokio::task::spawn_blocking(move || guard.shutdown()).await??;

    let mut saw_traces = false;
    let mut saw_metrics = false;
    while !(saw_traces && saw_metrics) {
        let captured = timeout(Duration::from_secs(5), collector.posts.recv())
            .await?
            .ok_or("collector channel closed before receiving both traces and metrics")?;
        assert!(
            captured.content_type.starts_with("application/x-protobuf"),
            "expected application/x-protobuf content-type on {}, got `{}`",
            captured.path,
            captured.content_type
        );
        assert!(
            !captured.body.is_empty(),
            "expected non-empty OTLP protobuf payload on {}",
            captured.path
        );
        assert!(
            contains_subslice(&captured.body, b"selo-node-otlp-redteam"),
            "OTLP protobuf payload on {} must carry configured service.name",
            captured.path
        );
        match captured.path.as_str() {
            "/v1/traces" => {
                assert!(
                    contains_subslice(&captured.body, b"witness.receipt_commit"),
                    "OTLP /v1/traces protobuf payload must include emitted span name"
                );
                saw_traces = true;
            }
            "/v1/metrics" => {
                assert!(
                    contains_subslice(&captured.body, b"selo.witness.receipts_issued"),
                    "OTLP /v1/metrics protobuf payload must include emitted counter name"
                );
                saw_metrics = true;
            }
            other => {
                return Err(format!("unexpected OTLP collector request path `{other}`").into());
            }
        }
    }

    Ok(())
}

/// The files a `selo-node --role witness` process reads.
struct WitnessDaemon {
    folder: TempDir,
    endpoint: String,
}

impl WitnessDaemon {
    fn ready_file(&self) -> PathBuf {
        self.folder.path().join("ready.json")
    }

    fn spawn(&self) -> Result<Child, Box<dyn Error>> {
        let folder = self.folder.path();
        let (ca_path, cert_path, key_path) = LoopbackTls::issue(0x5C)?.write_pem_files(folder)?;
        let seed_path = folder.join("witness.seed");
        fs::write(&seed_path, [HUB_SEED; 32])?;
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600))?;
        let roots_path = folder.join("trusted-roots.txt");
        fs::write(&roots_path, infra_aid(HUB_SEED)?.to_qb64())?;
        Ok(Command::new(env!("CARGO_BIN_EXE_selo-node"))
            .args(["--role", "witness", "--network", "peer", "--listen"])
            .arg(format!("127.0.0.1:{}", free_port()?))
            .arg("--store")
            .arg(folder.join("store"))
            .arg("--signer-seed-file")
            .arg(seed_path)
            .arg("--tls-cert")
            .arg(cert_path)
            .arg("--tls-key")
            .arg(key_path)
            .arg("--tls-ca")
            .arg(ca_path)
            .arg("--trusted-roots-file")
            .arg(roots_path)
            .args(["--deployment", "selo-otlp", "--tenant", "selo-tenant"])
            .arg("--ready-file")
            .arg(self.ready_file())
            .arg("--otlp-endpoint")
            .arg(&self.endpoint)
            .stdout(Stdio::null())
            .stderr(File::create(folder.join("stderr.log"))?)
            .spawn()?)
    }

    /// Run the witness until it reports ready, stop it with `SIGTERM`, and return how it exited
    /// and what it logged.
    async fn serve_once(&self) -> Result<(ExitStatus, String), Box<dyn Error>> {
        let mut running = self.spawn()?;
        let ready = self.ready_file();
        let waited = timeout(DAEMON_TIMEOUT, async {
            while !ready.exists() && running.try_wait()?.is_none() {
                sleep(DAEMON_POLL).await;
            }
            let pid = Pid::from_raw(i32::try_from(running.id())?).ok_or("child has no pid")?;
            if running.try_wait()?.is_none() {
                kill_process(pid, Signal::TERM)?;
            }
            loop {
                if let Some(status) = running.try_wait()? {
                    return Ok::<_, Box<dyn Error>>(status);
                }
                sleep(DAEMON_POLL).await;
            }
        })
        .await;
        if waited.is_err() {
            running.kill()?;
            let _status = running.wait()?;
        }
        let log = fs::read_to_string(self.folder.path().join("stderr.log"))?;
        Ok((waited??, log))
    }
}

/// What a node reports of itself reaches the collector: that it began and stopped serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witness_daemon_exports_its_readiness_transitions_to_the_collector() -> TestOutcome {
    let mut collector = Collector::listen().await?;
    let daemon = WitnessDaemon {
        folder: TempDir::new()?,
        endpoint: collector.endpoint.clone(),
    };
    let (status, log) = daemon.serve_once().await?;
    assert!(status.success(), "selo-node exited {status}: {log}");

    let mut spans = Vec::new();
    let mut metrics = Vec::new();
    while let Ok(posted) = collector.posts.try_recv() {
        match posted.path.as_str() {
            "/v1/traces" => spans.extend(posted.body),
            "/v1/metrics" => metrics.extend(posted.body),
            other => return Err(format!("unexpected OTLP request path `{other}`").into()),
        }
    }
    for reported in [
        "selo-node",
        "selo.node.readiness.transition",
        "announced",
        "retired",
    ] {
        assert!(
            contains_subslice(&spans, reported.as_bytes()),
            "the exported spans do not name `{reported}`"
        );
    }
    for reported in ["selo-node", "selo.node.readiness.transitions"] {
        assert!(
            contains_subslice(&metrics, reported.as_bytes()),
            "the exported metrics do not name `{reported}`"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn init_otlp_telemetry_builds_pure_ring_https_exporter_without_aws_lc() -> TestOutcome {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);

    let https_cfg = OtlpTelemetryConfig {
        endpoint: format!("https://localhost:{port}"),
        service_name: "selo-node-https-probe".to_owned(),
        export_interval: Duration::from_secs(60),
        export_timeout: Duration::from_millis(500),
    };
    let guard = init_otlp_telemetry(&https_cfg)?;
    assert!(rustls::crypto::CryptoProvider::get_default().is_some());

    let tracer = global::tracer("selo.https");
    let mut span = tracer.start("https.probe");
    span.end();

    let _shutdown_outcome = tokio::task::spawn_blocking(move || guard.shutdown()).await?;
    Ok(())
}
