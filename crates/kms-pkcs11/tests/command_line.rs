//! What the sidecar's command line parses to.

use std::error::Error;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::Command;

use clap::error::ErrorKind;
use selo_kms_pkcs11::{Pkcs11SidecarConfig, Pkcs11SidecarError, parse_cli_args};

const REQUIRED: [&str; 5] = [
    "selo-kms-pkcs11",
    "--module",
    "/lib/hsm.so",
    "--pin-file",
    "/run/secrets/pin",
];

fn refusal(extra: &[&str]) -> Option<ErrorKind> {
    match parse_cli_args(REQUIRED.iter().chain(extra)) {
        Err(Pkcs11SidecarError::CommandLine(refusal)) => Some(refusal.kind()),
        _ => None,
    }
}

#[test]
fn omitted_options_take_their_defaults() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        parse_cli_args(REQUIRED.iter().chain(&["--slot", "0"]))?,
        Pkcs11SidecarConfig {
            module_path: PathBuf::from("/lib/hsm.so"),
            slot_id: Some(0),
            token_label: None,
            pin_file: PathBuf::from("/run/secrets/pin"),
            key_labels: Vec::new(),
            socket_path: PathBuf::from("/run/selo/kms.sock"),
            max_clients: NonZeroUsize::new(32).ok_or("zero")?,
        }
    );
    Ok(())
}

#[test]
fn every_option_is_read() -> Result<(), Box<dyn Error>> {
    let extra = [
        "--token-label",
        "witness",
        "--key-label",
        "first",
        "--key-label",
        "second",
        "--socket",
        "/tmp/kms.sock",
        "--max-clients",
        "1",
    ];
    assert_eq!(
        parse_cli_args(REQUIRED.iter().chain(&extra))?,
        Pkcs11SidecarConfig {
            module_path: PathBuf::from("/lib/hsm.so"),
            slot_id: None,
            token_label: Some(String::from("witness")),
            pin_file: PathBuf::from("/run/secrets/pin"),
            key_labels: vec![String::from("first"), String::from("second")],
            socket_path: PathBuf::from("/tmp/kms.sock"),
            max_clients: NonZeroUsize::MIN,
        }
    );
    Ok(())
}

#[test]
fn token_is_named_exactly_once_and_clients_are_not_zero() {
    assert_eq!(refusal(&[]), Some(ErrorKind::MissingRequiredArgument));
    assert_eq!(
        refusal(&["--slot", "0", "--token-label", "witness"]),
        Some(ErrorKind::ArgumentConflict)
    );
    assert_eq!(
        refusal(&["--slot", "0", "--max-clients", "0"]),
        Some(ErrorKind::ValueValidation)
    );
}

#[test]
fn help_and_version_are_answered_without_the_required_options() {
    let asked = |flag: &str| match parse_cli_args(["selo-kms-pkcs11", flag]) {
        Err(Pkcs11SidecarError::CommandLine(answer)) => Some(answer.to_string()),
        _ => None,
    };
    assert_eq!(
        asked("--version").as_deref(),
        Some("selo-kms-pkcs11 0.1.0\n")
    );
    assert!(asked("--help").is_some_and(|help| help.starts_with("PKCS#11 signing sidecar")));
}

#[test]
fn runtime_startup_failure_exits_nonzero_with_formatted_cause() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_selo-kms-pkcs11"))
        .args([
            "--module",
            "/nonexistent-selo-pkcs11.so",
            "--slot",
            "0",
            "--pin-file",
            "/nonexistent-selo-pkcs11.pin",
            "--socket",
            "/nonexistent-dir/kms.sock",
        ])
        .output()?;
    assert!(
        !output.status.success(),
        "missing PIN/module must exit with failure status"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("selo-kms-pkcs11 failed:"),
        "stderr must report failure prefix, got: {stderr}"
    );
    Ok(())
}
