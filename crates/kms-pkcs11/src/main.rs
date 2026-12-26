//! Entry point of the `selo-kms-pkcs11` sidecar.

use std::process::ExitCode;

use selo_kms_pkcs11::{
    Pkcs11SidecarConfig, Pkcs11SidecarError, parse_cli_args, serve_pkcs11_uds, with_causes,
};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    let config = match parse_cli_args(std::env::args_os()) {
        Ok(config) => config,
        Err(Pkcs11SidecarError::CommandLine(answer)) => answer.exit(),
        Err(error) => return failed(&error),
    };
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(error.as_ref()),
    }
}

fn run(config: Pkcs11SidecarConfig) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(runtime.block_on(serve_pkcs11_uds(config))?)
}

fn failed(error: &(dyn std::error::Error + 'static)) -> ExitCode {
    eprintln!("selo-kms-pkcs11 failed: {}", with_causes(error));
    ExitCode::FAILURE
}
