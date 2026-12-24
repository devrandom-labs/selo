//! CLI entry point for `selo-node` (`HLD §8.4`).

use std::process::ExitCode;

use selo_node::{
    CliAction, action_from_matches, build_cli_command, run_daemon, validate_daemon_config,
};

fn main() -> ExitCode {
    let matches = build_cli_command().get_matches();
    let action = match action_from_matches(&matches) {
        Ok(action) => action,
        Err(error) => {
            eprintln!("selo-node configuration error: {error}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::CheckConfig(config) => match validate_daemon_config(&config) {
            Ok(summary) => {
                println!(
                    "selo-node config ok aid={} roles={} trusted_roots={}",
                    summary.aid.to_qb64(),
                    summary.profile.label(),
                    summary.trusted_root_count
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("selo-node config check failed: {error}");
                ExitCode::from(2)
            }
        },
        CliAction::RunDaemon(config) => run_runtime(*config),
    }
}

fn run_runtime(config: selo_node::DaemonCliConfig) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("selo-node runtime startup failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run_daemon(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("selo-node daemon exited with error: {error}");
            ExitCode::FAILURE
        }
    }
}
