//! Stateless `selo-push` CLI entrypoint.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") || args.is_empty() {
        println!(
            "selo-push — stateless pure-Bombay mobile wake worker\n\
             \n\
             Subscribes to `selo/relay/wake` over mTLS Zenoh, enforces per-device WakeClass\n\
             pacing (<= 2 BackgroundSync/hr; immediate UserActionRequired), and dispatches\n\
             inline E2EE push teasers through a configured PushTransport provider."
        );
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "selo-push: direct CLI flags ({}) require a deployment mesh configuration; \
         embed `selo_push::start_push_worker` with your APNs/FCM `PushTransport`.",
        args.join(" ")
    );
    ExitCode::FAILURE
}
