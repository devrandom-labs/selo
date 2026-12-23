//! Stateless `selo-gateway` CLI entrypoint.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") || args.is_empty() {
        println!(
            "selo-gateway — stateless HTTP+CESR, OOBI, Blindable TEL, and OAuth 2.1 / DPoP edge\n\
             \n\
             Runs strictly on outbound-only Bombay `Network::client` via `serve_client_ingress`\n\
             with zero exposed mesh actors and zero local database."
        );
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "selo-gateway: direct CLI flags ({}) require a deployment mesh configuration; \
         embed `selo_gateway::serve_gateway` with a `NetworkLayout::Client` identity.",
        args.join(" ")
    );
    ExitCode::FAILURE
}
