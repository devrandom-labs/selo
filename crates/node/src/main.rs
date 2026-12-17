//! CLI entry point for `selo-node --role witness|registrar|relay|watcher|router|all`.

use selo_node::parse_roles;
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut role_spec: Option<String> = None;
    while let Some(arg) = args.next() {
        if arg == "--role" {
            role_spec = args.next();
        }
    }

    let Some(spec) = role_spec else {
        eprintln!("usage: selo-node --role witness|registrar|relay|watcher|router|all");
        return ExitCode::from(2);
    };

    match parse_roles(&spec) {
        Ok(roles) => {
            println!("selo-node V0.1a scaffold configured with roles: {roles:?}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("selo-node configuration error: {error}");
            ExitCode::from(2)
        }
    }
}
