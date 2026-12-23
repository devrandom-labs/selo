//! CLI entry point for `selo-node --role witness|registrar|relay|watcher|router|all`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use selo_node::{NodeStorageLayout, parse_roles};

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut role_spec: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--role" => role_spec = args.next(),
            "--data-dir" => data_dir = args.next().map(PathBuf::from),
            _ => {}
        }
    }

    let Some(spec) = role_spec else {
        eprintln!(
            "usage: selo-node --role witness|registrar|relay|watcher|router|all [--data-dir <path>]"
        );
        return ExitCode::from(2);
    };

    match parse_roles(&spec) {
        Ok(roles) => {
            if let Some(root) = data_dir {
                let layout = NodeStorageLayout::under(root);
                println!(
                    "selo-node configured roles={roles:?} events={} side_tables={}",
                    layout.events_dir().display(),
                    layout.side_tables_dir().display()
                );
            } else {
                println!("selo-node configured roles={roles:?}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("selo-node configuration error: {error}");
            ExitCode::from(2)
        }
    }
}
