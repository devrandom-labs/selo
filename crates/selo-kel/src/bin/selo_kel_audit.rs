//! Export the first rejected KEL fact from a disposable Fjall store copy.

use std::env;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use futures::executor::block_on;
use mnesis_fjall::FjallStore;
use selo_kel::{KelReplayAudit, audit_kel};
use selo_naming::Aid;

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os();
    let _program = args.next();
    let (Some(store_arg), Some(aid_arg), Some(output_arg), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Err("usage: selo_kel_audit STORE_COPY AID NEW_OUTPUT_DIRECTORY".into());
    };
    let store_path = fs::canonicalize(store_arg)?;
    if !store_path.is_dir() {
        return Err("STORE_COPY must be an existing Fjall directory".into());
    }
    if !store_path.join("version").is_file() || !store_path.join("keyspaces").is_dir() {
        return Err("STORE_COPY is missing Fjall database files".into());
    }
    let aid = Aid::new(aid_arg.into_string().map_err(|_| "AID must be UTF-8")?)?;
    let output_path = PathBuf::from(output_arg);
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if parent.starts_with(&store_path) {
        return Err("output directory must be outside STORE_COPY".into());
    }

    // Fjall may update its own files on open. The caller supplies a stopped,
    // disposable copy; this command never opens the source production store.
    let store = FjallStore::builder(&store_path).open()?;
    let result = block_on(audit_kel(&store, aid.clone()))?;
    let rejected = match result {
        KelReplayAudit::Accepted(root) if root.version().is_some() => {
            println!("accepted: {aid}");
            return Ok(());
        }
        KelReplayAudit::Accepted(_) => return Err("no accepted KEL facts for AID".into()),
        KelReplayAudit::Quarantined(rejected) => rejected,
    };

    fs::create_dir(&output_path)?;
    let row = &rejected.row;
    write_new(&output_path.join("payload.bin"), row.payload())?;
    write_new(
        &output_path.join("event-type.txt"),
        row.event_type().as_bytes(),
    )?;
    if let Some(metadata) = row.metadata() {
        write_new(&output_path.join("metadata.bin"), metadata)?;
    }
    write_new(
        &output_path.join("reason.txt"),
        rejected.reason.to_string().as_bytes(),
    )?;
    let manifest = format!(
        "format=selo-kel-rejected-fact-v1\naid={aid}\nstorage_version={}\nschema_version={}\nprior_storage_version={}\nprior_protocol_sn={}\nprior_said={}\npayload_len={}\npayload_blake3={}\nmetadata_present={}\n",
        row.version(),
        row.schema_version(),
        rejected
            .prior_storage_version
            .map_or_else(|| "none".to_string(), |v| v.to_string()),
        rejected
            .prior_protocol_sn
            .map_or_else(|| "none".to_string(), |v| v.to_string()),
        rejected.prior_said.as_deref().unwrap_or("none"),
        row.payload().len(),
        blake3::hash(row.payload()).to_hex(),
        row.metadata().is_some(),
    );
    write_new(&output_path.join("manifest.txt"), manifest.as_bytes())?;
    println!("quarantined: {aid} at storage version {}", row.version());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("selo_kel_audit: {error}");
        std::process::exit(1);
    }
}
