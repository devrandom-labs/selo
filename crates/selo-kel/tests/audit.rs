use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::{AggregateRoot, Version, version};
use mnesis_fjall::FjallStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use mnesis_store::{RawEventStore, SchemaVersion};
use selo_kel::{
    CommandId, KelAggregate, KelError, KelReplayAudit, LoadKelError, acceptance_streams,
    append_acceptance, audit_kel, load_kel,
};
use selo_naming::Aid;
use std::num::NonZeroU32;

#[test]
fn audit_returns_exact_rejected_row_and_last_verified_coordinate_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let wire = include_bytes!("corpus/issuer-icp.cesr");
        let (message, _) = EventMessage::parse(wire)?;
        let aid = Aid::new(match message.event().prefix() {
            Identifier::Basic(prefix) => prefix.to_qb64(),
            Identifier::SelfAddressing(said) => said.to_qb64(),
        })?;
        let said = message.event().said().to_qb64();
        let aid_label = aid.to_string();
        let directory = tempfile::tempdir()?;
        let command = CommandId::new([0xF0; 16]);
        let (kel, _, _) = acceptance_streams(&aid, command);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let root = AggregateRoot::<KelAggregate>::new(aid.clone());
            let first = KelAggregate::decide(&root, wire.to_vec())?
                .into_iter()
                .next()
                .ok_or("missing accepted inception")?;
            append_acceptance(&store, &root, &first, command, b"publish".to_vec()).await?;
            let repeated = pending_envelope(version!(2))
                .event_type("selo.kel.accepted")
                .payload(Bytes::copy_from_slice(wire))
                .schema_version(SchemaVersion::new(NonZeroU32::MIN))
                .build()?;
            store
                .append(&kel, Some(Version::INITIAL), PendingBatch::of(&repeated))
                .await?;
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let result = audit_kel(&store, aid.clone()).await?;
            let KelReplayAudit::Quarantined(rejected) = result else {
                return Err("repeated accepted fact was trusted".into());
            };
            assert_eq!(rejected.row.version(), version!(2));
            assert_eq!(rejected.row.event_type(), "selo.kel.accepted");
            assert_eq!(rejected.row.payload(), wire);
            assert_eq!(rejected.prior_storage_version, Some(Version::INITIAL));
            assert_eq!(rejected.prior_protocol_sn, Some(0));
            assert_eq!(rejected.prior_said.as_deref(), Some(said.as_str()));
            assert!(matches!(
                rejected.reason,
                LoadKelError::Decision(KelError::Duplicate)
            ));
            assert!(matches!(
                load_kel(&store, aid).await,
                Err(LoadKelError::Decision(KelError::Duplicate))
            ));
            let rows: Vec<_> = store
                .read_stream(&kel, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[1].payload(), wire);
        }
        let export = tempfile::tempdir()?;
        let output = export.path().join("rejected");
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_selo_kel_audit"))
            .arg(directory.path())
            .arg(&aid_label)
            .arg(&output)
            .output()?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(std::fs::read(output.join("payload.bin"))?, wire);
        assert_eq!(
            std::fs::read(output.join("event-type.txt"))?,
            b"selo.kel.accepted"
        );
        let manifest = std::fs::read_to_string(output.join("manifest.txt"))?;
        assert!(manifest.contains("storage_version=2\n"));
        assert!(manifest.contains("prior_storage_version=1\n"));
        assert!(manifest.contains("prior_protocol_sn=0\n"));
        assert!(manifest.contains(&format!("prior_said={said}\n")));
        assert!(manifest.contains(&format!("payload_blake3={}\n", blake3::hash(wire).to_hex())));
        let duplicate = std::process::Command::new(env!("CARGO_BIN_EXE_selo_kel_audit"))
            .arg(directory.path())
            .arg(&aid_label)
            .arg(&output)
            .output()?;
        assert!(!duplicate.status.success());
        assert_eq!(std::fs::read(output.join("payload.bin"))?, wire);
        let missing_output = export.path().join("missing");
        let missing = std::process::Command::new(env!("CARGO_BIN_EXE_selo_kel_audit"))
            .arg(directory.path())
            .arg(format!("E{}", "A".repeat(43)))
            .arg(&missing_output)
            .output()?;
        assert!(!missing.status.success());
        assert!(!missing_output.exists());
        Ok(())
    })
}
