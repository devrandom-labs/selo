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
        Ok(())
    })
}
