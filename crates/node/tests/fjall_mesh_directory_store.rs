//! The durable Fjall mesh directory store (`PersistMode::SyncAll`), held to all 6
//! [`selo_store_conformance::mesh_directory_store_laws!`], reopen persistence across
//! verified KELs, terminal revocations, and pending tombstones, plus startup BADA
//! withdrawal reconciliation via [`mnesis_store::StreamLister::list_streams`] with zero
//! full-store [`mnesis_store::RawEventStore::read_all`] payload scans.

#[allow(
    dead_code,
    reason = "reuses shared deterministic key, custody, and loopback mesh fixtures"
)]
mod mesh_support;
mod on_disk;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bombay::actors::external::{Outcome, Service};
use bombay::durable::{StoreConfig, StoreFaultEscalation};
use bombay::prelude::{ActorExt, App, StopOnShutdown};
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use mesh_support::{HUB_SEED, LoopbackDeployment, MeshPlacement, custody};
use mnesis_fjall::{Durability, FjallStore};
use mnesis_store::inbox::{
    AuthorityChange, CommandCommit, CommandInbox, CommandKey, CommandLookup, CommandWrite,
    GuardedCommit, GuardedWrite, PolicyChange, PolicyInbox, PolicyRead, PolicyRevision,
    PolicyValue,
};
use mnesis_store::{
    AppendError, PendingBatch, RawEventStore, Store, StreamKey, StreamLister, Version,
    pending_envelope,
};
use on_disk::{Folder, OnDisk};
use selo_actors::{
    BadaDirectoryEntity, BadaDirectoryId, DirectoryEntryLimit, KelCborCodec, KelPersistOutcome,
    LoadDirectoryState, PendingDeviceTombstone, PersistedVerifiedKel, PublishDirectoryGrant,
    PutPendingTombstone, PutTerminalRevocation, PutVerifiedKel, StoreFault,
    TerminalDeviceRevocation, WitnessPoolClient,
};
use selo_bombay::{DEVICE_DIRECTORY_ROLE, device_principal};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, InceptionConfig, KeyAlgorithm, SecretSeed,
    SequenceNo, Signer, SoftwareCustody, SoftwareKeyPair, delegate_incept, incept, interact,
};
use selo_node::{
    DEFAULT_IDLE_PASSIVATION, FjallMeshDirectoryStore, MeshDirectoryActor, MeshDirectoryHandle,
    MeshDirectorySnapshot, MeshDirectoryWriter, NodeStorageLayout, SideTableFault, SideTables,
    bada_directory_hosting, reconcile_bada_withdrawals_on_startup,
};
use selo_store_conformance::{completed, controller, device, event_said, frame};
use selo_verify::{VerificationPolicy, Verifier};
use tempfile::TempDir;
use tokio::sync::watch;

type TestOutcome = Result<(), Box<dyn Error>>;

async fn fresh_mesh_directory() -> Result<OnDisk<FjallMeshDirectoryStore>, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    Ok(OnDisk {
        store: tables.mesh_directory(),
        tables,
        folder,
    })
}

mod laws {
    use super::fresh_mesh_directory;

    selo_store_conformance::mesh_directory_store_laws!(fresh_mesh_directory());
}

fn sample_verkey_qb64(seed_byte: u8) -> Result<String, Box<dyn Error>> {
    let mut raw = [seed_byte; 32];
    let pair =
        SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut raw)?)?;
    Ok(pair.verifying_key().to_qb64())
}

#[tokio::test]
async fn verified_kels_revocations_and_pending_tombstones_survive_when_the_tables_reopen()
-> TestOutcome {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let mut store = tables.mesh_directory();

    let alice = controller(1)?;
    let bob = controller(2)?;
    let cut_phone = device(10)?;
    let unseen_laptop = device(11)?;

    let alice_kel = PersistedVerifiedKel {
        subject: alice.clone(),
        sn: SequenceNo::new(1),
        verifying_keys_qb64: vec![sample_verkey_qb64(0x21)?],
        simple_threshold: Some(1),
        weighted_threshold: None,
        delegator: None,
        frames: vec![frame(0x21)?, frame(0x22)?],
        event_saids: vec![event_said(21)?, event_said(22)?],
        pooled_receipts: vec![frame(0x61)?],
    };
    let revocation = TerminalDeviceRevocation {
        device: cut_phone.clone(),
        controller: alice.clone(),
    };
    let pending = PendingDeviceTombstone {
        controller: bob,
        device: unseen_laptop,
    };

    assert_eq!(
        completed(
            &mut store,
            PutVerifiedKel {
                record: alice_kel.clone(),
            },
        )
        .await?,
        KelPersistOutcome::Stored
    );
    completed(
        &mut store,
        PutTerminalRevocation {
            revocation: revocation.clone(),
        },
    )
    .await?;
    completed(
        &mut store,
        PutPendingTombstone {
            tombstone: pending.clone(),
        },
    )
    .await?;
    drop(store);
    drop(tables);

    let reopened = folder.open().await?;
    let mut store = reopened.mesh_directory();
    let loaded = completed(&mut store, LoadDirectoryState).await?;
    let phone_principal = device_principal(&cut_phone)?;

    assert_eq!(loaded.kels, BTreeMap::from([(alice, alice_kel)]));
    assert_eq!(
        loaded.revoked_devices,
        BTreeMap::from([(phone_principal, revocation)])
    );
    assert_eq!(loaded.pending_tombstones, BTreeSet::from([pending]));

    drop(store);
    drop(reopened);
    Ok(folder.remove()?)
}

/// A folder whose closed mesh directory holds one record: the revocation of `revoked`.
async fn holding_one_revocation(revoked: &DeviceNodeAid) -> Result<Folder, Box<dyn Error>> {
    let folder = Folder::fresh()?;
    let tables = folder.open().await?;
    let revocation = TerminalDeviceRevocation {
        device: revoked.clone(),
        controller: controller(1)?,
    };
    completed(
        &mut tables.mesh_directory(),
        PutTerminalRevocation { revocation },
    )
    .await?;
    Ok(folder)
}

/// Loading the directory in `folder` fails, both for the daemon that opens it and for the actor
/// that asks the store, and returns the fault.
async fn refused_load(folder: &Folder) -> Result<SideTableFault, Box<dyn Error>> {
    let mut store = folder.open().await?.mesh_directory();
    let answered = FjallMeshDirectoryStore::run(
        Service::<LoadDirectoryState, StoreFault>::prepare(&mut store),
        LoadDirectoryState,
    )
    .await;
    assert!(
        matches!(answered, Outcome::Rejected { .. }),
        "the actor must be refused the directory"
    );
    store
        .load_all()
        .await
        .err()
        .ok_or_else(|| "a corrupt directory was loaded".into())
}

/// Leaving out a revocation that does not read would let its device back in.
#[tokio::test]
async fn a_directory_with_a_corrupt_revocation_does_not_load() -> TestOutcome {
    let revoked = device(10)?;

    let misfiled = holding_one_revocation(&revoked).await?;
    let other_device = format!("rev:{}", device(11)?.to_qb64()).into_bytes();
    misfiled.refile_the_last_record("mesh_directory", other_device)?;
    let fault = refused_load(&misfiled).await?;
    assert!(
        matches!(fault, SideTableFault::MisfiledRevocation),
        "unexpected fault {fault:?}"
    );

    let unreadable = holding_one_revocation(&revoked).await?;
    unreadable.lengthen_the_last_record("mesh_directory")?;
    let fault = refused_load(&unreadable).await?;
    assert!(
        matches!(fault, SideTableFault::Record(_)),
        "unexpected fault {fault:?}"
    );
    Ok(())
}

/// Probe wrapper around [`FjallStore`] counting [`StreamLister::list_streams`] versus
/// [`RawEventStore::read_all`] invocations during startup reconciliation.
#[derive(Clone)]
struct StreamListingProbeStore {
    inner: FjallStore,
    list_streams_calls: Arc<AtomicUsize>,
    read_all_calls: Arc<AtomicUsize>,
}

impl StreamListingProbeStore {
    fn wrap(inner: FjallStore) -> Self {
        Self {
            inner,
            list_streams_calls: Arc::new(AtomicUsize::new(0)),
            read_all_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn list_streams_calls(&self) -> usize {
        self.list_streams_calls.load(Ordering::Acquire)
    }

    fn read_all_calls(&self) -> usize {
        self.read_all_calls.load(Ordering::Acquire)
    }
}

impl RawEventStore for StreamListingProbeStore {
    type Error = <FjallStore as RawEventStore>::Error;
    type Stream = <FjallStore as RawEventStore>::Stream;
    type AllPosition = <FjallStore as RawEventStore>::AllPosition;
    type AllStream = <FjallStore as RawEventStore>::AllStream;

    async fn append(
        &self,
        id: &StreamKey,
        expected_version: Option<Version>,
        envelopes: PendingBatch<'_>,
    ) -> Result<Self::AllPosition, AppendError<Self::Error>> {
        self.inner.append(id, expected_version, envelopes).await
    }

    async fn read_stream(
        &self,
        id: &StreamKey,
        from: Version,
    ) -> Result<Self::Stream, Self::Error> {
        self.inner.read_stream(id, from).await
    }

    async fn read_all(
        &self,
        from: Option<Self::AllPosition>,
    ) -> Result<Self::AllStream, Self::Error> {
        self.read_all_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.read_all(from).await
    }
}

impl CommandInbox for StreamListingProbeStore {
    async fn transfer_authority(
        &self,
        stream: &StreamKey,
        expected: Option<NonZeroU64>,
    ) -> Result<AuthorityChange, Self::Error> {
        self.inner.transfer_authority(stream, expected).await
    }

    async fn lookup_command(
        &self,
        stream: &StreamKey,
        key: CommandKey,
    ) -> Result<CommandLookup<Self::AllPosition>, Self::Error> {
        self.inner.lookup_command(stream, key).await
    }

    async fn commit_command(
        &self,
        stream: &StreamKey,
        write: CommandWrite<'_>,
    ) -> Result<CommandCommit<Self::AllPosition>, AppendError<Self::Error>> {
        self.inner.commit_command(stream, write).await
    }
}

impl PolicyInbox for StreamListingProbeStore {
    async fn read_policy(
        &self,
        stream: &StreamKey,
        key: Option<CommandKey>,
    ) -> Result<PolicyRead<Self::AllPosition>, Self::Error> {
        self.inner.read_policy(stream, key).await
    }

    async fn compare_policy(
        &self,
        stream: &StreamKey,
        expected: Option<PolicyRevision>,
        value: PolicyValue,
    ) -> Result<PolicyChange, Self::Error> {
        self.inner.compare_policy(stream, expected, value).await
    }

    async fn commit_guarded(
        &self,
        stream: &StreamKey,
        expected_policy: Option<PolicyRevision>,
        write: GuardedWrite<'_>,
    ) -> Result<GuardedCommit<Self::AllPosition>, AppendError<Self::Error>> {
        self.inner
            .commit_guarded(stream, expected_policy, write)
            .await
    }
}

impl StreamLister for StreamListingProbeStore {
    type StreamList = <FjallStore as StreamLister>::StreamList;

    async fn list_streams(&self) -> Result<Self::StreamList, Self::Error> {
        self.list_streams_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.list_streams().await
    }
}

fn said_reply(route: &str, payload: &str, second: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let render = |size: usize, said: &str| {
        format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"2026-10-01T00:00:{second:02}.000000+00:00","r":"{route}","a":{payload}}}"#
        )
    };
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder).len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder).as_bytes(),
    )?
    .to_qb64();
    Ok(render(size, &said).into_bytes())
}

fn signed_device_role_reply(
    controller_aid: &ControllerAid,
    establishment_sn: u16,
    establishment_said: &EventSaid,
    controller_custody: &SoftwareCustody,
    route: &str,
    target_device: &DeviceNodeAid,
    second: u8,
) -> Result<CesrFrame, Box<dyn Error>> {
    let payload = format!(
        r#"{{"cid":"{}","role":"{}","eid":"{}"}}"#,
        controller_aid.to_qb64(),
        DEVICE_DIRECTORY_ROLE,
        target_device.to_qb64(),
    );
    let body = said_reply(route, &payload, second)?;
    let signature = controller_custody.sign_indexed(&body, 0, None)?;
    let sequence = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(u128::from(establishment_sn).to_be_bytes().to_vec())?
        .build()?;
    let group = TransIdxSigGroups::from_groups(&[(
        MatterBuilder::new().from_qualified_base64(controller_aid.to_qb64().as_bytes())?,
        MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
        establishment_said.as_said().as_matter().clone(),
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
    )])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body;
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(CesrFrame::new(Bytes::from(wire))?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "seeds three BADA controller streams plus non-BADA KEL streams and verifies StreamLister-only startup reconciliation"
)]
async fn bada_startup_reconciliation_lists_streams_without_full_store_read_all_scan() -> TestOutcome
{
    let root = TempDir::new()?;
    let layout = NodeStorageLayout::under(root.path());
    let events_dir = layout.events_dir().to_path_buf();
    let fjall_events = tokio::task::spawn_blocking(move || {
        FjallStore::builder(&events_dir)
            .durability(Durability::SyncAll)
            .open()
            .map_err(Box::new)
    })
    .await??;
    let probe_store = StreamListingProbeStore::wrap(fjall_events);
    let side_tables = SideTables::open(layout.side_tables_dir()).await?;

    let verifier = Verifier::new(VerificationPolicy::standard());

    // Controller 1 (Alice): delegated phone KEL is already verified & persisted in directory;
    // BADA holds `/end/role/cut` -> startup reconciliation must promote to terminal revocation.
    let alice_custody = custody(0x81)?;
    let mut alice = incept(
        &alice_custody,
        &InceptionConfig::from_custody(&alice_custody)?,
    )?;
    let alice_kel_0 = verifier.verify_kel_stream(alice.inception_frame.as_bytes())?;
    let alice_phone_custody = custody(0x82)?;
    let alice_phone = delegate_incept(
        alice.aid.clone(),
        &alice_phone_custody,
        &InceptionConfig::from_custody(&alice_phone_custody)?,
    )?;
    let alice_anchor = interact(
        &mut alice.controller,
        &alice_custody,
        &alice_kel_0,
        vec![alice_phone.anchor_seal.clone()],
    )?;
    let alice_stream = [
        alice.inception_frame.as_bytes(),
        alice_anchor.interaction_frame.as_bytes(),
    ]
    .concat();
    let alice_verified = verifier.verify_kel_stream(&alice_stream)?;
    let _phone_verified = verifier
        .verify_delegated_kel_stream(alice_phone.inception_frame.as_bytes(), &alice_verified)?;
    let phone_persisted = PersistedVerifiedKel {
        subject: ControllerAid::parse(&alice_phone.aid.to_qb64())?,
        sn: SequenceNo::new(0),
        verifying_keys_qb64: vec![alice_phone_custody.current_verifying_key()?.to_qb64()],
        simple_threshold: Some(1),
        weighted_threshold: None,
        delegator: Some(alice.aid.clone()),
        frames: vec![alice_phone.inception_frame.clone()],
        event_saids: vec![alice_phone.inception_said.clone()],
        pooled_receipts: Vec::new(),
    };

    // Controller 2 (Bob): device KEL is NOT yet in directory; BADA holds `/end/role/cut` ->
    // startup reconciliation must record a scoped `PendingDeviceTombstone`.
    let bob_custody = custody(0x83)?;
    let bob = incept(&bob_custody, &InceptionConfig::from_custody(&bob_custody)?)?;
    let bob_kel_0 = verifier.verify_kel_stream(bob.inception_frame.as_bytes())?;
    let bob_unseen_laptop = device(42)?;

    // Controller 3 (Carol): BADA holds `/end/role/add` only (active) -> untouched.
    let carol_custody = custody(0x84)?;
    let carol = incept(
        &carol_custody,
        &InceptionConfig::from_custody(&carol_custody)?,
    )?;
    let carol_kel_0 = verifier.verify_kel_stream(carol.inception_frame.as_bytes())?;
    let carol_active_tablet = device(43)?;

    // Pre-seed Alice's delegated phone KEL into the directory store & initial snapshot.
    let stored = completed(
        &mut side_tables.mesh_directory(),
        PutVerifiedKel {
            record: phone_persisted,
        },
    )
    .await?;
    assert_eq!(stored, KelPersistOutcome::Stored);
    let initial_loaded = side_tables.mesh_directory().load_all().await?;
    let (snapshot_tx, snapshot_rx) = watch::channel(Arc::new(MeshDirectorySnapshot::from_loaded(
        initial_loaded,
        None,
    )));

    let deployment = LoopbackDeployment::establish()?;
    let identity = deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?;
    let store_config = StoreConfig::new(Store::new(probe_store.clone()))
        .codec(KelCborCodec::default())
        .fault_escalation(StoreFaultEscalation::FailClosedShutdown);
    let dir_store = side_tables.mesh_directory();

    let prepared = App::new()
        .identity(identity)
        .store(store_config)
        .actor(bada_directory_hosting(DEFAULT_IDLE_PASSIVATION)?)
        .actor_with(move |ctx| {
            let pool = WitnessPoolClient::new(Vec::new(), None);
            let writer = MeshDirectoryWriter::new(dir_store, snapshot_tx, pool, ctx.mesh_control());
            MeshDirectoryActor::default()
                .stop_on_shutdown()
                .with_interpreter(move || writer.clone())
        })
        .start_unexposed()
        .await?;

    // Write a non-BADA `selo-kel` stream as well so `list_streams` sees multiple stream families.
    let non_bada_env = pending_envelope(Version::INITIAL)
        .event_type("KelEvent")
        .payload(b"unrelated-kel-payload".as_slice())
        .build()?;
    let non_bada_batch =
        PendingBatch::new(std::slice::from_ref(&non_bada_env)).ok_or("empty batch")?;
    let _ = probe_store
        .append(
            &StreamKey::from_slice(b"selo-kel/unrelated-controller"),
            None,
            non_bada_batch,
        )
        .await?;

    // Seed BADA streams for Alice (`/end/role/cut`), Bob (`/end/role/cut`), and Carol (`/end/role/add`).
    let entry_limit = DirectoryEntryLimit::new(NonZeroU32::new(32).ok_or("zero entry limit")?);
    let bada_entities = prepared.entities::<BadaDirectoryEntity, _>();
    let alice_cut = signed_device_role_reply(
        &alice.aid,
        0,
        &alice.inception_said,
        &alice_custody,
        "/end/role/cut",
        &alice_phone.aid,
        10,
    )?;
    let _ = bada_entities
        .get(BadaDirectoryId::from(alice.aid.clone()))
        .handle(PublishDirectoryGrant {
            controller: alice.aid.clone(),
            root_signed_reply: alice_cut,
            controller_state: alice_verified.last_establishment_snapshot().clone(),
            entry_limit,
        })
        .await?;

    let bob_cut = signed_device_role_reply(
        &bob.aid,
        0,
        &bob.inception_said,
        &bob_custody,
        "/end/role/cut",
        &bob_unseen_laptop,
        11,
    )?;
    let _ = bada_entities
        .get(BadaDirectoryId::from(bob.aid.clone()))
        .handle(PublishDirectoryGrant {
            controller: bob.aid.clone(),
            root_signed_reply: bob_cut,
            controller_state: bob_kel_0.last_establishment_snapshot().clone(),
            entry_limit,
        })
        .await?;

    let carol_add = signed_device_role_reply(
        &carol.aid,
        0,
        &carol.inception_said,
        &carol_custody,
        "/end/role/add",
        &carol_active_tablet,
        12,
    )?;
    let _ = bada_entities
        .get(BadaDirectoryId::from(carol.aid.clone()))
        .handle(PublishDirectoryGrant {
            controller: carol.aid.clone(),
            root_signed_reply: carol_add,
            controller_state: carol_kel_0.last_establishment_snapshot().clone(),
            entry_limit,
        })
        .await?;
    drop(bada_entities);

    // Reconcile from an empty `known_controllers` list and verify `StreamLister::list_streams`
    // is used with zero `RawEventStore::read_all` full-store event scans!
    let read_only_bada = prepared.entities_read_only::<BadaDirectoryEntity, _>();
    let directory_handle =
        MeshDirectoryHandle::new(prepared.actor::<StopOnShutdown<MeshDirectoryActor>, _>());
    reconcile_bada_withdrawals_on_startup(&probe_store, &read_only_bada, &directory_handle, &[])
        .await?;

    assert_eq!(
        probe_store.read_all_calls(),
        0,
        "reconcile_bada_withdrawals_on_startup must not scan full event payloads via RawEventStore::read_all"
    );
    assert_eq!(
        probe_store.list_streams_calls(),
        1,
        "reconcile_bada_withdrawals_on_startup must enumerate streams via StreamLister::list_streams"
    );

    let alice_phone_principal = device_principal(&alice_phone.aid)?;
    let carol_tablet_principal = device_principal(&carol_active_tablet)?;
    let reconciled_snapshot = snapshot_rx.borrow().clone();
    assert_eq!(
        reconciled_snapshot
            .revoked_devices
            .get(&alice_phone_principal),
        Some(&TerminalDeviceRevocation {
            device: alice_phone.aid,
            controller: alice.aid,
        })
    );
    assert_eq!(
        reconciled_snapshot.pending_tombstones,
        BTreeSet::from([PendingDeviceTombstone {
            controller: bob.aid,
            device: bob_unseen_laptop,
        }])
    );
    assert!(!reconciled_snapshot.is_device_revoked(&carol_tablet_principal));

    drop(read_only_bada);
    drop(directory_handle);
    prepared.shutdown().await?;
    drop(side_tables);
    probe_store.inner.close().await?;
    Ok(())
}
