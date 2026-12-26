//! Durable Fjall (`PersistMode::SyncAll`) store for verified mesh KEL records, pooled
//! witness receipts (`R3-H1`), terminal device revocations (`R2-M1`), and scoped pending
//! cross-controller cut tombstones (`R2-H3`).

use bombay::actors::external::{Outcome, Service};
use fjall::{Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace, SingleWriterWriteTx};
use mnesis_store::SerdeFormat;
use selo_actors::{
    Cbor, LoadDirectoryState, PutPendingTombstone, PutTerminalRevocation, PutVerifiedKel,
    StoreFault,
};
pub use selo_actors::{
    KelPersistOutcome, LoadedDirectoryState, PendingDeviceTombstone, PersistedVerifiedKel,
    TerminalDeviceRevocation, principal_of_controller,
};
use selo_bombay::device_principal;
use selo_core::{ControllerAid, DeviceNodeAid};
use tokio::task::spawn_blocking;

use crate::side_tables::{
    SideTableFault, WriteHalt, commit, durable_write, read_record, refused_before_writing,
    settle_read, settle_write,
};

const KEL_PREFIX: &[u8] = b"kel:";
const REVOKED_PREFIX: &[u8] = b"rev:";
const PENDING_CUT_PREFIX: &[u8] = b"pcut:";

/// Durable Fjall store (`PersistMode::SyncAll`) backing [`crate::mesh_directory::MeshDirectoryActor`].
#[derive(Clone)]
pub struct FjallMeshDirectoryStore {
    database: SingleWriterTxDatabase,
    keyspace: SingleWriterTxKeyspace,
}

impl FjallMeshDirectoryStore {
    pub(crate) const fn new(
        database: SingleWriterTxDatabase,
        keyspace: SingleWriterTxKeyspace,
    ) -> Self {
        Self { database, keyspace }
    }

    /// Load every persisted verified KEL, terminal revocation, and pending tombstone at startup.
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if Fjall reading or CBOR decoding fails, or a revocation does
    /// not name the device it is kept for: a revocation left out would restore a revoked device.
    pub async fn load_all(&self) -> Result<LoadedDirectoryState, SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.load_all_sync()).await?
    }

    fn load_all_sync(&self) -> Result<LoadedDirectoryState, SideTableFault> {
        let tx = self.database.read_tx();
        let mut loaded = LoadedDirectoryState::default();

        for guard in tx.prefix(&self.keyspace, KEL_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let record: PersistedVerifiedKel =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            loaded.kels.insert(record.subject.clone(), record);
        }
        for guard in tx.prefix(&self.keyspace, REVOKED_PREFIX) {
            let (key, raw) = guard.into_inner()?;
            let record: TerminalDeviceRevocation =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            if *key != *revoked_key(&record.device) {
                return Err(SideTableFault::MisfiledRevocation);
            }
            let principal =
                device_principal(&record.device).map_err(SideTableFault::RevokedDevice)?;
            loaded.revoked_devices.insert(principal, record);
        }
        for guard in tx.prefix(&self.keyspace, PENDING_CUT_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let tombstone: PendingDeviceTombstone =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            loaded.pending_tombstones.insert(tombstone);
        }
        Ok(loaded)
    }

    /// Keep a verified log, turning the withdrawal its delegator left pending for its subject
    /// into a terminal revocation in the same transaction.
    fn put_verified_kel_write(
        &self,
        put: &PutVerifiedKel,
    ) -> Result<KelPersistOutcome, WriteHalt<StoreFault>> {
        let record = &put.record;
        let encoded = Cbor
            .serialize(record)
            .map_err(|fault| refused_before_writing(SideTableFault::Record(fault)))?;
        let mut tx = durable_write(&self.database);
        let settled = tombstone_settled_by(record);
        let promoted = match &settled {
            Some(tombstone) => tx
                .get(
                    &self.keyspace,
                    pending_cut_key(&tombstone.controller, &tombstone.device),
                )
                .map_err(|fault| refused_before_writing(SideTableFault::Engine(fault)))?
                .is_some(),
            None => false,
        };
        tx.insert(&self.keyspace, kel_key(&record.subject), encoded);
        if let Some(PendingDeviceTombstone { controller, device }) = settled.filter(|_| promoted) {
            self.revoke(&mut tx, &TerminalDeviceRevocation { device, controller })?;
        }
        commit(tx)?;
        Ok(if promoted {
            KelPersistOutcome::StoredAndPromotedRevocation
        } else {
            KelPersistOutcome::Stored
        })
    }

    fn put_terminal_revocation_write(
        &self,
        put: &PutTerminalRevocation,
    ) -> Result<(), WriteHalt<StoreFault>> {
        let mut tx = durable_write(&self.database);
        self.revoke(&mut tx, &put.revocation)?;
        commit(tx)
    }

    /// Keep a pending tombstone, unless its controller's revocation of the device is already
    /// terminal.
    fn put_pending_tombstone_write(
        &self,
        put: &PutPendingTombstone,
    ) -> Result<(), WriteHalt<StoreFault>> {
        let tombstone = &put.tombstone;
        nameable(&tombstone.device)?;
        let encoded = Cbor
            .serialize(tombstone)
            .map_err(|fault| refused_before_writing(SideTableFault::Record(fault)))?;
        let mut tx = durable_write(&self.database);
        let revoked: Option<TerminalDeviceRevocation> =
            read_record(&tx, &self.keyspace, &revoked_key(&tombstone.device))
                .map_err(refused_before_writing)?;
        if revoked.is_some_and(|revoked| revoked.controller == tombstone.controller) {
            return Ok(());
        }
        tx.insert(
            &self.keyspace,
            pending_cut_key(&tombstone.controller, &tombstone.device),
            encoded,
        );
        commit(tx)
    }

    /// Keep `revocation` in `tx`, and drop the pending tombstone it settles.
    fn revoke(
        &self,
        tx: &mut SingleWriterWriteTx<'_>,
        revocation: &TerminalDeviceRevocation,
    ) -> Result<(), WriteHalt<StoreFault>> {
        nameable(&revocation.device)?;
        let encoded = Cbor
            .serialize(revocation)
            .map_err(|fault| refused_before_writing(SideTableFault::Record(fault)))?;
        tx.remove(
            &self.keyspace,
            pending_cut_key(&revocation.controller, &revocation.device),
        );
        tx.insert(&self.keyspace, revoked_key(&revocation.device), encoded);
        Ok(())
    }
}

/// Refuse a write about a `device` no mesh principal can name: the directory it is loaded into
/// could not hold it.
fn nameable(device: &DeviceNodeAid) -> Result<(), WriteHalt<StoreFault>> {
    device_principal(device)
        .map(drop)
        .map_err(|fault| WriteHalt::Refused(StoreFault::new(fault)))
}

/// The withdrawal that the delegator `record` names would have left for its subject, or `None`
/// for a log that is not a delegated device's.
fn tombstone_settled_by(record: &PersistedVerifiedKel) -> Option<PendingDeviceTombstone> {
    let controller = record.delegator.clone()?;
    let device = DeviceNodeAid::parse(&record.subject.to_qb64()).ok()?;
    Some(PendingDeviceTombstone { controller, device })
}

impl Service<LoadDirectoryState, StoreFault> for FjallMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(store: Self, load: LoadDirectoryState) -> Outcome<LoadDirectoryState, StoreFault> {
        settle_read(load, move |_| store.load_all_sync()).await
    }
}

impl Service<PutVerifiedKel, StoreFault> for FjallMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(store: Self, put: PutVerifiedKel) -> Outcome<PutVerifiedKel, StoreFault> {
        settle_write(put, move |put| store.put_verified_kel_write(put)).await
    }
}

impl Service<PutTerminalRevocation, StoreFault> for FjallMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        store: Self,
        put: PutTerminalRevocation,
    ) -> Outcome<PutTerminalRevocation, StoreFault> {
        settle_write(put, move |put| store.put_terminal_revocation_write(put)).await
    }
}

impl Service<PutPendingTombstone, StoreFault> for FjallMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        store: Self,
        put: PutPendingTombstone,
    ) -> Outcome<PutPendingTombstone, StoreFault> {
        settle_write(put, move |put| store.put_pending_tombstone_write(put)).await
    }
}

fn kel_key(subject: &ControllerAid) -> Vec<u8> {
    let mut key = Vec::with_capacity(KEL_PREFIX.len() + subject.to_qb64().len());
    key.extend_from_slice(KEL_PREFIX);
    key.extend_from_slice(subject.to_qb64().as_bytes());
    key
}

fn revoked_key(device: &DeviceNodeAid) -> Vec<u8> {
    let mut key = Vec::with_capacity(REVOKED_PREFIX.len() + device.to_qb64().len());
    key.extend_from_slice(REVOKED_PREFIX);
    key.extend_from_slice(device.to_qb64().as_bytes());
    key
}

fn pending_cut_key(controller: &ControllerAid, device: &DeviceNodeAid) -> Vec<u8> {
    let c = controller.to_qb64();
    let d = device.to_qb64();
    let mut key = Vec::with_capacity(PENDING_CUT_PREFIX.len() + c.len() + 1 + d.len());
    key.extend_from_slice(PENDING_CUT_PREFIX);
    key.extend_from_slice(c.as_bytes());
    key.push(0u8);
    key.extend_from_slice(d.as_bytes());
    key
}
