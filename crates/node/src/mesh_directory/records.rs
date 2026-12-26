//! Durable Fjall (`PersistMode::SyncAll`) store for verified mesh KEL records, pooled
//! witness receipts (`R3-H1`), terminal device revocations (`R2-M1`), and scoped pending
//! cross-controller cut tombstones (`R2-H3`).

use fjall::{PersistMode, Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use mnesis_store::SerdeFormat;
use selo_actors::Cbor;
pub use selo_actors::{
    KelPersistOutcome, LoadedDirectoryState, PendingDeviceTombstone, PersistedVerifiedKel,
    TerminalDeviceRevocation, principal_of_controller,
};
use selo_bombay::device_principal;
use selo_core::{ControllerAid, DeviceNodeAid};
use tokio::task::spawn_blocking;

use crate::side_tables::SideTableFault;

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
    /// Returns [`SideTableFault`] if Fjall reading or CBOR decoding fails.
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
            let (_key, raw) = guard.into_inner()?;
            let record: TerminalDeviceRevocation =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            if let Ok(principal) = device_principal(&record.device) {
                loaded.revoked_devices.insert(principal, record);
            }
        }
        for guard in tx.prefix(&self.keyspace, PENDING_CUT_PREFIX) {
            let (_key, raw) = guard.into_inner()?;
            let tombstone: PendingDeviceTombstone =
                Cbor.deserialize(&raw).map_err(SideTableFault::Record)?;
            loaded.pending_tombstones.insert(tombstone);
        }
        Ok(loaded)
    }

    /// Persist `record` durably (`PersistMode::SyncAll`), atomically promoting any matching
    /// `(delegator, device)` pending cut tombstone in the same transaction (`R2-H3`).
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_verified_kel(
        &self,
        record: PersistedVerifiedKel,
    ) -> Result<KelPersistOutcome, SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_verified_kel_sync(&record)).await?
    }

    fn put_verified_kel_sync(
        &self,
        record: &PersistedVerifiedKel,
    ) -> Result<KelPersistOutcome, SideTableFault> {
        let encoded = Cbor.serialize(record).map_err(SideTableFault::Record)?;
        let kel_key = kel_key(&record.subject);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.insert(&self.keyspace, kel_key, encoded);

        let mut promoted = false;
        if let Some(delegator) = &record.delegator
            && let Ok(device) = DeviceNodeAid::parse(&record.subject.to_qb64())
        {
            let pcut_key = pending_cut_key(delegator, &device);
            if tx.get(&self.keyspace, &pcut_key)?.is_some() {
                tx.remove(&self.keyspace, pcut_key);
                let revocation = TerminalDeviceRevocation {
                    device: device.clone(),
                    controller: delegator.clone(),
                };
                let rev_bytes = Cbor
                    .serialize(&revocation)
                    .map_err(SideTableFault::Record)?;
                tx.insert(&self.keyspace, revoked_key(&device), rev_bytes);
                promoted = true;
            }
        }
        tx.commit()?;
        Ok(if promoted {
            KelPersistOutcome::StoredAndPromotedRevocation
        } else {
            KelPersistOutcome::Stored
        })
    }

    /// Persist a terminal device revocation (`PersistMode::SyncAll`) once `device`'s KEL has
    /// proven `delegator == controller` (`R2-H3`, `R2-M1`, Low #1).
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_terminal_revocation(
        &self,
        revocation: TerminalDeviceRevocation,
    ) -> Result<(), SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_terminal_revocation_sync(&revocation)).await?
    }

    fn put_terminal_revocation_sync(
        &self,
        revocation: &TerminalDeviceRevocation,
    ) -> Result<(), SideTableFault> {
        let encoded = Cbor.serialize(revocation).map_err(SideTableFault::Record)?;
        let pcut_key = pending_cut_key(&revocation.controller, &revocation.device);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.remove(&self.keyspace, pcut_key);
        tx.insert(&self.keyspace, revoked_key(&revocation.device), encoded);
        tx.commit()?;
        Ok(())
    }

    /// Persist a scoped pending cut tombstone `(controller, device)` when `device`'s KEL is
    /// not yet known (`R2-H3`). Never revokes an unverified device on its own.
    ///
    /// # Errors
    /// Returns [`SideTableFault`] if CBOR encoding or Fjall commit fails.
    pub async fn put_pending_tombstone(
        &self,
        tombstone: PendingDeviceTombstone,
    ) -> Result<(), SideTableFault> {
        let store = self.clone();
        spawn_blocking(move || store.put_pending_tombstone_sync(&tombstone)).await?
    }

    fn put_pending_tombstone_sync(
        &self,
        tombstone: &PendingDeviceTombstone,
    ) -> Result<(), SideTableFault> {
        let encoded = Cbor.serialize(tombstone).map_err(SideTableFault::Record)?;
        let key = pending_cut_key(&tombstone.controller, &tombstone.device);
        let mut tx = self
            .database
            .write_tx()
            .durability(Some(PersistMode::SyncAll));
        tx.insert(&self.keyspace, key, encoded);
        tx.commit()?;
        Ok(())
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
