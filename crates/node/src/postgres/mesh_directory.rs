//! The node's verified mesh key directory and terminal device revocations, kept in PostgreSQL
//! (`selo.mesh_directory_kels`, `selo.mesh_directory_revocations`,
//! `selo.mesh_directory_tombstones`).
//!
//! Every write takes one transaction-scoped advisory lock, so a verified log and a withdrawal
//! of its subject never decide on the same tombstone at once.

use std::fmt::Display;

use bombay::actors::external::{Outcome, Service};
use mnesis_store::SerdeFormat;
use selo_actors::{
    Cbor, KelPersistOutcome, LoadDirectoryState, LoadedDirectoryState, PendingDeviceTombstone,
    PersistedVerifiedKel, PutPendingTombstone, PutTerminalRevocation, PutVerifiedKel, StoreFault,
    TerminalDeviceRevocation,
};
use selo_bombay::device_principal;
use selo_core::{ControllerAid, DeviceNodeAid};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{PgPool, Postgres, Transaction};

use super::{
    PgWriteHalt, PostgresSideTableFault, begin_read_committed, commit_durable,
    pg_refused_before_commit, settle_pg_read, settle_pg_write,
};

/// The advisory lock every mesh directory write holds until it commits.
const MESH_DIRECTORY_LOCK: i64 = 7_304_192_837_466;

/// The mesh directory of one node, in the `selo` schema.
#[derive(Clone)]
pub struct PostgresMeshDirectoryStore {
    pool: PgPool,
}

/// Why a mesh directory write stopped.
type MeshHalt = PgWriteHalt<StoreFault>;

fn unread(fault: PostgresSideTableFault) -> MeshHalt {
    pg_refused_before_commit(fault)
}

fn failed_query(error: sqlx::Error) -> MeshHalt {
    unread(PostgresSideTableFault::Sqlx(error))
}

fn decoded<Record: DeserializeOwned>(raw: &[u8]) -> Result<Record, PostgresSideTableFault> {
    Cbor.deserialize(raw)
        .map_err(PostgresSideTableFault::Record)
}

fn encoded<Record: Serialize>(record: &Record) -> Result<Vec<u8>, MeshHalt> {
    Cbor.serialize(record)
        .map_err(|fault| unread(PostgresSideTableFault::Record(fault)))
}

impl PostgresMeshDirectoryStore {
    /// The directory kept through `pool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn load(&self) -> Result<LoadedDirectoryState, PostgresSideTableFault> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let kels: Vec<Vec<u8>> = sqlx::query_scalar("SELECT record FROM selo.mesh_directory_kels")
            .fetch_all(&mut *tx)
            .await?;
        let revocations: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT record FROM selo.mesh_directory_revocations")
                .fetch_all(&mut *tx)
                .await?;
        let tombstones: Vec<(String, String)> =
            sqlx::query_as("SELECT controller, device FROM selo.mesh_directory_tombstones")
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        let mut loaded = LoadedDirectoryState::default();
        for raw in kels {
            let record: PersistedVerifiedKel = decoded(&raw)?;
            loaded.kels.insert(record.subject.clone(), record);
        }
        for raw in revocations {
            let revocation: TerminalDeviceRevocation = decoded(&raw)?;
            let principal = device_principal(&revocation.device).map_err(|error| {
                PostgresSideTableFault::CorruptRow {
                    detail: format!("stored revoked device names no principal: {error}"),
                }
            })?;
            loaded.revoked_devices.insert(principal, revocation);
        }
        for (controller, device) in tombstones {
            loaded.pending_tombstones.insert(PendingDeviceTombstone {
                controller: ControllerAid::parse(&controller).map_err(corrupt_identifier)?,
                device: DeviceNodeAid::parse(&device).map_err(corrupt_identifier)?,
            });
        }
        Ok(loaded)
    }

    /// Begin a write holding the directory's advisory lock.
    async fn begin_locked(&self) -> Result<Transaction<'_, Postgres>, MeshHalt> {
        let mut tx = begin_read_committed(&self.pool).await.map_err(unread)?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(MESH_DIRECTORY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(failed_query)?;
        Ok(tx)
    }

    async fn put_kel(&self, put: &PutVerifiedKel) -> Result<KelPersistOutcome, MeshHalt> {
        let record = &put.record;
        let stored = encoded(record)?;
        let mut tx = self.begin_locked().await?;
        let settled = tombstone_settled_by(record);
        let promoted = match &settled {
            Some(tombstone) => tombstone_held(&mut tx, tombstone).await?,
            None => false,
        };
        sqlx::query(
            "INSERT INTO selo.mesh_directory_kels (subject, record) VALUES ($1, $2) \
             ON CONFLICT (subject) DO UPDATE SET record = EXCLUDED.record",
        )
        .bind(record.subject.to_qb64())
        .bind(stored)
        .execute(&mut *tx)
        .await
        .map_err(failed_query)?;
        if let Some(PendingDeviceTombstone { controller, device }) = settled.filter(|_| promoted) {
            revoke(&mut tx, &TerminalDeviceRevocation { device, controller }).await?;
        }
        commit_durable(tx).await?;
        Ok(if promoted {
            KelPersistOutcome::StoredAndPromotedRevocation
        } else {
            KelPersistOutcome::Stored
        })
    }

    async fn put_revocation(&self, put: &PutTerminalRevocation) -> Result<(), MeshHalt> {
        let mut tx = self.begin_locked().await?;
        revoke(&mut tx, &put.revocation).await?;
        commit_durable(tx).await
    }

    /// Keep a pending tombstone, unless its controller's revocation of the device is already
    /// terminal.
    async fn put_tombstone(&self, put: &PutPendingTombstone) -> Result<(), MeshHalt> {
        let tombstone = &put.tombstone;
        device_principal(&tombstone.device)
            .map_err(|error| PgWriteHalt::Refused(StoreFault::new(error)))?;
        let mut tx = self.begin_locked().await?;
        let revoked_by: Option<String> = sqlx::query_scalar(
            "SELECT controller FROM selo.mesh_directory_revocations WHERE device = $1",
        )
        .bind(tombstone.device.to_qb64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed_query)?;
        if revoked_by.is_some_and(|controller| controller == tombstone.controller.to_qb64()) {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO selo.mesh_directory_tombstones (controller, device) VALUES ($1, $2) \
             ON CONFLICT (controller, device) DO NOTHING",
        )
        .bind(tombstone.controller.to_qb64())
        .bind(tombstone.device.to_qb64())
        .execute(&mut *tx)
        .await
        .map_err(failed_query)?;
        commit_durable(tx).await
    }
}

fn corrupt_identifier(error: impl Display) -> PostgresSideTableFault {
    PostgresSideTableFault::CorruptRow {
        detail: format!("stored tombstone identifier does not parse: {error}"),
    }
}

/// The withdrawal that the delegator `record` names would have left for its subject, or `None`
/// for a log that is not a delegated device's.
fn tombstone_settled_by(record: &PersistedVerifiedKel) -> Option<PendingDeviceTombstone> {
    let controller = record.delegator.clone()?;
    let device = DeviceNodeAid::parse(&record.subject.to_qb64()).ok()?;
    Some(PendingDeviceTombstone { controller, device })
}

async fn tombstone_held(
    tx: &mut Transaction<'_, Postgres>,
    tombstone: &PendingDeviceTombstone,
) -> Result<bool, MeshHalt> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM selo.mesh_directory_tombstones \
         WHERE controller = $1 AND device = $2)",
    )
    .bind(tombstone.controller.to_qb64())
    .bind(tombstone.device.to_qb64())
    .fetch_one(&mut **tx)
    .await
    .map_err(failed_query)
}

/// Keep `revocation` in `tx`, and drop the pending tombstone it settles.
///
/// A device no mesh principal can name is refused, and nothing changes.
async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    revocation: &TerminalDeviceRevocation,
) -> Result<(), MeshHalt> {
    device_principal(&revocation.device)
        .map_err(|error| PgWriteHalt::Refused(StoreFault::new(error)))?;
    let stored = encoded(revocation)?;
    sqlx::query("DELETE FROM selo.mesh_directory_tombstones WHERE controller = $1 AND device = $2")
        .bind(revocation.controller.to_qb64())
        .bind(revocation.device.to_qb64())
        .execute(&mut **tx)
        .await
        .map_err(failed_query)?;
    sqlx::query(
        "INSERT INTO selo.mesh_directory_revocations (device, controller, record) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (device) DO UPDATE SET \
             controller = EXCLUDED.controller, record = EXCLUDED.record",
    )
    .bind(revocation.device.to_qb64())
    .bind(revocation.controller.to_qb64())
    .bind(stored)
    .execute(&mut **tx)
    .await
    .map_err(failed_query)?;
    Ok(())
}

impl Service<LoadDirectoryState, StoreFault> for PostgresMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(store: Self, load: LoadDirectoryState) -> Outcome<LoadDirectoryState, StoreFault> {
        let result = store.load().await;
        settle_pg_read(load, result)
    }
}

impl Service<PutVerifiedKel, StoreFault> for PostgresMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(store: Self, put: PutVerifiedKel) -> Outcome<PutVerifiedKel, StoreFault> {
        let result = store.put_kel(&put).await;
        settle_pg_write(put, result)
    }
}

impl Service<PutTerminalRevocation, StoreFault> for PostgresMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        store: Self,
        put: PutTerminalRevocation,
    ) -> Outcome<PutTerminalRevocation, StoreFault> {
        let result = store.put_revocation(&put).await;
        settle_pg_write(put, result)
    }
}

impl Service<PutPendingTombstone, StoreFault> for PostgresMeshDirectoryStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        store: Self,
        put: PutPendingTombstone,
    ) -> Outcome<PutPendingTombstone, StoreFault> {
        let result = store.put_tombstone(&put).await;
        settle_pg_write(put, result)
    }
}
