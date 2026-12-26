//! PostgreSQL-backed durable storage and side tables for cloud `selo-node` deployments
//! (`feature = "postgres"`).
//!
//! Pairs [`mnesis_postgres::PostgresStore`] (all four Mnesis aggregates with isolated
//! stream families, native backend snapshots, and
//! [`bombay::durable::StoreFaultEscalation::FailClosedShutdown`]) with relational
//! PostgreSQL side tables in the dedicated `selo` schema ([`PostgresReceiptStore`],
//! [`PostgresEscrowStore`], [`PostgresRelayQueue`]).
//!
//! Every write transaction verifies that PostgreSQL durability settings hold before
//! committing (`fsync` and `full_page_writes` on, `synchronous_commit` either `on` or
//! `remote_apply`), and surfaces any commit failure as
//! [`bombay::actors::external::Outcome::Uncertain`].

mod escrow;
mod hub;
mod mesh_directory;
mod meshed;
mod oauth_grants;
mod receipts;
mod relay;
mod roles;

use bombay::actors::external::Outcome;
use bombay::behavior::OwnedItem;
use bombay::durable::{StoreConfig, StoreFaultEscalation};
use bombay::ports::identity::IdentityNameError;
use bytes::Bytes;
use mnesis_postgres::{PostgresError, PostgresStore};
use mnesis_store::Store;
use selo_actors::{
    CborFault, EscrowLimits, KelCborCodec, MailboxQuotaPolicy, MailboxUsageUndercounted,
    OAuthGrantLimits, StoreFault,
};
use selo_bombay::MailboxBatchError;
use selo_core::CesrFrame;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

pub use self::escrow::PostgresEscrowStore;
pub use self::hub::{
    LocalPostgresHubNode, MeshedPostgresHubNode, PostgresHubShutdownError, PostgresHubStartupError,
    start_local_postgres_hub, start_meshed_postgres_hub,
};
pub use self::mesh_directory::PostgresMeshDirectoryStore;
pub use self::meshed::{PostgresRoleNode, start_meshed_postgres_hub_with_directory};
use self::oauth_grants::OAUTH_GRANT_DDL;
pub use self::oauth_grants::PostgresOAuthGrantStore;
pub use self::receipts::PostgresReceiptStore;
pub use self::relay::PostgresRelayQueue;
pub use self::roles::{start_meshed_postgres_service_hub, start_meshed_postgres_witness};

/// Failure executing a PostgreSQL side-table query or validating stored records.
#[derive(Debug, thiserror::Error)]
pub enum PostgresSideTableFault {
    /// A PostgreSQL query, pool acquisition, or transaction failed.
    #[error("PostgreSQL side-table query failed")]
    Sqlx(#[from] sqlx::Error),
    /// PostgreSQL durability settings were weakened (`fsync` or `full_page_writes` off, or
    /// `synchronous_commit` in a mode other than `on` or `remote_apply`).
    #[error("PostgreSQL durability setting `{setting}` is weakened; refusing unsafe commit")]
    UnsafeDurability {
        /// Name of the disabled PostgreSQL durability setting.
        setting: String,
    },
    /// A stored row failed structural decoding or constraint validation.
    #[error("corrupt PostgreSQL side-table row: {detail}")]
    CorruptRow {
        /// Diagnostic description of the invalid column value.
        detail: String,
    },
    /// A stored CBOR payload failed decoding.
    #[error("stored CBOR side-table payload failed decoding")]
    Record(#[source] CborFault),
    /// The envelopes queued in a mailbox do not form a valid relay batch.
    #[error("the queued envelopes are not a batch a relay may send")]
    Batch(#[source] MailboxBatchError),
    /// A mailbox holds an envelope whose bytes its stored byte counters do not include.
    #[error("a mailbox holds an envelope its counts of held bytes do not include")]
    MailboxUndercounted(#[source] MailboxUsageUndercounted),
    /// A count of rows does not fit the integer it is answered as.
    #[error("a count of side-table rows overflowed")]
    CountOverflow,
    /// The escrow's count of parked events underflowed relative to deleted rows.
    #[error("the escrow holds an event its count of {counted} does not include")]
    EscrowUndercounted {
        /// The count recorded in `selo.escrow_meta`.
        counted: u64,
    },
    /// The escrow's count of parked events cannot grow further.
    #[error("the escrow's count of parked events cannot grow past {counted}")]
    EscrowCountExhausted {
        /// The count recorded in `selo.escrow_meta`.
        counted: u64,
    },
}

/// Failure migrating, opening, or closing a node's PostgreSQL durable storage.
#[derive(Debug, thiserror::Error)]
pub enum PostgresStorageFault {
    /// Opening, migrating, or validating the Mnesis PostgreSQL event store failed.
    #[error("Mnesis PostgreSQL event store failed: {0}")]
    EventStore(#[from] Box<PostgresError>),
    /// Migrating or validating the companion PostgreSQL side tables failed.
    #[error("PostgreSQL side tables failed: {0}")]
    SideTables(#[from] PostgresSideTableFault),
    /// An aggregate stream family name was rejected by Bombay's protocol-name rules.
    #[error("invalid aggregate stream family name: {0:?}")]
    FamilyName(IdentityNameError),
}

/// Why a PostgreSQL side-table write stopped.
pub(crate) enum PgWriteHalt<Refusal> {
    /// Nothing was committed.
    Refused(Refusal),
    /// The commit call itself failed; PostgreSQL may have applied the transaction.
    Unsure(StoreFault),
}

pub(crate) fn pg_refused_before_commit<Refusal: From<StoreFault>>(
    fault: PostgresSideTableFault,
) -> PgWriteHalt<Refusal> {
    PgWriteHalt::Refused(Refusal::from(StoreFault::new(fault)))
}

pub(crate) fn settle_pg_read<Operation>(
    operation: Operation,
    result: Result<Operation::Accepted, PostgresSideTableFault>,
) -> Outcome<Operation, StoreFault>
where
    Operation: OwnedItem<Rejection = StoreFault>,
{
    match result {
        Ok(value) => Outcome::Completed(value),
        Err(fault) => Outcome::Rejected {
            operation,
            reason: StoreFault::new(fault),
        },
    }
}

pub(crate) fn settle_pg_write<Operation>(
    operation: Operation,
    result: Result<Operation::Accepted, PgWriteHalt<Operation::Rejection>>,
) -> Outcome<Operation, StoreFault>
where
    Operation: OwnedItem,
{
    match result {
        Ok(applied) => Outcome::Completed(applied),
        Err(PgWriteHalt::Refused(reason)) => Outcome::Rejected { operation, reason },
        Err(PgWriteHalt::Unsure(reason)) => Outcome::Uncertain { operation, reason },
    }
}

/// Begin a read-write transaction explicitly pinned to `READ COMMITTED` so concurrent
/// `FOR UPDATE` row locks never see stale `REPEATABLE READ` snapshots during pruning.
pub(crate) async fn begin_read_committed(
    pool: &PgPool,
) -> Result<Transaction<'_, Postgres>, PostgresSideTableFault> {
    Ok(pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE")
        .await?)
}

/// Fail-closed check: refuses commits whenever PostgreSQL disables `fsync` or
/// `full_page_writes`, or runs `synchronous_commit` in any mode but `on` and `remote_apply`.
///
/// `off` acknowledges a commit before it is flushed to the primary's disk. `local` waits for
/// that flush but for no synchronous standby, and `remote_write` for the standby to have
/// received the commit but not flushed it (PostgreSQL manual, section 19.5.1,
/// `synchronous_commit`). A receipt signed after such a commit could outlive the event in a
/// crash of the primary, or in a failover to a standby that lost it.
pub(crate) async fn validate_durability(
    connection: &mut PgConnection,
) -> Result<(), PostgresSideTableFault> {
    let unsafe_setting: Option<String> = sqlx::query_scalar(
        "SELECT CASE \
         WHEN pg_catalog.current_setting('fsync') OPERATOR(pg_catalog.=) 'off' THEN 'fsync' \
         WHEN pg_catalog.current_setting('full_page_writes') OPERATOR(pg_catalog.=) 'off' THEN 'full_page_writes' \
         WHEN pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN 'synchronous_commit' \
         END",
    )
    .fetch_one(connection)
    .await?;
    if let Some(setting) = unsafe_setting {
        return Err(PostgresSideTableFault::UnsafeDurability { setting });
    }
    Ok(())
}

/// Verify durability settings inside `tx` and commit; a failure during `COMMIT` itself
/// settles as [`PgWriteHalt::Unsure`] because the server may have already persisted it.
pub(crate) async fn commit_durable<Refusal: From<StoreFault>>(
    mut tx: Transaction<'_, Postgres>,
) -> Result<(), PgWriteHalt<Refusal>> {
    validate_durability(&mut tx)
        .await
        .map_err(pg_refused_before_commit)?;
    tx.commit()
        .await
        .map_err(|err| PgWriteHalt::Unsure(StoreFault::new(PostgresSideTableFault::Sqlx(err))))
}

pub(crate) const fn u128_be(value: u128) -> [u8; 16] {
    value.to_be_bytes()
}

pub(crate) const fn u64_be(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

pub(crate) fn parse_u128_be(bytes: &[u8]) -> Result<u128, PostgresSideTableFault> {
    let array: [u8; 16] = bytes
        .try_into()
        .map_err(|_len| PostgresSideTableFault::CorruptRow {
            detail: format!(
                "expected 16-byte big-endian u128, found {} bytes",
                bytes.len()
            ),
        })?;
    Ok(u128::from_be_bytes(array))
}

pub(crate) fn parse_u64_be(bytes: &[u8]) -> Result<u64, PostgresSideTableFault> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_len| PostgresSideTableFault::CorruptRow {
            detail: format!(
                "expected 8-byte big-endian u64, found {} bytes",
                bytes.len()
            ),
        })?;
    Ok(u64::from_be_bytes(array))
}

pub(crate) fn parse_cesr_frame(raw: Vec<u8>) -> Result<CesrFrame, PostgresSideTableFault> {
    CesrFrame::new(Bytes::from(raw)).map_err(|err| PostgresSideTableFault::CorruptRow {
        detail: format!("invalid stored CESR frame: {err}"),
    })
}

/// The schema of the mesh directory tables.
const MESH_DIRECTORY_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS selo.mesh_directory_kels ( \
         subject TEXT PRIMARY KEY, \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.mesh_directory_revocations ( \
         device TEXT PRIMARY KEY, \
         controller TEXT NOT NULL, \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.mesh_directory_tombstones ( \
         controller TEXT NOT NULL, \
         device TEXT NOT NULL, \
         PRIMARY KEY (controller, device) \
     )",
];

const SIDE_TABLE_DDL: &[&str] = &[
    "CREATE SCHEMA IF NOT EXISTS selo",
    "CREATE TABLE IF NOT EXISTS selo.receipt_generations ( \
         subject TEXT PRIMARY KEY, \
         branch_gen_be BYTEA NOT NULL CHECK (octet_length(branch_gen_be) = 8) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.receipts ( \
         subject TEXT NOT NULL, \
         sn_be BYTEA NOT NULL CHECK (octet_length(sn_be) = 16), \
         branch_gen_be BYTEA NOT NULL CHECK (octet_length(branch_gen_be) = 8), \
         event_said TEXT NOT NULL, \
         receipt BYTEA NOT NULL CHECK (octet_length(receipt) > 0), \
         PRIMARY KEY (subject, sn_be) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.escrow_meta ( \
         singleton SMALLINT PRIMARY KEY CHECK (singleton = 1), \
         parked_count BIGINT NOT NULL CHECK (parked_count >= 0) \
     )",
    "INSERT INTO selo.escrow_meta (singleton, parked_count) VALUES (1, 0) \
     ON CONFLICT (singleton) DO NOTHING",
    "CREATE TABLE IF NOT EXISTS selo.escrow ( \
         awaited TEXT NOT NULL, \
         sn_be BYTEA NOT NULL CHECK (octet_length(sn_be) = 16), \
         event_said TEXT NOT NULL, \
         cause SMALLINT NOT NULL CHECK (cause IN (0, 1, 2)), \
         frame BYTEA NOT NULL CHECK (octet_length(frame) > 0), \
         parked_at_be BYTEA NOT NULL CHECK (octet_length(parked_at_be) = 8), \
         PRIMARY KEY (awaited, sn_be, event_said) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_escrow_parked_at_idx ON selo.escrow (parked_at_be)",
    "CREATE TABLE IF NOT EXISTS selo.relay_mailboxes ( \
         recipient TEXT PRIMARY KEY, \
         next_seq_be BYTEA NULL CHECK ( \
             next_seq_be IS NULL OR \
             (octet_length(next_seq_be) = 8 AND next_seq_be <> '\\x0000000000000000'::bytea) \
         ), \
         owner_bytes BIGINT NOT NULL CHECK (owner_bytes >= 0), \
         trusted_bytes BIGINT NOT NULL CHECK (trusted_bytes >= 0), \
         open_bytes BIGINT NOT NULL CHECK (open_bytes >= 0) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.relay_senders ( \
         recipient TEXT NOT NULL, \
         sender_class SMALLINT NOT NULL CHECK (sender_class IN (0, 1, 2)), \
         sender_aid TEXT NOT NULL, \
         held_bytes BIGINT NOT NULL CHECK (held_bytes >= 0), \
         PRIMARY KEY (recipient, sender_class, sender_aid) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.relay_envelopes ( \
         recipient TEXT NOT NULL, \
         seq_be BYTEA NOT NULL CHECK ( \
             octet_length(seq_be) = 8 AND seq_be <> '\\x0000000000000000'::bytea \
         ), \
         envelope_said TEXT NOT NULL, \
         sender_class SMALLINT NOT NULL CHECK (sender_class IN (0, 1, 2)), \
         sender_aid TEXT NOT NULL, \
         sealed_len BIGINT NOT NULL CHECK (sealed_len >= 0), \
         item_cbor BYTEA NOT NULL CHECK (octet_length(item_cbor) > 0), \
         PRIMARY KEY (recipient, seq_be), \
         UNIQUE (recipient, envelope_said) \
     )",
    "CREATE TABLE IF NOT EXISTS selo.relay_external_replays ( \
         recipient TEXT NOT NULL, \
         exn_said TEXT NOT NULL, \
         first_envelope_said TEXT NOT NULL, \
         first_seq_be BYTEA NOT NULL CHECK ( \
             octet_length(first_seq_be) = 8 AND first_seq_be <> '\\x0000000000000000'::bytea \
         ), \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         PRIMARY KEY (recipient, exn_said) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_relay_external_replays_expiry_idx \
     ON selo.relay_external_replays (expires_at_be)",
];

/// Companion relational side tables (`selo.*`) backed by a shared PostgreSQL [`PgPool`].
#[derive(Clone)]
pub struct PostgresSideTables {
    pool: PgPool,
}

impl PostgresSideTables {
    /// Install the `selo` side-table schema idempotently under an administrative pool,
    /// verifying PostgreSQL durability settings before committing.
    ///
    /// # Errors
    /// Returns [`PostgresSideTableFault`] if durability validation or DDL execution fails.
    pub async fn migrate(pool: &PgPool) -> Result<(), PostgresSideTableFault> {
        let mut tx = pool.begin().await?;
        validate_durability(&mut tx).await?;
        // Serialize concurrent DDL migrations cleanly across processes.
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(7304192837465)")
            .execute(&mut *tx)
            .await?;
        for statement in SIDE_TABLE_DDL
            .iter()
            .chain(MESH_DIRECTORY_DDL)
            .chain(OAUTH_GRANT_DDL)
        {
            sqlx::query(*statement).execute(&mut *tx).await?;
        }
        validate_durability(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Verify PostgreSQL durability settings and confirm every required `selo.*`
    /// side table and singleton row exists before runtime startup.
    ///
    /// # Errors
    /// Returns [`PostgresSideTableFault`] if durability is weakened or the `selo.*`
    /// schema has not been migrated.
    pub async fn validate(pool: &PgPool) -> Result<(), PostgresSideTableFault> {
        let mut conn = pool.acquire().await?;
        validate_durability(&mut conn).await?;
        let tables_present: bool = sqlx::query_scalar(
            "SELECT \
             pg_catalog.to_regclass('selo.receipt_generations') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.receipts') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.escrow_meta') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.escrow') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.relay_mailboxes') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.relay_senders') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.relay_envelopes') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.relay_external_replays') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.mesh_directory_kels') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.mesh_directory_revocations') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.mesh_directory_tombstones') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_par') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_auth_codes') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_challenges') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_dpop_jtis') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_device_flows') IS NOT NULL AND \
             pg_catalog.to_regclass('selo.oauth_vlei_presentations') IS NOT NULL",
        )
        .fetch_one(&mut *conn)
        .await?;
        if !tables_present {
            return Err(PostgresSideTableFault::CorruptRow {
                detail: String::from(
                    "selo side-table schema is not migrated; run PostgresSideTables::migrate first",
                ),
            });
        }
        let escrow_seeded: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM selo.escrow_meta WHERE singleton = 1)")
                .fetch_one(&mut *conn)
                .await?;
        if !escrow_seeded {
            return Err(PostgresSideTableFault::CorruptRow {
                detail: String::from("selo.escrow_meta singleton row is missing"),
            });
        }
        Ok(())
    }

    /// Wrap an already-migrated PostgreSQL pool.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying PostgreSQL connection pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Witness receipt store backed by `selo.receipts` + `selo.receipt_generations`.
    #[must_use]
    pub fn receipts(&self) -> PostgresReceiptStore {
        PostgresReceiptStore::new(self.pool.clone())
    }

    /// Witness escrow store backed by `selo.escrow` + `selo.escrow_meta`.
    #[must_use]
    pub fn escrow(&self, limits: EscrowLimits) -> PostgresEscrowStore {
        PostgresEscrowStore::new(self.pool.clone(), limits)
    }

    /// Relay device mailbox queue backed by `selo.relay_*` tables.
    #[must_use]
    pub fn relay(&self, policy: MailboxQuotaPolicy) -> PostgresRelayQueue {
        PostgresRelayQueue::new(self.pool.clone(), policy)
    }

    /// The hub's short-lived authorization records, bounded by `limits`.
    #[must_use]
    pub fn oauth_grants(&self, limits: OAuthGrantLimits) -> PostgresOAuthGrantStore {
        PostgresOAuthGrantStore::new(self.pool.clone(), limits)
    }

    /// The node's verified mesh key directory and terminal device revocations.
    #[must_use]
    pub fn mesh_directory(&self) -> PostgresMeshDirectoryStore {
        PostgresMeshDirectoryStore::new(self.pool.clone())
    }
}

/// Opened PostgreSQL durable event store (`mnesis-postgres`) and companion side tables
/// (`selo.*`) of one cloud `selo-node`.
#[derive(Clone)]
pub struct PostgresNodeDurability {
    events: PostgresStore,
    side_tables: PostgresSideTables,
}

impl PostgresNodeDurability {
    /// Run explicit schema migrations for both `mnesis.*` and `selo.*`.
    ///
    /// # Errors
    /// Returns [`PostgresStorageFault`] if either schema migration or durability check fails.
    pub async fn migrate(pool: &PgPool) -> Result<(), PostgresStorageFault> {
        PostgresStore::migrate(pool).await.map_err(Box::new)?;
        PostgresSideTables::migrate(pool).await?;
        Ok(())
    }

    /// Open both durable stores over an already-migrated `pool`.
    ///
    /// # Errors
    /// Returns [`PostgresStorageFault`] if `pool` has fewer than 2 connections, durability
    /// validation fails, or either `mnesis.*` or `selo.*` schema validation fails.
    pub async fn from_pool(pool: PgPool) -> Result<Self, PostgresStorageFault> {
        PostgresSideTables::validate(&pool).await?;
        let events = PostgresStore::from_pool(pool.clone())
            .await
            .map_err(Box::new)?;
        let side_tables = PostgresSideTables::new(pool);
        Ok(Self {
            events,
            side_tables,
        })
    }

    /// Event store handle backed by `mnesis-postgres`.
    #[must_use]
    pub const fn events(&self) -> &PostgresStore {
        &self.events
    }

    /// Companion PostgreSQL side tables (receipts, escrow, relay mailboxes).
    #[must_use]
    pub const fn side_tables(&self) -> &PostgresSideTables {
        &self.side_tables
    }

    /// Raw event store handle read by transaction event log registries.
    #[must_use]
    pub fn event_store(&self) -> Store<PostgresStore> {
        Store::new(self.events.clone())
    }

    /// Build Bombay's [`StoreConfig`] with [`KelCborCodec`] and
    /// [`StoreFaultEscalation::FailClosedShutdown`].
    #[must_use]
    pub fn store_config(&self) -> StoreConfig<PostgresStore, KelCborCodec> {
        StoreConfig::new(Store::new(self.events.clone()))
            .codec(KelCborCodec::default())
            .fault_escalation(StoreFaultEscalation::FailClosedShutdown)
    }

    /// Drop store handles and close the shared PostgreSQL connection pool cleanly.
    pub async fn close(self) {
        let Self {
            events,
            side_tables,
        } = self;
        let pool = side_tables.pool().clone();
        drop(events);
        drop(side_tables);
        pool.close().await;
    }
}
