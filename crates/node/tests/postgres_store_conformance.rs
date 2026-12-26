//! Full conformance and lifecycle verification for `selo-node`'s PostgreSQL backend
//! (`feature = "postgres"`):
//! 1. All 16 `selo_store_conformance::receipt_store_laws!`,
//! 2. All 10 `selo_store_conformance::escrow_store_laws!`,
//! 3. All 17 `selo_store_conformance::relay_queue_laws!` + 3 `external_relay_queue_laws!`,
//! 4. All 16 `selo_store_conformance::oauth_grant_store_laws!`,
//! 5. All 6 `selo_store_conformance::mesh_directory_store_laws!`,
//! 6. Fail-closed durability defect inversions (`synchronous_commit` `off` / `local` / `remote_write` refused; `remote_apply` preserved),
//! 7. Concurrent `Barrier` race tests across receipts, escrow, and relay mailboxes,
//! 8. Full `LocalPostgresHubNode` restart persistence across `mnesis-postgres` + `selo.*`.

#![cfg(feature = "postgres")]

#[allow(
    dead_code,
    reason = "reuses shared deterministic key/custody helpers from mesh_support"
)]
mod mesh_support;

mod gateway_calls;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use bombay::actors::external::{Outcome, Service};
use bombay::ports::identity::{
    CallContext, CallerSession, OperationPermission, PrincipalAid, RuntimeSessionId,
};
use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use gateway_calls::{GatewayServices, KnownDevices, Witness};
use mesh_support::tls::{LoopbackTls, free_port};
use mesh_support::{
    GATEWAY_SEED, HUB_SEED, LoopbackDeployment, MeshPlacement, WITNESS_2_SEED, custody, infra_aid,
    infra_key,
};
use rustix::process::{Pid, Signal, kill_process};
use selo_actors::{
    EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowSlot, MailboxOwnerRefusal,
    MailboxQuotaPolicy, MailboxSenderClass, ParkEvent, ParkedEvent, PlaceReceipt, ReadReceipt,
    ReceiptCoordinate, ReceiptLookup, ReceiptPlacement, ReceiptPlacementRefusal,
    ResolveDeviceController, SoftwareWitnessSigner, StoreFault, StoreInstant,
    WitnessAdmissionPolicy, canonical_handle_claim_payload,
};
use selo_bombay::{
    EscrowCause, HandleClaim, HandleResolution, KelRangeLimit, KelRangeQuery,
    MAX_MAILBOX_FETCH_ITEMS, MailboxCursor, MailboxEnqueue, MailboxFetch, MailboxFetchLimit,
    NormalizedHandle, WitnessAck,
};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EnvelopeSaid, EventSaid, InceptionConfig, SenderAid,
    SequenceNo, Signer, SoftwareCustody, incept, interact,
};
use selo_node::postgres::{
    LocalPostgresHubNode, PostgresEscrowStore, PostgresMeshDirectoryStore, PostgresNodeDurability,
    PostgresOAuthGrantStore, PostgresReceiptStore, PostgresRelayQueue, PostgresSideTableFault,
    PostgresSideTables, start_local_postgres_hub, start_meshed_postgres_hub,
};
use selo_node::{HubNodeConfig, RoutingMode};
use selo_store_conformance::{
    StoreFixture, completed, controller, device, escrow_law_limits, event_said, frame,
    mailbox_envelope, mailbox_envelope_from, oauth_law_limits, relay_law_policy,
};
use selo_verify::{VerificationPolicy, Verifier};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tempfile::TempDir;
use tokio::sync::Barrier;

type TestOutcome = Result<(), Box<dyn Error>>;

static NEXT_DB_ID: AtomicU64 = AtomicU64::new(1);
static SHARED_SERVER: Mutex<Weak<TempPostgresServer>> = Mutex::new(Weak::new());

struct TempPostgresServer {
    _root: TempDir,
    data_dir: PathBuf,
    socket_dir: PathBuf,
}

impl TempPostgresServer {
    fn acquire() -> Result<Arc<Self>, Box<dyn Error>> {
        let mut guard = SHARED_SERVER
            .lock()
            .map_err(|_poisoned| "shared postgres server lock poisoned")?;
        if let Some(existing) = guard.upgrade() {
            return Ok(existing);
        }
        let server = Arc::new(Self::boot()?);
        *guard = Arc::downgrade(&server);
        Ok(server)
    }

    fn boot() -> Result<Self, Box<dyn Error>> {
        // Keep the Unix socket path short under /tmp on macOS (104-byte sun_path limit),
        // falling back to the sandbox TMPDIR when /tmp is read-only.
        let root = tempfile::Builder::new()
            .prefix("spg-")
            .tempdir_in("/tmp")
            .or_else(|_err| tempfile::Builder::new().prefix("spg-").tempdir())?;
        let data_dir = root.path().join("data");
        let socket_dir = root.path().join("sock");
        std::fs::create_dir_all(&socket_dir)?;

        let init = Command::new("initdb")
            .arg("-D")
            .arg(&data_dir)
            .arg("-U")
            .arg("postgres")
            .arg("-A")
            .arg("trust")
            .arg("--encoding=UTF8")
            .arg("--no-locale")
            .output()?;
        if !init.status.success() {
            return Err(format!("initdb failed: {}", String::from_utf8_lossy(&init.stderr)).into());
        }

        let opts = format!(
            "-k {} -h '' -c fsync=on -c full_page_writes=on -c synchronous_commit=on -c max_connections=256",
            socket_dir.display()
        );
        let log_file = root.path().join("postgres.log");
        let start = Command::new("pg_ctl")
            .arg("-D")
            .arg(&data_dir)
            .arg("-l")
            .arg(&log_file)
            .arg("-o")
            .arg(opts)
            .arg("-w")
            .arg("start")
            .output()?;
        if !start.status.success() {
            let log_text = std::fs::read_to_string(&log_file).unwrap_or_default();
            return Err(format!(
                "pg_ctl start failed: {} | log: {log_text}",
                String::from_utf8_lossy(&start.stderr)
            )
            .into());
        }
        Ok(Self {
            _root: root,
            data_dir,
            socket_dir,
        })
    }

    fn connect_options(&self, database: &str) -> PgConnectOptions {
        PgConnectOptions::new()
            .socket(&self.socket_dir)
            .username("postgres")
            .database(database)
    }

    async fn create_isolated_database(&self) -> Result<(String, PgPool), Box<dyn Error>> {
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(self.connect_options("postgres"))
            .await?;
        let id = NEXT_DB_ID.fetch_add(1, Ordering::Relaxed);
        let db_name = format!("selo_test_{id}");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
            .execute(&admin)
            .await?;
        admin.close().await;

        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(self.connect_options(&db_name))
            .await?;
        Ok((db_name, pool))
    }
}

impl Drop for TempPostgresServer {
    fn drop(&mut self) {
        let _ = Command::new("pg_ctl")
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-m")
            .arg("fast")
            .arg("-w")
            .arg("stop")
            .output();
    }
}

struct PgFixture<Store> {
    store: Store,
    pool: PgPool,
    server: Arc<TempPostgresServer>,
}

impl<Store> StoreFixture for PgFixture<Store> {
    type Store = Store;
    type Failure = std::io::Error;

    fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    fn retire(self) -> impl Future<Output = Result<(), std::io::Error>> {
        let Self {
            store,
            pool,
            server,
        } = self;
        drop(store);
        async move {
            pool.close().await;
            drop(server);
            Ok(())
        }
    }
}

async fn fresh_pg_receipts() -> Result<PgFixture<PostgresReceiptStore>, Box<dyn Error>> {
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());
    Ok(PgFixture {
        store: tables.receipts(),
        pool,
        server,
    })
}

async fn fresh_pg_escrow() -> Result<PgFixture<PostgresEscrowStore>, Box<dyn Error>> {
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());
    Ok(PgFixture {
        store: tables.escrow(escrow_law_limits()?),
        pool,
        server,
    })
}

async fn fresh_pg_relay() -> Result<PgFixture<PostgresRelayQueue>, Box<dyn Error>> {
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());
    Ok(PgFixture {
        store: tables.relay(relay_law_policy()),
        pool,
        server,
    })
}

async fn fresh_pg_oauth_grants() -> Result<PgFixture<PostgresOAuthGrantStore>, Box<dyn Error>> {
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());
    Ok(PgFixture {
        store: tables.oauth_grants(oauth_law_limits()),
        pool,
        server,
    })
}

async fn fresh_pg_mesh_directory() -> Result<PgFixture<PostgresMeshDirectoryStore>, Box<dyn Error>>
{
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());
    Ok(PgFixture {
        store: tables.mesh_directory(),
        pool,
        server,
    })
}

mod receipt_laws {
    use super::fresh_pg_receipts;

    selo_store_conformance::receipt_store_laws!(fresh_pg_receipts());
}

mod escrow_laws {
    use super::fresh_pg_escrow;

    selo_store_conformance::escrow_store_laws!(fresh_pg_escrow());
}

mod relay_laws {
    use super::fresh_pg_relay;

    selo_store_conformance::relay_queue_laws!(fresh_pg_relay());
}

mod external_relay_laws {
    use super::fresh_pg_relay;

    selo_store_conformance::external_relay_queue_laws!(fresh_pg_relay());
}

mod oauth_grant_laws {
    use super::fresh_pg_oauth_grants;

    selo_store_conformance::oauth_grant_store_laws!(fresh_pg_oauth_grants());
}

mod mesh_directory_laws {
    use super::fresh_pg_mesh_directory;

    selo_store_conformance::mesh_directory_store_laws!(fresh_pg_mesh_directory());
}

#[tokio::test]
async fn synchronous_commit_off_fails_closed_on_migration_and_write() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, admin_pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&admin_pool).await?;
    admin_pool.close().await;

    let unsafe_pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET synchronous_commit = off")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(server.connect_options(&db_name))
        .await?;

    let migrate_err = PostgresSideTables::migrate(&unsafe_pool)
        .await
        .err()
        .ok_or("expected migration with synchronous_commit = off to fail closed")?;
    assert!(
        matches!(
            migrate_err,
            PostgresSideTableFault::UnsafeDurability { ref setting }
                if setting == "synchronous_commit"
        ),
        "unexpected migration error: {migrate_err:?}"
    );

    let tables = PostgresSideTables::new(unsafe_pool.clone());
    let receipts = tables.receipts();
    let placement = PlaceReceipt {
        coordinate: ReceiptCoordinate {
            subject: controller(1)?,
            sn: SequenceNo::new(0),
            event_said: event_said(10)?,
        },
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA1)?,
    };
    let outcome =
        <PostgresReceiptStore as Service<PlaceReceipt, StoreFault>>::run(receipts, placement).await;
    match outcome {
        Outcome::Rejected {
            reason: ReceiptPlacementRefusal::Unavailable(fault),
            ..
        } => {
            let side_fault = fault
                .source()
                .and_then(|src| src.downcast_ref::<PostgresSideTableFault>())
                .ok_or("expected PostgresSideTableFault source")?;
            assert!(
                matches!(
                    side_fault,
                    PostgresSideTableFault::UnsafeDurability { setting }
                        if setting == "synchronous_commit"
                ),
                "unexpected side fault: {side_fault:?}"
            );
        }
        Outcome::Completed(applied) => {
            return Err(
                format!("expected fail-closed rejection, got Completed({applied:?})").into(),
            );
        }
        Outcome::Rejected { reason, .. } => {
            return Err(format!("expected Unavailable(UnsafeDurability), got {reason:?}").into());
        }
        Outcome::Uncertain { reason, .. } => {
            return Err(format!("expected pre-commit rejection, got Uncertain({reason:?})").into());
        }
    }

    unsafe_pool.close().await;
    Ok(())
}

fn assert_unsafe_synchronous_commit_fault(
    fault: &PostgresSideTableFault,
    weakened_mode: &str,
) -> TestOutcome {
    if matches!(
        fault,
        PostgresSideTableFault::UnsafeDurability { setting }
            if setting == "synchronous_commit"
    ) {
        Ok(())
    } else {
        Err(format!("unexpected fault for {weakened_mode}: {fault:?}").into())
    }
}

async fn assert_weakened_synchronous_commit_fails_closed(
    server: &TempPostgresServer,
    db_name: &str,
    weakened_mode: &str,
) -> TestOutcome {
    let statement = format!("SET synchronous_commit = {weakened_mode}");
    let weakened_pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            let sql = statement.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(sql)).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(server.connect_options(db_name))
        .await?;

    let validate_err = PostgresSideTables::validate(&weakened_pool)
        .await
        .err()
        .ok_or_else(|| format!("validate allowed synchronous_commit = {weakened_mode}"))?;
    assert_unsafe_synchronous_commit_fault(&validate_err, weakened_mode)?;

    let migrate_err = PostgresSideTables::migrate(&weakened_pool)
        .await
        .err()
        .ok_or_else(|| format!("migrate allowed synchronous_commit = {weakened_mode}"))?;
    assert_unsafe_synchronous_commit_fault(&migrate_err, weakened_mode)?;

    let tables = PostgresSideTables::new(weakened_pool.clone());
    let placement = PlaceReceipt {
        coordinate: ReceiptCoordinate {
            subject: controller(2)?,
            sn: SequenceNo::new(0),
            event_said: event_said(20)?,
        },
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA2)?,
    };
    let outcome = <PostgresReceiptStore as Service<PlaceReceipt, StoreFault>>::run(
        tables.receipts(),
        placement,
    )
    .await;
    match outcome {
        Outcome::Rejected {
            reason: ReceiptPlacementRefusal::Unavailable(fault),
            ..
        } => {
            let side_fault = fault
                .source()
                .and_then(|src| src.downcast_ref::<PostgresSideTableFault>())
                .ok_or("expected PostgresSideTableFault source")?;
            assert_unsafe_synchronous_commit_fault(side_fault, weakened_mode)?;
        }
        Outcome::Completed(applied) => {
            return Err(
                format!("expected UnsafeDurability for {weakened_mode}, got {applied:?}").into(),
            );
        }
        Outcome::Rejected { reason, .. } => {
            return Err(format!("expected Unavailable for {weakened_mode}, got {reason:?}").into());
        }
        Outcome::Uncertain { reason, .. } => {
            return Err(format!(
                "expected pre-commit rejection for {weakened_mode}, got {reason:?}"
            )
            .into());
        }
    }
    weakened_pool.close().await;
    Ok(())
}

#[tokio::test]
async fn synchronous_commit_local_and_remote_write_fail_closed_while_remote_apply_is_preserved()
-> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, admin_pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&admin_pool).await?;
    admin_pool.close().await;

    for weakened_mode in ["local", "remote_write"] {
        assert_weakened_synchronous_commit_fails_closed(&server, &db_name, weakened_mode).await?;
    }

    let remote_apply_pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET synchronous_commit = remote_apply")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(server.connect_options(&db_name))
        .await?;

    PostgresSideTables::validate(&remote_apply_pool).await?;
    let strong_tables = PostgresSideTables::new(remote_apply_pool.clone());
    let strong_placement = PlaceReceipt {
        coordinate: ReceiptCoordinate {
            subject: controller(3)?,
            sn: SequenceNo::new(0),
            event_said: event_said(30)?,
        },
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA3)?,
    };
    let placed = completed(&mut strong_tables.receipts(), strong_placement).await?;
    assert_eq!(placed, ReceiptPlacement::Stored);
    let active_mode: String =
        sqlx::query_scalar("SELECT pg_catalog.current_setting('synchronous_commit')")
            .fetch_one(&remote_apply_pool)
            .await?;
    assert_eq!(active_mode, "remote_apply");

    remote_apply_pool.close().await;
    Ok(())
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "races receipts, escrow, and relay side tables against one shared Postgres database"
)]
async fn concurrent_races_preserve_receipt_escrow_and_relay_invariants() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (_db, pool) = server.create_isolated_database().await?;
    PostgresSideTables::migrate(&pool).await?;
    let tables = PostgresSideTables::new(pool.clone());

    // 1. Receipt placement race: 6 competing events at the same (subject, sn=0) -> exactly 1 Stored.
    let receipt_barrier = Arc::new(Barrier::new(6));
    let mut receipt_tasks = Vec::new();
    for idx in 1u8..=6 {
        let store = tables.receipts();
        let barrier = Arc::clone(&receipt_barrier);
        let op = PlaceReceipt {
            coordinate: ReceiptCoordinate {
                subject: controller(7)?,
                sn: SequenceNo::new(0),
                event_said: event_said(10 + idx)?,
            },
            branch_generation: 0,
            observed_log_generation: 0,
            receipt: frame(0xB0 + idx)?,
        };
        receipt_tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            <PostgresReceiptStore as Service<PlaceReceipt, StoreFault>>::run(store, op).await
        }));
    }
    let mut stored_count = 0usize;
    let mut conflict_count = 0usize;
    for task in receipt_tasks {
        match task.await? {
            Outcome::Completed(ReceiptPlacement::Stored) => stored_count += 1,
            Outcome::Rejected {
                reason: ReceiptPlacementRefusal::OtherEventRecorded { .. },
                ..
            } => conflict_count += 1,
            Outcome::Completed(other) => {
                return Err(format!("unexpected receipt race completion: {other:?}").into());
            }
            Outcome::Rejected { reason, .. } => {
                return Err(format!("unexpected receipt race refusal: {reason:?}").into());
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(format!("unexpected receipt race uncertain: {reason:?}").into());
            }
        }
    }
    assert_eq!(stored_count, 1);
    assert_eq!(conflict_count, 5);

    // 2. Escrow global-cap race: total = 2, 6 concurrent distinct controllers -> exactly 2 Parked.
    let escrow_limits = EscrowLimits {
        per_controller: NonZeroU32::new(4).ok_or("zero quota")?,
        total: NonZeroU32::new(2).ok_or("zero cap")?,
        time_to_live: Duration::from_secs(60),
    };
    let escrow_barrier = Arc::new(Barrier::new(6));
    let mut escrow_tasks = Vec::new();
    for idx in 1u8..=6 {
        let store = tables.escrow(escrow_limits);
        let barrier = Arc::clone(&escrow_barrier);
        let op = ParkEvent {
            event: ParkedEvent {
                slot: EscrowSlot {
                    awaited: controller(20 + idx)?,
                    sn: SequenceNo::new(1),
                    event_said: event_said(40 + idx)?,
                },
                cause: EscrowCause::OutOfOrder,
                frame: frame(0xC0 + idx)?,
            },
            parked_at: StoreInstant::from_unix_millis(5_000),
        };
        escrow_tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            <PostgresEscrowStore as Service<ParkEvent, StoreFault>>::run(store, op).await
        }));
    }
    let mut parked_count = 0usize;
    let mut full_count = 0usize;
    for task in escrow_tasks {
        match task.await? {
            Outcome::Completed(EscrowParking::Parked) => parked_count += 1,
            Outcome::Rejected {
                reason: EscrowParkRefusal::EscrowFull { .. },
                ..
            } => full_count += 1,
            Outcome::Completed(other) => {
                return Err(format!("unexpected escrow race completion: {other:?}").into());
            }
            Outcome::Rejected { reason, .. } => {
                return Err(format!("unexpected escrow race refusal: {reason:?}").into());
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(format!("unexpected escrow race uncertain: {reason:?}").into());
            }
        }
    }
    assert_eq!(parked_count, 2);
    assert_eq!(full_count, 4);

    // 3. Relay mailbox enqueue race: owner budget = 2 envelopes, 5 concurrent owner envelopes ->
    //    exactly 2 Enqueued at distinct positions {1, 2}, 3 OverQuota.
    let policy = MailboxQuotaPolicy {
        owner_reserved_bytes: 120_000,
        trusted_reserved_bytes: 60_000,
        trusted_per_sender_cap_bytes: 60_000,
        open_external_bytes: 60_000,
        open_per_sender_cap_bytes: 60_000,
    };
    let relay_barrier = Arc::new(Barrier::new(5));
    let mut relay_tasks = Vec::new();
    for idx in 1u8..=5 {
        let queue = tables.relay(policy);
        let barrier = Arc::clone(&relay_barrier);
        let op = selo_actors::EnqueueEnvelope {
            envelope: mailbox_envelope(1, 70 + idx)?,
            sender_class: MailboxSenderClass::OwnerController,
        };
        relay_tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            <PostgresRelayQueue as Service<selo_actors::EnqueueEnvelope, StoreFault>>::run(
                queue, op,
            )
            .await
        }));
    }
    let mut seqs = Vec::new();
    let mut refused = 0usize;
    for task in relay_tasks {
        match task.await? {
            Outcome::Completed(receipt) => seqs.push(receipt.seq.value()),
            Outcome::Rejected {
                reason: selo_actors::RelayEnqueueRefusal::OverQuota(_),
                ..
            } => refused += 1,
            Outcome::Rejected { reason, .. } => {
                return Err(format!("unexpected relay race refusal: {reason:?}").into());
            }
            Outcome::Uncertain { reason, .. } => {
                return Err(format!("unexpected relay race uncertain: {reason:?}").into());
            }
        }
    }
    seqs.sort_unstable();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(refused, 3);

    pool.close().await;
    Ok(())
}

#[derive(Clone)]
struct StaticControllers {
    owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for StaticControllers {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        known: Self,
        operation: ResolveDeviceController,
    ) -> impl Future<Output = Outcome<ResolveDeviceController, StoreFault>> + Send + 'static {
        ready(match known.owners.get(&operation.device) {
            Some(owner) => Outcome::Completed(owner.clone()),
            None => Outcome::Rejected {
                operation,
                reason: MailboxOwnerRefusal::UnknownDevice,
            },
        })
    }
}

fn call_context_for(principal_qb64: &str) -> Result<CallContext, Box<dyn Error>> {
    let principal: PrincipalAid = principal_qb64.parse()?;
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("selo-pg-test"))
        .map_err(|err| format!("runtime id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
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

fn signed_handle_claim(
    controller_aid: &ControllerAid,
    icp_said: &EventSaid,
    user_custody: &SoftwareCustody,
    handle: &NormalizedHandle,
) -> Result<HandleClaim, Box<dyn Error>> {
    let payload = canonical_handle_claim_payload(controller_aid, handle);
    let body = said_reply(selo_actors::HANDLE_CLAIM_ROUTE, &payload, 1)?;
    let signature = user_custody.sign_indexed(&body, 0, None)?;
    let sequence = MatterBuilder::new()
        .with_code(MatterCode::Salt128)
        .with_raw(0u128.to_be_bytes().to_vec())?
        .build()?;
    let group = TransIdxSigGroups::from_groups(&[(
        MatterBuilder::new().from_qualified_base64(controller_aid.to_qb64().as_bytes())?,
        MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
        icp_said.as_said().as_matter().clone(),
        ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
    )])?;
    let mut attachments = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body;
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(HandleClaim {
        handle: handle.clone(),
        controller: controller_aid.clone(),
        root_signed_reply: CesrFrame::new(Bytes::from(wire))?,
    })
}

fn build_owner_envelope(
    recipient: &DeviceNodeAid,
    sender_aid: &SenderAid,
    tag: u8,
) -> Result<MailboxEnqueue, Box<dyn Error>> {
    let mut envelope = mailbox_envelope_from(1, 1, tag)?;
    envelope.recipient_node = recipient.clone();
    envelope.sender_aid = sender_aid.clone();
    envelope.envelope_said = EnvelopeSaid::derive(&envelope.sealed_envelope)?;
    Ok(envelope)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Postgres hub lifecycle and restart persistence test across KEL, receipts, handles, and mailboxes"
)]
async fn postgres_hub_persists_kel_receipts_handles_and_mailboxes_across_restart() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, migrate_pool) = server.create_isolated_database().await?;
    PostgresNodeDurability::migrate(&migrate_pool).await?;
    migrate_pool.close().await;

    let witness_aid = infra_aid(HUB_SEED)?;
    let user_custody = custody(0x41)?;
    let mut user = incept(
        &user_custody,
        &InceptionConfig::from_custody(&user_custody)?,
    )?;
    let user_kel_0 = Verifier::new(VerificationPolicy::standard())
        .verify_kel_stream(user.inception_frame.as_bytes())?;
    let icp_said = EventSaid::new(user_kel_0.events()[0].coordinate().said().clone());
    let user_ixn = interact(&mut user.controller, &user_custody, &user_kel_0, Vec::new())?;

    let phone_aid = device(1)?;
    let controllers = StaticControllers {
        owners: BTreeMap::from([(phone_aid.clone(), user.aid.clone())]),
    };

    let mut cfg = HubNodeConfig::standard(witness_aid);
    cfg.witness.admission = WitnessAdmissionPolicy::AcceptAnyValidEvent;
    cfg.routing = RoutingMode::DirectOnly;

    let handle = NormalizedHandle::parse("alice@selo.test")?;
    let claim = signed_handle_claim(&user.aid, &icp_said, &user_custody, &handle)?;
    let owner_sender = SenderAid::from(user.aid.clone());
    let envelope = build_owner_envelope(&phone_aid, &owner_sender, 0x55)?;

    // Boot 1: write KEL events, claim handle, enqueue mailbox envelope, then shut down cleanly.
    let pool_1 = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(server.connect_options(&db_name))
        .await?;
    let hub_1 = Box::pin(start_local_postgres_hub(
        pool_1,
        cfg.clone(),
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        controllers.clone(),
    ))
    .await?;

    let ack_0 = hub_1
        .witness_ingress()
        .submit(user.inception_frame.clone())
        .await??;
    let WitnessAck::Receipted { receipt: rct_0 } = ack_0 else {
        return Err(format!("expected receipt for sn=0, got {ack_0:?}").into());
    };
    let ack_1 = hub_1
        .witness_ingress()
        .submit(user_ixn.interaction_frame.clone())
        .await??;
    assert!(matches!(ack_1, WitnessAck::Receipted { .. }));

    let claimed = hub_1.registrar_ingress().claim_handle(claim).await??;
    assert_eq!(claimed.controller, user.aid);

    let owner_ctx = call_context_for(&owner_sender.to_qb64())?;
    let enqueued = hub_1
        .mailboxes()
        .for_key(&phone_aid)
        .enqueue(owner_ctx, phone_aid.clone(), envelope.clone())
        .await??;
    assert_eq!(enqueued.seq.value(), 1);

    hub_1.shutdown().await?;

    // Boot 2: fresh PgPool & fresh LocalPostgresHubNode over the same Postgres database!
    let pool_2 = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(server.connect_options(&db_name))
        .await?;
    let hub_2 = Box::pin(start_local_postgres_hub(
        pool_2,
        cfg,
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        controllers,
    ))
    .await?;

    // 1. KEL persisted in mnesis-postgres and serves both events.
    let range = hub_2
        .witness_ingress()
        .query_kel_range(KelRangeQuery {
            subject: user.aid.clone(),
            from_sn: SequenceNo::new(0),
            limit: KelRangeLimit::new(16)?,
        })
        .await??;
    assert_eq!(range.frames().frames().len(), 2);

    // 2. Witness receipt persisted in selo.receipts.
    let mut receipt_store = hub_2.side_tables().receipts();
    let lookup = completed(
        &mut receipt_store,
        ReadReceipt {
            coordinate: ReceiptCoordinate {
                subject: user.aid.clone(),
                sn: SequenceNo::new(0),
                event_said: icp_said,
            },
        },
    )
    .await?;
    assert_eq!(lookup, ReceiptLookup::Present { receipt: rct_0 });

    // 3. Handle claim persisted in mnesis-postgres HandleEntity.
    let resolved = hub_2.registrar_ingress().resolve_handle(handle).await??;
    assert!(matches!(
        resolved,
        HandleResolution::Claimed { record } if record.controller == user.aid
    ));

    // 4. Mailbox envelope persisted in selo.relay_envelopes.
    let phone_ctx = call_context_for(&phone_aid.to_qb64())?;
    let fetched = hub_2
        .mailboxes()
        .for_key(&phone_aid)
        .fetch_batch(
            phone_ctx,
            phone_aid.clone(),
            MailboxFetch {
                after: MailboxCursor::Start,
                limit: MailboxFetchLimit::new(MAX_MAILBOX_FETCH_ITEMS)?,
            },
        )
        .await??;
    assert_eq!(fetched.items().len(), 1);
    assert_eq!(fetched.items()[0].envelope_said, envelope.envelope_said);

    hub_2.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn unmigrated_side_tables_fail_closed_at_startup() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (_db_name, pool) = server.create_isolated_database().await?;
    // Migrate mnesis.* ONLY, intentionally omitting selo.* side tables.
    mnesis_postgres::PostgresStore::migrate(&pool).await?;
    let err = PostgresNodeDurability::from_pool(pool.clone())
        .await
        .err()
        .ok_or("expected from_pool to fail closed when selo.* side tables are absent")?;
    assert!(
        matches!(
            err,
            selo_node::postgres::PostgresStorageFault::SideTables(
                PostgresSideTableFault::CorruptRow { .. }
            )
        ),
        "unexpected error for unmigrated side tables: {err:?}"
    );
    pool.close().await;
    Ok(())
}

const NODE_BIN: &str = env!("CARGO_BIN_EXE_selo-node");
const DAEMON_DEPLOYMENT: &str = "selo-node-pg-daemon";
const DAEMON_TENANT: &str = "selo-tenant";
const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(90);
const DAEMON_EXIT_TIMEOUT: Duration = Duration::from_secs(30);
const DAEMON_POLL: Duration = Duration::from_millis(50);

/// The files a `selo-node` process over a PostgreSQL store reads, and the database it serves.
struct PgDaemonFiles {
    root: TempDir,
    store_url: String,
    seed_path: PathBuf,
    roots_path: PathBuf,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl PgDaemonFiles {
    fn prepare(server: &TempPostgresServer, db_name: &str) -> Result<Self, Box<dyn Error>> {
        let root = TempDir::new()?;
        let (ca_path, cert_path, key_path) =
            LoopbackTls::issue(0x5B)?.write_pem_files(root.path())?;
        let seed_path = root.path().join("hub.seed");
        std::fs::write(&seed_path, [HUB_SEED; 32])?;
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600))?;
        let roots_path = root.path().join("trusted-roots.txt");
        std::fs::write(
            &roots_path,
            [HUB_SEED, WITNESS_2_SEED]
                .into_iter()
                .map(|seed| infra_aid(seed).map(|aid| aid.to_qb64()))
                .collect::<Result<Vec<_>, _>>()?
                .join("\n"),
        )?;
        let socket_dir = server
            .socket_dir
            .to_str()
            .ok_or("socket directory is not UTF-8")?;
        Ok(Self {
            root,
            store_url: format!("postgres://postgres@localhost/{db_name}?host={socket_dir}"),
            seed_path,
            roots_path,
            ca_path,
            cert_path,
            key_path,
        })
    }

    fn ready_path(&self) -> PathBuf {
        self.root.path().join("ready.json")
    }

    /// `selo-node --role <role>` over the PostgreSQL store, with `extra` flags appended.
    fn command(&self, role: &str, extra: &[&str]) -> Command {
        let mut cmd = Command::new(NODE_BIN);
        cmd.args(["--role", role, "--store", &self.store_url])
            .arg("--signer-seed-file")
            .arg(&self.seed_path)
            .arg("--tls-cert")
            .arg(&self.cert_path)
            .arg("--tls-key")
            .arg(&self.key_path)
            .arg("--tls-ca")
            .arg(&self.ca_path)
            .arg("--trusted-roots-file")
            .arg(&self.roots_path)
            .args(["--deployment", DAEMON_DEPLOYMENT, "--tenant", DAEMON_TENANT])
            .arg("--ready-file")
            .arg(self.ready_path())
            .args(extra)
            .env_remove("SELO_STORE")
            .env_remove("SELO_READY_FILE")
            .env_remove("SELO_OTLP_ENDPOINT");
        cmd
    }

    /// Run `selo-node` to completion with `extra` flags on the all-roles profile.
    fn run_to_exit(&self, extra: &[&str]) -> Result<std::process::Output, Box<dyn Error>> {
        let listen = format!("127.0.0.1:{}", free_port()?);
        let hub_aid = infra_aid(HUB_SEED)?.to_qb64();
        let mut args = vec![
            "--network",
            "router",
            "--listen",
            listen.as_str(),
            "--witnesses",
            hub_aid.as_str(),
        ];
        args.extend_from_slice(extra);
        Ok(self.command("all", &args).output()?)
    }
}

/// Serve `role` from the store until it announces readiness, then stop it with `SIGTERM`
/// and require a clean exit that withdraws the readiness marker.
async fn serve_until_ready_then_terminate(
    files: &PgDaemonFiles,
    role: &str,
    extra: &[&str],
) -> TestOutcome {
    let ready = files.ready_path();
    let stderr_path = files.root.path().join(format!("{role}.stderr.log"));
    let mut child = files
        .command(role, extra)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&stderr_path)?)
        .spawn()?;
    let deadline = Instant::now()
        .checked_add(DAEMON_READY_TIMEOUT)
        .ok_or("ready deadline overflows the clock")?;
    while !ready.exists() {
        if let Some(status) = child.try_wait()? {
            let log = std::fs::read_to_string(&stderr_path)?;
            return Err(
                format!("selo-node --role {role} exited {status} before ready: {log}").into(),
            );
        }
        if Instant::now() >= deadline {
            child.kill()?;
            let _status = child.wait()?;
            let log = std::fs::read_to_string(&stderr_path)?;
            return Err(format!("selo-node --role {role} never became ready: {log}").into());
        }
        tokio::time::sleep(DAEMON_POLL).await;
    }

    let marker: serde_json::Value = serde_json::from_slice(&std::fs::read(&ready)?)?;
    assert_eq!(
        marker["aid"],
        serde_json::Value::String(infra_aid(HUB_SEED)?.to_qb64())
    );
    assert_eq!(marker["roles"], serde_json::Value::String(role.to_owned()));

    let pid = i32::try_from(child.id())?;
    kill_process(Pid::from_raw(pid).ok_or("child has no pid")?, Signal::TERM)?;
    let deadline = Instant::now()
        .checked_add(DAEMON_EXIT_TIMEOUT)
        .ok_or("exit deadline overflows the clock")?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            let _status = child.wait()?;
            return Err(format!("selo-node --role {role} ignored SIGTERM").into());
        }
        tokio::time::sleep(DAEMON_POLL).await;
    };
    let log = std::fs::read_to_string(&stderr_path)?;
    assert!(
        status.success(),
        "selo-node --role {role} exited {status}: {log}"
    );
    assert!(
        !ready.exists(),
        "selo-node --role {role} must withdraw its readiness marker on shutdown"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_validates_migrates_only_and_then_serves_every_role_from_postgres() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, pool) = server.create_isolated_database().await?;
    let files = PgDaemonFiles::prepare(&server, &db_name)?;
    let ready = files.ready_path();

    // Validate-only (the default) refuses an unmigrated database and never reports ready.
    let refused = files.run_to_exit(&[])?;
    assert_eq!(refused.status.code(), Some(1));
    let refusal = String::from_utf8(refused.stderr)?;
    assert!(
        refusal.starts_with("selo-node daemon exited with error: PostgreSQL store error:"),
        "unexpected validate-only refusal: {refusal}"
    );
    assert!(
        !ready.exists(),
        "a refused validate-only start wrote a readiness marker"
    );
    assert!(
        PostgresNodeDurability::from_pool(pool.clone())
            .await
            .is_err(),
        "validate-only must not have migrated the schema"
    );

    // Migrate-only migrates, says so, exits cleanly and never reports ready.
    let migrated = files.run_to_exit(&["--migrate-only"])?;
    assert!(
        migrated.status.success(),
        "migrate-only failed: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    assert_eq!(
        String::from_utf8(migrated.stdout)?,
        "selo-node migrated store=postgres\n"
    );
    assert!(!ready.exists(), "migrate-only wrote a readiness marker");
    PostgresNodeDurability::from_pool(pool.clone())
        .await?
        .close()
        .await;

    // Migrate-only twice is idempotent.
    let remigrated = files.run_to_exit(&["--migrate-only"])?;
    assert!(
        remigrated.status.success(),
        "second migrate-only failed: {}",
        String::from_utf8_lossy(&remigrated.stderr)
    );
    pool.close().await;

    // Validate-only now accepts the migrated schema and serves every role profile.
    let hub_aid = infra_aid(HUB_SEED)?.to_qb64();
    let witness_aid = infra_aid(WITNESS_2_SEED)?.to_qb64();
    let all_listen = format!("127.0.0.1:{}", free_port()?);
    serve_until_ready_then_terminate(
        &files,
        "all",
        &[
            "--network",
            "router",
            "--listen",
            &all_listen,
            "--witnesses",
            &hub_aid,
        ],
    )
    .await?;
    let hub_listen = format!("127.0.0.1:{}", free_port()?);
    serve_until_ready_then_terminate(
        &files,
        "registrar,relay",
        &[
            "--network",
            "peer",
            "--listen",
            &hub_listen,
            "--witnesses",
            &witness_aid,
        ],
    )
    .await?;
    let witness_listen = format!("127.0.0.1:{}", free_port()?);
    serve_until_ready_then_terminate(
        &files,
        "witness",
        &["--network", "peer", "--listen", &witness_listen],
    )
    .await?;
    drop(server);
    Ok(())
}

/// A migration runs beside a node that may be serving, whose marker is not its to remove.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_only_leaves_the_readiness_marker_of_a_serving_node() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, pool) = server.create_isolated_database().await?;
    let files = PgDaemonFiles::prepare(&server, &db_name)?;
    std::fs::write(files.ready_path(), b"the marker of a serving node")?;

    let migrated = files.run_to_exit(&["--migrate-only"])?;
    assert!(
        migrated.status.success(),
        "migrate-only failed: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    let kept = std::fs::read(files.ready_path())?;
    assert_eq!(kept, b"the marker of a serving node");
    pool.close().await;
    drop(server);
    Ok(())
}

/// A database can acknowledge commits early by default. The daemon chooses the durability of
/// its own sessions, so it migrates and serves such a database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_migrates_and_serves_a_database_that_commits_weakly_by_default() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let (db_name, pool) = server.create_isolated_database().await?;
    let files = PgDaemonFiles::prepare(&server, &db_name)?;
    for setting in ["off", "local", "remote_write"] {
        let weaken = format!("ALTER DATABASE {db_name} SET synchronous_commit = {setting}");
        sqlx::query(sqlx::AssertSqlSafe(weaken))
            .execute(&pool)
            .await?;
        let migrated = files.run_to_exit(&["--migrate-only"])?;
        assert!(
            migrated.status.success(),
            "migrate-only failed over synchronous_commit = {setting}: {}",
            String::from_utf8_lossy(&migrated.stderr)
        );
    }
    pool.close().await;

    let listen = format!("127.0.0.1:{}", free_port()?);
    serve_until_ready_then_terminate(
        &files,
        "witness",
        &["--network", "peer", "--listen", &listen],
    )
    .await?;
    drop(server);
    Ok(())
}

/// A migrated database of its own, and a hub's configuration for serving the gateway.
async fn migrated_pool(server: &TempPostgresServer) -> Result<PgPool, Box<dyn Error>> {
    let (_db_name, pool) = server.create_isolated_database().await?;
    PostgresNodeDurability::migrate(&pool).await?;
    Ok(pool)
}

fn config_serving_the_gateway(seed: u8) -> Result<HubNodeConfig, Box<dyn Error>> {
    let mut config = HubNodeConfig::standard(infra_aid(seed)?);
    config.gateway.gateway_aids = BTreeSet::from([infra_aid(GATEWAY_SEED)?]);
    Ok(config)
}

async fn local_hub(
    server: &TempPostgresServer,
    seed: u8,
) -> Result<LocalPostgresHubNode, Box<dyn Error>> {
    Ok(Box::pin(start_local_postgres_hub(
        migrated_pool(server).await?,
        config_serving_the_gateway(seed)?,
        SoftwareWitnessSigner::new(infra_key(seed)?)?,
        known_devices()?,
    ))
    .await?)
}

fn known_devices() -> Result<KnownDevices, Box<dyn Error>> {
    Ok(KnownDevices {
        owners: BTreeMap::from([(device(1)?, controller(1)?)]),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_hubs_serve_transaction_logs_oauth_grants_and_external_mail() -> TestOutcome {
    let server = TempPostgresServer::acquire()?;
    let local = local_hub(&server, WITNESS_2_SEED).await?;
    let deployment = LoopbackDeployment::establish()?;
    let meshed = Box::pin(start_meshed_postgres_hub(
        migrated_pool(&server).await?,
        config_serving_the_gateway(HUB_SEED)?,
        deployment.infra_mesh(HUB_SEED, MeshPlacement::Listening)?,
        SoftwareWitnessSigner::new(infra_key(HUB_SEED)?)?,
        known_devices()?,
    ))
    .await?;
    let local_witness = Witness {
        aid: infra_aid(WITNESS_2_SEED)?,
        ingress: local.witness_ingress(),
    };
    let meshed_witness = Witness {
        aid: infra_aid(HUB_SEED)?,
        ingress: meshed.witness_ingress(),
    };

    let of_the_local_hub = GatewayServices {
        witness: local_witness.clone(),
        other_witness: meshed_witness.clone(),
        registry: local.tel_registry_ingress(),
        oauth: local.oauth_grant_ingress(),
        mailboxes: local.mailboxes(),
        device: device(1)?,
        owner: controller(1)?,
    };
    let _revoked = Box::pin(of_the_local_hub.drive()).await?;
    let of_the_meshed_hub = GatewayServices {
        witness: meshed_witness,
        other_witness: local_witness,
        registry: meshed.tel_registry_ingress(),
        oauth: meshed.oauth_grant_ingress(),
        mailboxes: meshed.mailboxes(),
        device: device(1)?,
        owner: controller(1)?,
    };
    let _revoked = Box::pin(of_the_meshed_hub.drive()).await?;

    Box::pin(meshed.shutdown()).await?;
    Box::pin(local.shutdown()).await?;
    drop(server);
    Ok(())
}
