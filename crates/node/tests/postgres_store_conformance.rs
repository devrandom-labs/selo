//! Full conformance and lifecycle verification for `selo-node`'s PostgreSQL backend
//! (`feature = "postgres"`):
//! 1. All 16 `selo_store_conformance::receipt_store_laws!`,
//! 2. All 10 `selo_store_conformance::escrow_store_laws!`,
//! 3. All 16 `selo_store_conformance::relay_queue_laws!`,
//! 4. Fail-closed durability defect inversion (`synchronous_commit = off` refused),
//! 5. Concurrent `Barrier` race tests across receipts, escrow, and relay mailboxes,
//! 6. Full `LocalPostgresHubNode` restart persistence across `mnesis-postgres` + `selo.*`.

#![cfg(feature = "postgres")]

#[allow(
    dead_code,
    reason = "reuses shared deterministic key/custody helpers from mesh_support"
)]
mod mesh_support;

use std::collections::BTreeMap;
use std::error::Error;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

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
use mesh_support::{HUB_SEED, custody, infra_aid, infra_key};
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
    PostgresEscrowStore, PostgresNodeDurability, PostgresReceiptStore, PostgresRelayQueue,
    PostgresSideTableFault, PostgresSideTables, start_local_postgres_hub,
};
use selo_node::{HubNodeConfig, RoutingMode};
use selo_store_conformance::{
    StoreFixture, completed, controller, device, escrow_law_limits, event_said, frame,
    mailbox_envelope, mailbox_envelope_from, relay_law_policy,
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
