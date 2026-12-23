//! Witness escrow side table backed by PostgreSQL (`selo.escrow` + `selo.escrow_meta`),
//! enforcing per-controller quota, half-quota `UnanchoredDelegation` cap, global cap,
//! ascending `(sn, event_said)` reads, atomic release, and TTL expiry eviction.

use std::num::NonZeroU32;

use bombay::actors::external::{Outcome, Service};
use selo_actors::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EvictExpired, ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked, StoreFault,
};
use selo_bombay::EscrowCause;
use selo_core::{ControllerAid, EventSaid, SequenceNo};
use sqlx::{PgPool, Postgres, Transaction};

use super::{
    PgWriteHalt, PostgresSideTableFault, commit_durable, parse_cesr_frame, parse_u128_be,
    pg_refused_before_commit, settle_pg_read, settle_pg_write, u64_be, u128_be,
};

const CAUSE_OUT_OF_ORDER: i16 = 0;
const CAUSE_PARTIAL_SIGNATURES: i16 = 1;
const CAUSE_UNANCHORED_DELEGATION: i16 = 2;

const fn encode_cause(cause: EscrowCause) -> i16 {
    match cause {
        EscrowCause::OutOfOrder => CAUSE_OUT_OF_ORDER,
        EscrowCause::PartialSignatures => CAUSE_PARTIAL_SIGNATURES,
        EscrowCause::UnanchoredDelegation => CAUSE_UNANCHORED_DELEGATION,
    }
}

fn decode_cause(raw: i16) -> Result<EscrowCause, PostgresSideTableFault> {
    match raw {
        CAUSE_OUT_OF_ORDER => Ok(EscrowCause::OutOfOrder),
        CAUSE_PARTIAL_SIGNATURES => Ok(EscrowCause::PartialSignatures),
        CAUSE_UNANCHORED_DELEGATION => Ok(EscrowCause::UnanchoredDelegation),
        other => Err(PostgresSideTableFault::CorruptRow {
            detail: format!("unknown stored escrow cause code {other}"),
        }),
    }
}

fn unanchored_delegation_cap(per_controller: NonZeroU32) -> NonZeroU32 {
    NonZeroU32::new(per_controller.get() / 2).unwrap_or(NonZeroU32::MIN)
}

fn reaches(held: u64, limit: NonZeroU32) -> bool {
    held >= u64::from(limit.get())
}

#[derive(sqlx::FromRow)]
struct EscrowRow {
    awaited: String,
    sn_be: Vec<u8>,
    event_said: String,
    cause: i16,
    frame: Vec<u8>,
}

async fn lock_escrow_count(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<u64, PostgresSideTableFault> {
    let raw: i64 = sqlx::query_scalar(
        "SELECT parked_count FROM selo.escrow_meta WHERE singleton = 1 FOR UPDATE",
    )
    .fetch_one(&mut **tx)
    .await?;
    u64::try_from(raw).map_err(|_neg| PostgresSideTableFault::CorruptRow {
        detail: format!("negative escrow parked_count {raw}"),
    })
}

async fn write_escrow_count(
    tx: &mut Transaction<'_, Postgres>,
    count: u64,
) -> Result<(), PostgresSideTableFault> {
    let stored = i64::try_from(count)
        .map_err(|_ovf| PostgresSideTableFault::EscrowCountExhausted { counted: count })?;
    sqlx::query("UPDATE selo.escrow_meta SET parked_count = $1 WHERE singleton = 1")
        .bind(stored)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Witness escrow store persisted in PostgreSQL (`selo.escrow`).
#[derive(Clone)]
pub struct PostgresEscrowStore {
    pool: PgPool,
    limits: EscrowLimits,
}

impl PostgresEscrowStore {
    pub(crate) const fn new(pool: PgPool, limits: EscrowLimits) -> Self {
        Self { pool, limits }
    }

    async fn park(
        &self,
        parking: &ParkEvent,
    ) -> Result<EscrowParking, PgWriteHalt<EscrowParkRefusal>> {
        let slot = &parking.event.slot;
        let awaited = slot.awaited.to_qb64();
        let sn_bytes = u128_be(slot.sn.value());
        let said = slot.event_said.to_qb64();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let in_all = lock_escrow_count(&mut tx)
            .await
            .map_err(pg_refused_before_commit)?;

        let already_parked: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM selo.escrow \
                 WHERE awaited = $1 AND sn_be = $2 AND event_said = $3 \
             )",
        )
        .bind(&awaited)
        .bind(sn_bytes.as_slice())
        .bind(&said)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        if already_parked {
            return Ok(EscrowParking::AlreadyParked);
        }

        let under_controller_raw: i64 =
            sqlx::query_scalar("SELECT count(*) FROM selo.escrow WHERE awaited = $1")
                .bind(&awaited)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let under_controller = u64::try_from(under_controller_raw).map_err(|_neg| {
            pg_refused_before_commit(PostgresSideTableFault::CorruptRow {
                detail: format!("negative controller escrow count {under_controller_raw}"),
            })
        })?;
        if reaches(under_controller, self.limits.per_controller) {
            return Err(PgWriteHalt::Refused(
                EscrowParkRefusal::ControllerQuotaExceeded {
                    limit: self.limits.per_controller,
                },
            ));
        }

        if parking.event.cause == EscrowCause::UnanchoredDelegation {
            let delegated_raw: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM selo.escrow WHERE awaited = $1 AND cause = $2",
            )
            .bind(&awaited)
            .bind(CAUSE_UNANCHORED_DELEGATION)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
            let delegated = u64::try_from(delegated_raw).map_err(|_neg| {
                pg_refused_before_commit(PostgresSideTableFault::CorruptRow {
                    detail: format!("negative delegated escrow count {delegated_raw}"),
                })
            })?;
            let cap = unanchored_delegation_cap(self.limits.per_controller);
            if reaches(delegated, cap) {
                return Err(PgWriteHalt::Refused(
                    EscrowParkRefusal::ControllerQuotaExceeded { limit: cap },
                ));
            }
        }

        if reaches(in_all, self.limits.total) {
            return Err(PgWriteHalt::Refused(EscrowParkRefusal::EscrowFull {
                limit: self.limits.total,
            }));
        }
        let grown = in_all
            .checked_add(1)
            .ok_or(PostgresSideTableFault::EscrowCountExhausted { counted: in_all })
            .map_err(pg_refused_before_commit)?;

        let parked_at_bytes = u64_be(parking.parked_at.unix_millis());
        sqlx::query(
            "INSERT INTO selo.escrow (awaited, sn_be, event_said, cause, frame, parked_at_be) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&awaited)
        .bind(sn_bytes.as_slice())
        .bind(&said)
        .bind(encode_cause(parking.event.cause))
        .bind(parking.event.frame.as_bytes())
        .bind(parked_at_bytes.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        write_escrow_count(&mut tx, grown)
            .await
            .map_err(pg_refused_before_commit)?;
        commit_durable(tx).await?;
        Ok(EscrowParking::Parked)
    }

    async fn read(&self, read: &ReadParked) -> Result<ParkedEvents, PostgresSideTableFault> {
        let awaited = read.awaited.to_qb64();
        let rows: Vec<EscrowRow> = sqlx::query_as(
            "SELECT awaited, sn_be, event_said, cause, frame FROM selo.escrow \
             WHERE awaited = $1 \
             ORDER BY sn_be ASC, event_said COLLATE \"C\" ASC",
        )
        .bind(&awaited)
        .fetch_all(&self.pool)
        .await?;
        let events = rows
            .into_iter()
            .map(|row| {
                let awaited = ControllerAid::parse(&row.awaited).map_err(|err| {
                    PostgresSideTableFault::CorruptRow {
                        detail: format!("invalid stored escrow awaited AID: {err}"),
                    }
                })?;
                let event_said = EventSaid::parse(&row.event_said).map_err(|err| {
                    PostgresSideTableFault::CorruptRow {
                        detail: format!("invalid stored escrow event SAID: {err}"),
                    }
                })?;
                Ok(ParkedEvent {
                    slot: EscrowSlot {
                        awaited,
                        sn: SequenceNo::new(parse_u128_be(&row.sn_be)?),
                        event_said,
                    },
                    cause: decode_cause(row.cause)?,
                    frame: parse_cesr_frame(row.frame)?,
                })
            })
            .collect::<Result<Vec<_>, PostgresSideTableFault>>()?;
        Ok(ParkedEvents { events })
    }

    async fn release(
        &self,
        release: &ReleaseParked,
    ) -> Result<EscrowRelease, PgWriteHalt<StoreFault>> {
        let awaited = release.slot.awaited.to_qb64();
        let sn_bytes = u128_be(release.slot.sn.value());
        let said = release.slot.event_said.to_qb64();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let in_all = lock_escrow_count(&mut tx)
            .await
            .map_err(pg_refused_before_commit)?;
        let deleted = sqlx::query(
            "DELETE FROM selo.escrow WHERE awaited = $1 AND sn_be = $2 AND event_said = $3",
        )
        .bind(&awaited)
        .bind(sn_bytes.as_slice())
        .bind(&said)
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        if deleted.rows_affected() == 0 {
            return Ok(EscrowRelease::NotParked);
        }
        let shrunk = in_all
            .checked_sub(deleted.rows_affected())
            .ok_or(PostgresSideTableFault::EscrowUndercounted { counted: in_all })
            .map_err(pg_refused_before_commit)?;
        write_escrow_count(&mut tx, shrunk)
            .await
            .map_err(pg_refused_before_commit)?;
        commit_durable(tx).await?;
        Ok(EscrowRelease::Released)
    }

    async fn evict(
        &self,
        eviction: EvictExpired,
    ) -> Result<EscrowEviction, PgWriteHalt<StoreFault>> {
        let Some(cutoff_millis) = u64::try_from(self.limits.time_to_live.as_millis())
            .ok()
            .and_then(|ttl| eviction.now.unix_millis().checked_sub(ttl))
        else {
            return Ok(EscrowEviction { evicted: 0 });
        };
        let cutoff_bytes = u64_be(cutoff_millis);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let in_all = lock_escrow_count(&mut tx)
            .await
            .map_err(pg_refused_before_commit)?;
        let deleted = sqlx::query("DELETE FROM selo.escrow WHERE parked_at_be <= $1")
            .bind(cutoff_bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let evicted_u64 = deleted.rows_affected();
        if evicted_u64 == 0 {
            return Ok(EscrowEviction { evicted: 0 });
        }
        let shrunk = in_all
            .checked_sub(evicted_u64)
            .ok_or(PostgresSideTableFault::EscrowUndercounted { counted: in_all })
            .map_err(pg_refused_before_commit)?;
        let evicted = usize::try_from(evicted_u64).map_err(|_ovf| {
            pg_refused_before_commit(PostgresSideTableFault::CorruptRow {
                detail: format!("evicted count {evicted_u64} exceeds usize"),
            })
        })?;
        write_escrow_count(&mut tx, shrunk)
            .await
            .map_err(pg_refused_before_commit)?;
        commit_durable(tx).await?;
        Ok(EscrowEviction { evicted })
    }
}

impl Service<ParkEvent, StoreFault> for PostgresEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, parking: ParkEvent) -> Outcome<ParkEvent, StoreFault> {
        let result = table.park(&parking).await;
        settle_pg_write(parking, result)
    }
}

impl Service<ReadParked, StoreFault> for PostgresEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadParked) -> Outcome<ReadParked, StoreFault> {
        let result = table.read(&read).await;
        settle_pg_read(read, result)
    }
}

impl Service<ReleaseParked, StoreFault> for PostgresEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, release: ReleaseParked) -> Outcome<ReleaseParked, StoreFault> {
        let result = table.release(&release).await;
        settle_pg_write(release, result)
    }
}

impl Service<EvictExpired, StoreFault> for PostgresEscrowStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, eviction: EvictExpired) -> Outcome<EvictExpired, StoreFault> {
        let result = table.evict(eviction).await;
        settle_pg_write(eviction, result)
    }
}
