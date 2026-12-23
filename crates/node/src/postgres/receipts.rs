//! Witness receipt side table backed by PostgreSQL (`selo.receipts` +
//! `selo.receipt_generations`), serializing per-subject writes with `FOR UPDATE` on
//! `selo.receipt_generations` and enforcing full `u128` numerical ordering via 16-byte
//! big-endian `BYTEA`.

use bombay::actors::external::{Outcome, Service};
use selo_actors::{
    PlaceReceipt, ReadReceipt, ReadReceiptRange, ReceiptLookup, ReceiptPlacement,
    ReceiptPlacementRefusal, ReceiptRange, ReceiptSupersession, ReceiptSupersessionRefusal,
    RecordedReceipt, StoreFault, SupersedeReceipt,
};
use selo_core::{EventSaid, SequenceNo};
use sqlx::{PgPool, Postgres, Transaction};

use super::{
    PgWriteHalt, PostgresSideTableFault, commit_durable, parse_cesr_frame, parse_u64_be,
    parse_u128_be, pg_refused_before_commit, settle_pg_read, settle_pg_write, u64_be, u128_be,
};

#[derive(sqlx::FromRow)]
struct ReceiptRow {
    event_said: String,
    branch_gen_be: Vec<u8>,
    receipt: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct LookupRow {
    event_said: String,
    receipt: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct RangeRow {
    sn_be: Vec<u8>,
    event_said: String,
    receipt: Vec<u8>,
}

fn parse_said(raw: &str) -> Result<EventSaid, PostgresSideTableFault> {
    EventSaid::parse(raw).map_err(|err| PostgresSideTableFault::CorruptRow {
        detail: format!("invalid stored receipt event SAID `{raw}`: {err}"),
    })
}

/// Lock the per-subject generation sentinel row so concurrent `place` and `supersede`
/// operations for the same controller serialize cleanly without retry storms.
async fn lock_subject_generation(
    tx: &mut Transaction<'_, Postgres>,
    subject: &str,
) -> Result<u64, PostgresSideTableFault> {
    let zero_gen = u64_be(0);
    sqlx::query(
        "INSERT INTO selo.receipt_generations (subject, branch_gen_be) VALUES ($1, $2) \
         ON CONFLICT (subject) DO NOTHING",
    )
    .bind(subject)
    .bind(zero_gen.as_slice())
    .execute(&mut **tx)
    .await?;
    let current_raw: Vec<u8> = sqlx::query_scalar(
        "SELECT branch_gen_be FROM selo.receipt_generations WHERE subject = $1 FOR UPDATE",
    )
    .bind(subject)
    .fetch_one(&mut **tx)
    .await?;
    parse_u64_be(&current_raw)
}

async fn advance_generation_and_prune(
    tx: &mut Transaction<'_, Postgres>,
    subject: &str,
    sn_bytes: &[u8; 16],
    current_generation: u64,
    branch_generation: u64,
) -> Result<bool, PostgresSideTableFault> {
    let record_gen_bytes = u64_be(branch_generation);
    let mut mutated = false;
    if branch_generation > current_generation {
        sqlx::query("UPDATE selo.receipt_generations SET branch_gen_be = $2 WHERE subject = $1")
            .bind(subject)
            .bind(record_gen_bytes.as_slice())
            .execute(&mut **tx)
            .await?;
        mutated = true;
    }
    if branch_generation > 0 {
        let pruned = sqlx::query(
            "DELETE FROM selo.receipts \
             WHERE subject = $1 AND sn_be > $2 AND branch_gen_be < $3",
        )
        .bind(subject)
        .bind(sn_bytes.as_slice())
        .bind(record_gen_bytes.as_slice())
        .execute(&mut **tx)
        .await?;
        if pruned.rows_affected() > 0 {
            mutated = true;
        }
    }
    Ok(mutated)
}

/// Witness receipts persisted in PostgreSQL (`selo.receipts`).
#[derive(Clone)]
pub struct PostgresReceiptStore {
    pool: PgPool,
}

impl PostgresReceiptStore {
    pub(crate) const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn place(
        &self,
        placement: &PlaceReceipt,
    ) -> Result<ReceiptPlacement, PgWriteHalt<ReceiptPlacementRefusal>> {
        let covered = &placement.coordinate;
        let subject = covered.subject.to_qb64();
        let sn_bytes = u128_be(covered.sn.value());
        let record_gen_bytes = u64_be(placement.branch_generation);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let current_generation = lock_subject_generation(&mut tx, &subject)
            .await
            .map_err(pg_refused_before_commit)?;
        if placement.observed_log_generation < current_generation {
            return Err(PgWriteHalt::Refused(
                ReceiptPlacementRefusal::StaleBranchGeneration {
                    current: current_generation,
                    offered: placement.observed_log_generation,
                },
            ));
        }

        let held: Option<ReceiptRow> = sqlx::query_as(
            "SELECT event_said, branch_gen_be, receipt FROM selo.receipts \
             WHERE subject = $1 AND sn_be = $2",
        )
        .bind(&subject)
        .bind(sn_bytes.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;

        match held {
            None => {
                let _ = advance_generation_and_prune(
                    &mut tx,
                    &subject,
                    &sn_bytes,
                    current_generation,
                    placement.branch_generation,
                )
                .await
                .map_err(pg_refused_before_commit)?;
                sqlx::query(
                    "INSERT INTO selo.receipts (subject, sn_be, branch_gen_be, event_said, receipt) \
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(&subject)
                .bind(sn_bytes.as_slice())
                .bind(record_gen_bytes.as_slice())
                .bind(covered.event_said.to_qb64())
                .bind(placement.receipt.as_bytes())
                .execute(&mut *tx)
                .await
                .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
                commit_durable(tx).await?;
                Ok(ReceiptPlacement::Stored)
            }
            Some(row) => {
                let recorded_said =
                    parse_said(&row.event_said).map_err(pg_refused_before_commit)?;
                if recorded_said != covered.event_said {
                    return Err(PgWriteHalt::Refused(
                        ReceiptPlacementRefusal::OtherEventRecorded {
                            recorded: recorded_said,
                        },
                    ));
                }
                let stored_receipt =
                    parse_cesr_frame(row.receipt).map_err(pg_refused_before_commit)?;
                let mutated = advance_generation_and_prune(
                    &mut tx,
                    &subject,
                    &sn_bytes,
                    current_generation,
                    placement.branch_generation,
                )
                .await
                .map_err(pg_refused_before_commit)?;
                if mutated {
                    commit_durable(tx).await?;
                }
                Ok(ReceiptPlacement::AlreadyStored {
                    receipt: stored_receipt,
                })
            }
        }
    }

    async fn supersede(
        &self,
        supersession: &SupersedeReceipt,
    ) -> Result<ReceiptSupersession, PgWriteHalt<ReceiptSupersessionRefusal>> {
        let superseding = &supersession.coordinate;
        let subject = superseding.subject.to_qb64();
        let sn_bytes = u128_be(superseding.sn.value());
        let offered_gen_bytes = u64_be(supersession.branch_generation);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let current_generation = lock_subject_generation(&mut tx, &subject)
            .await
            .map_err(pg_refused_before_commit)?;
        let held: Option<ReceiptRow> = sqlx::query_as(
            "SELECT event_said, branch_gen_be, receipt FROM selo.receipts \
             WHERE subject = $1 AND sn_be = $2",
        )
        .bind(&subject)
        .bind(sn_bytes.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        let Some(row) = held else {
            return Err(PgWriteHalt::Refused(
                ReceiptSupersessionRefusal::NothingRecorded,
            ));
        };
        let recorded_said = parse_said(&row.event_said).map_err(pg_refused_before_commit)?;
        let recorded_gen = parse_u64_be(&row.branch_gen_be).map_err(pg_refused_before_commit)?;
        let stored_receipt = parse_cesr_frame(row.receipt).map_err(pg_refused_before_commit)?;

        if recorded_said == superseding.event_said {
            return Ok(ReceiptSupersession::AlreadySuperseding {
                receipt: stored_receipt,
            });
        }
        if recorded_said != supersession.superseded {
            return Err(PgWriteHalt::Refused(
                ReceiptSupersessionRefusal::OtherEventRecorded {
                    recorded: recorded_said,
                },
            ));
        }
        if supersession.branch_generation <= recorded_gen {
            return Err(PgWriteHalt::Refused(
                ReceiptSupersessionRefusal::StaleBranchGeneration {
                    current: recorded_gen,
                    offered: supersession.branch_generation,
                },
            ));
        }

        let next_generation = current_generation.max(supersession.branch_generation);
        let next_gen_bytes = u64_be(next_generation);
        sqlx::query(
            "UPDATE selo.receipts \
             SET branch_gen_be = $3, event_said = $4, receipt = $5 \
             WHERE subject = $1 AND sn_be = $2",
        )
        .bind(&subject)
        .bind(sn_bytes.as_slice())
        .bind(offered_gen_bytes.as_slice())
        .bind(superseding.event_said.to_qb64())
        .bind(supersession.receipt.as_bytes())
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        sqlx::query("UPDATE selo.receipt_generations SET branch_gen_be = $2 WHERE subject = $1")
            .bind(&subject)
            .bind(next_gen_bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        sqlx::query(
            "DELETE FROM selo.receipts \
             WHERE subject = $1 AND sn_be > $2 AND branch_gen_be < $3",
        )
        .bind(&subject)
        .bind(sn_bytes.as_slice())
        .bind(offered_gen_bytes.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|err| pg_refused_before_commit(PostgresSideTableFault::Sqlx(err)))?;
        commit_durable(tx).await?;
        Ok(ReceiptSupersession::Superseded)
    }

    async fn lookup(&self, read: &ReadReceipt) -> Result<ReceiptLookup, PostgresSideTableFault> {
        let asked = &read.coordinate;
        let subject = asked.subject.to_qb64();
        let sn_bytes = u128_be(asked.sn.value());
        let row: Option<LookupRow> = sqlx::query_as(
            "SELECT event_said, receipt FROM selo.receipts WHERE subject = $1 AND sn_be = $2",
        )
        .bind(&subject)
        .bind(sn_bytes.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(ReceiptLookup::Absent);
        };
        let recorded = parse_said(&row.event_said)?;
        if recorded == asked.event_said {
            Ok(ReceiptLookup::Present {
                receipt: parse_cesr_frame(row.receipt)?,
            })
        } else {
            Ok(ReceiptLookup::OtherEventRecorded { recorded })
        }
    }

    async fn range(&self, read: &ReadReceiptRange) -> Result<ReceiptRange, PostgresSideTableFault> {
        let subject = read.subject.to_qb64();
        let from_sn_bytes = u128_be(read.from_sn.value());
        let limit = i64::from(read.limit.get());
        let rows: Vec<RangeRow> = sqlx::query_as(
            "SELECT sn_be, event_said, receipt FROM selo.receipts \
             WHERE subject = $1 AND sn_be >= $2 \
             ORDER BY sn_be ASC LIMIT $3",
        )
        .bind(&subject)
        .bind(from_sn_bytes.as_slice())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let receipts = rows
            .into_iter()
            .map(|row| {
                Ok(RecordedReceipt {
                    sn: SequenceNo::new(parse_u128_be(&row.sn_be)?),
                    event_said: parse_said(&row.event_said)?,
                    receipt: parse_cesr_frame(row.receipt)?,
                })
            })
            .collect::<Result<Vec<_>, PostgresSideTableFault>>()?;
        Ok(ReceiptRange { receipts })
    }
}

impl Service<PlaceReceipt, StoreFault> for PostgresReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, placement: PlaceReceipt) -> Outcome<PlaceReceipt, StoreFault> {
        let result = table.place(&placement).await;
        settle_pg_write(placement, result)
    }
}

impl Service<SupersedeReceipt, StoreFault> for PostgresReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        table: Self,
        supersession: SupersedeReceipt,
    ) -> Outcome<SupersedeReceipt, StoreFault> {
        let result = table.supersede(&supersession).await;
        settle_pg_write(supersession, result)
    }
}

impl Service<ReadReceipt, StoreFault> for PostgresReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadReceipt) -> Outcome<ReadReceipt, StoreFault> {
        let result = table.lookup(&read).await;
        settle_pg_read(read, result)
    }
}

impl Service<ReadReceiptRange, StoreFault> for PostgresReceiptStore {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(table: Self, read: ReadReceiptRange) -> Outcome<ReadReceiptRange, StoreFault> {
        let result = table.range(&read).await;
        settle_pg_read(read, result)
    }
}
