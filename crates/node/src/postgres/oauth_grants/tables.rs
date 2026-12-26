//! The six grant tables of the `selo` schema, and the statements every table answers alike.

use sqlx::{Postgres, Transaction};

use super::super::PostgresSideTableFault;

/// One of the grant tables whose records expire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PgGrantTable {
    /// Pushed authorization requests, by `request_uri`.
    Par,
    /// Authorization code grants, by code digest.
    AuthCode,
    /// Used challenges, by challenge digest.
    Challenge,
    /// Used `DPoP` proof identifiers, by thumbprint and identifier.
    DpopJti,
    /// Device authorizations, by device code digest.
    DeviceFlow,
    /// Verified vLEI presentations, by presentation SAID.
    Vlei,
}

impl PgGrantTable {
    /// Every grant table.
    pub(super) const ALL: [Self; 6] = [
        Self::Par,
        Self::AuthCode,
        Self::Challenge,
        Self::DpopJti,
        Self::DeviceFlow,
        Self::Vlei,
    ];

    /// Delete the rows that expired at `$1`.
    const fn delete_expired(self) -> &'static str {
        match self {
            Self::Par => "DELETE FROM selo.oauth_par WHERE expires_at_be <= $1",
            Self::AuthCode => "DELETE FROM selo.oauth_auth_codes WHERE expires_at_be <= $1",
            Self::Challenge => "DELETE FROM selo.oauth_challenges WHERE expires_at_be <= $1",
            Self::DpopJti => "DELETE FROM selo.oauth_dpop_jtis WHERE expires_at_be <= $1",
            Self::DeviceFlow => "DELETE FROM selo.oauth_device_flows WHERE expires_at_be <= $1",
            Self::Vlei => "DELETE FROM selo.oauth_vlei_presentations WHERE expires_at_be <= $1",
        }
    }

    /// Count every row.
    const fn count(self) -> &'static str {
        match self {
            Self::Par => "SELECT COUNT(*) FROM selo.oauth_par",
            Self::AuthCode => "SELECT COUNT(*) FROM selo.oauth_auth_codes",
            Self::Challenge => "SELECT COUNT(*) FROM selo.oauth_challenges",
            Self::DpopJti => "SELECT COUNT(*) FROM selo.oauth_dpop_jtis",
            Self::DeviceFlow => "SELECT COUNT(*) FROM selo.oauth_device_flows",
            Self::Vlei => "SELECT COUNT(*) FROM selo.oauth_vlei_presentations",
        }
    }

    /// Delete the rows of this table that expired at `now_be`, answering how many.
    pub(super) async fn evict(
        self,
        tx: &mut Transaction<'_, Postgres>,
        now_be: &[u8; 8],
    ) -> Result<u64, PostgresSideTableFault> {
        Ok(sqlx::query(self.delete_expired())
            .bind(now_be.as_slice())
            .execute(&mut **tx)
            .await?
            .rows_affected())
    }

    /// How many rows this table holds.
    pub(super) async fn held(
        self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<u64, PostgresSideTableFault> {
        let counted: i64 = sqlx::query_scalar(self.count())
            .fetch_one(&mut **tx)
            .await?;
        u64::try_from(counted).map_err(|_negative| PostgresSideTableFault::CorruptRow {
            detail: format!("grant table count `{counted}` is negative"),
        })
    }
}

/// The schema of the grant tables. Every expiry is the big-endian time it passes at, so the
/// bytes order as the times do.
pub(in crate::postgres) const OAUTH_GRANT_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS selo.oauth_par ( \
         request_uri TEXT PRIMARY KEY, \
         client_id TEXT NOT NULL, \
         consumed BOOLEAN NOT NULL, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_par_expiry_idx ON selo.oauth_par (expires_at_be)",
    "CREATE INDEX IF NOT EXISTS selo_oauth_par_client_idx ON selo.oauth_par (client_id)",
    "CREATE TABLE IF NOT EXISTS selo.oauth_auth_codes ( \
         code_hash TEXT PRIMARY KEY, \
         client_id TEXT NOT NULL, \
         consumed_by TEXT NULL, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_auth_codes_expiry_idx \
     ON selo.oauth_auth_codes (expires_at_be)",
    "CREATE INDEX IF NOT EXISTS selo_oauth_auth_codes_client_idx \
     ON selo.oauth_auth_codes (client_id)",
    "CREATE TABLE IF NOT EXISTS selo.oauth_challenges ( \
         challenge_hash TEXT PRIMARY KEY, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_challenges_expiry_idx \
     ON selo.oauth_challenges (expires_at_be)",
    "CREATE TABLE IF NOT EXISTS selo.oauth_dpop_jtis ( \
         jkt TEXT NOT NULL, \
         jti TEXT NOT NULL, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         PRIMARY KEY (jkt, jti) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_dpop_jtis_expiry_idx \
     ON selo.oauth_dpop_jtis (expires_at_be)",
    "CREATE TABLE IF NOT EXISTS selo.oauth_device_flows ( \
         device_code_hash TEXT PRIMARY KEY, \
         user_code TEXT NOT NULL UNIQUE, \
         client_id TEXT NOT NULL, \
         consumed_by TEXT NULL, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_device_flows_expiry_idx \
     ON selo.oauth_device_flows (expires_at_be)",
    "CREATE INDEX IF NOT EXISTS selo_oauth_device_flows_client_idx \
     ON selo.oauth_device_flows (client_id)",
    "CREATE TABLE IF NOT EXISTS selo.oauth_vlei_presentations ( \
         presentation_said TEXT PRIMARY KEY, \
         holder_aid TEXT NOT NULL, \
         expires_at_be BYTEA NOT NULL CHECK (octet_length(expires_at_be) = 8), \
         record BYTEA NOT NULL CHECK (octet_length(record) > 0) \
     )",
    "CREATE INDEX IF NOT EXISTS selo_oauth_vlei_presentations_expiry_idx \
     ON selo.oauth_vlei_presentations (expires_at_be)",
    "CREATE INDEX IF NOT EXISTS selo_oauth_vlei_presentations_holder_idx \
     ON selo.oauth_vlei_presentations (holder_aid)",
];
