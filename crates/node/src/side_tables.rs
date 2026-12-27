//! The node's durable side tables: one Fjall database beside the event store.
//!
//! A side table keeps what a role needs next to its key event logs and can rebuild from
//! them or lose without harm: a witness's receipts and escrow, a relay's mailboxes. Every
//! write is one single-writer transaction that reads what it decides on and is synced to
//! disk before it is answered, so a completed operation survives a crash and two writers
//! never decide on the same record at once.
//!
//! Fjall blocks on disk, so each operation runs on Tokio's blocking pool and the actor
//! that asked is free meanwhile.

mod record;
mod settlement;

use std::path::Path;

use fjall::{KeyspaceCreateOptions, SingleWriterTxDatabase, SingleWriterTxKeyspace};
use selo_actors::{
    CborFault, EscrowLimits, MailboxQuotaPolicy, MailboxUsageUndercounted, OAuthGrantLimits,
};
use selo_bombay::{MailboxBatchError, MeshAidError};
use tokio::task::{JoinError, spawn_blocking};

pub(crate) use self::record::{
    identifier_prefix, position_key, read_record, read_stored, written_record,
};
pub(crate) use self::settlement::{
    WriteHalt, commit, durable_write, refused_before_writing, settle_read, settle_write,
};
use crate::fjall_escrow::FjallEscrowStore;
use crate::fjall_oauth_grants::FjallOAuthGrantStore;
use crate::fjall_receipts::FjallReceiptStore;
use crate::fjall_relay::FjallRelayQueue;
use crate::mesh_directory::FjallMeshDirectoryStore;

/// The keyspace of a witness's receipts.
const RECEIPTS: &str = "receipts";

/// The keyspace of a witness's escrow.
const ESCROW: &str = "escrow";

/// The keyspace of a relay's device mailboxes.
const RELAY: &str = "relay";

/// The keyspace of a node's verified mesh key directory and terminal device revocations.
const MESH_DIRECTORY: &str = "mesh_directory";

/// The keyspace of a hub's short-lived authorization records.
const OAUTH_GRANTS: &str = "oauth_grants";

/// Why a side table did not answer.
#[derive(Debug, thiserror::Error)]
pub enum SideTableFault {
    /// The storage engine failed.
    #[error("the storage engine failed")]
    Engine(#[from] fjall::Error),
    /// The task that ran the operation off the actor's thread did not finish.
    #[error("the blocking task that ran the operation did not finish")]
    Abandoned(#[from] JoinError),
    /// A count of records does not fit the integer it is answered as.
    #[error("a count of records overflowed")]
    CountOverflow,
    /// A key of an index does not read as the keys that index keeps.
    #[error("a key of an index does not read")]
    IndexKey,
    /// A stored record does not read as the record its table keeps.
    #[error("a stored record does not read")]
    Record(#[source] CborFault),
    /// A device revocation is kept under the key of another device.
    #[error("a device revocation is kept under the key of another device")]
    MisfiledRevocation,
    /// A revoked device is one no mesh principal can name.
    #[error("a revoked device is one no mesh principal can name")]
    RevokedDevice(#[source] MeshAidError),
    /// The envelopes a mailbox queues are not a batch a relay may send.
    #[error("the queued envelopes are not a batch a relay may send")]
    Batch(#[source] MailboxBatchError),
    /// A mailbox holds an envelope whose bytes its counts of held bytes do not include.
    #[error("a mailbox holds an envelope its counts of held bytes do not include")]
    MailboxUndercounted(#[source] MailboxUsageUndercounted),
    /// The escrow holds an event its count of parked events does not include.
    #[error("the escrow holds an event its count of {counted} does not include")]
    EscrowUndercounted {
        /// The count the escrow keeps.
        counted: u64,
    },
    /// The escrow's count of parked events cannot grow.
    #[error("the escrow's count of parked events cannot grow past {counted}")]
    EscrowCountExhausted {
        /// The count the escrow keeps.
        counted: u64,
    },
}

/// The open side tables of one node.
#[derive(Clone)]
pub struct SideTables {
    database: SingleWriterTxDatabase,
    receipts: SingleWriterTxKeyspace,
    escrow: SingleWriterTxKeyspace,
    relay: SingleWriterTxKeyspace,
    mesh_directory: SingleWriterTxKeyspace,
    oauth_grants: SingleWriterTxKeyspace,
}

impl SideTables {
    /// Open the side tables kept in `folder`, creating them when it holds none.
    ///
    /// # Errors
    /// [`SideTableFault`] when the database does not open.
    pub async fn open(folder: &Path) -> Result<Self, SideTableFault> {
        let folder = folder.to_path_buf();
        spawn_blocking(move || Self::open_in(&folder)).await?
    }

    fn open_in(folder: &Path) -> Result<Self, SideTableFault> {
        let database = SingleWriterTxDatabase::builder(folder).open()?;
        let receipts = database.keyspace(RECEIPTS, KeyspaceCreateOptions::default)?;
        let escrow = database.keyspace(ESCROW, KeyspaceCreateOptions::default)?;
        let relay = database.keyspace(RELAY, KeyspaceCreateOptions::default)?;
        let mesh_directory = database.keyspace(MESH_DIRECTORY, KeyspaceCreateOptions::default)?;
        let oauth_grants = database.keyspace(OAUTH_GRANTS, KeyspaceCreateOptions::default)?;
        Ok(Self {
            database,
            receipts,
            escrow,
            relay,
            mesh_directory,
            oauth_grants,
        })
    }

    /// The witness's receipts.
    #[must_use]
    pub fn receipts(&self) -> FjallReceiptStore {
        FjallReceiptStore::new(self.database.clone(), self.receipts.clone())
    }

    /// The relay's device mailboxes, each holding what `policy` allows.
    #[must_use]
    pub fn relay(&self, policy: MailboxQuotaPolicy) -> FjallRelayQueue {
        FjallRelayQueue::new(self.database.clone(), self.relay.clone(), policy)
    }

    /// The witness's escrow, bounded by `limits`.
    #[must_use]
    pub fn escrow(&self, limits: EscrowLimits) -> FjallEscrowStore {
        FjallEscrowStore::new(self.database.clone(), self.escrow.clone(), limits)
    }

    /// The node's durable mesh key directory and terminal device revocations.
    #[must_use]
    pub fn mesh_directory(&self) -> FjallMeshDirectoryStore {
        FjallMeshDirectoryStore::new(self.database.clone(), self.mesh_directory.clone())
    }

    /// The hub's short-lived authorization records, bounded by `limits`.
    #[must_use]
    pub fn oauth_grants(&self, limits: OAuthGrantLimits) -> FjallOAuthGrantStore {
        FjallOAuthGrantStore::new(self.database.clone(), self.oauth_grants.clone(), limits)
    }
}
