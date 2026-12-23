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
use selo_actors::{CborFault, EscrowLimits, MailboxBudgets};
use selo_bombay::MailboxBatchError;
use tokio::task::{JoinError, spawn_blocking};

pub(crate) use self::record::{
    identifier_prefix, position_key, read_record, read_stored, written_record,
};
pub(crate) use self::settlement::{
    WriteHalt, commit, durable_write, refused_before_writing, settle_read, settle_write,
};
use crate::fjall_escrow::FjallEscrowStore;
use crate::fjall_receipts::FjallReceiptStore;
use crate::fjall_relay::FjallRelayQueue;

/// The keyspace of a witness's receipts.
const RECEIPTS: &str = "receipts";

/// The keyspace of a witness's escrow.
const ESCROW: &str = "escrow";

/// The keyspace of a relay's device mailboxes.
const RELAY: &str = "relay";

/// Why a side table did not answer.
#[derive(Debug, thiserror::Error)]
pub enum SideTableFault {
    /// The storage engine failed.
    #[error("the storage engine failed")]
    Engine(#[from] fjall::Error),
    /// The task that ran the operation off the actor's thread did not finish.
    #[error("the blocking task that ran the operation did not finish")]
    Abandoned(#[from] JoinError),
    /// A stored record does not read as the record its table keeps.
    #[error("a stored record does not read")]
    Record(#[source] CborFault),
    /// The envelopes a mailbox queues are not a batch a relay may send.
    #[error("the queued envelopes are not a batch a relay may send")]
    Batch(#[source] MailboxBatchError),
    /// A mailbox holds an envelope whose bytes its count of held bytes does not include.
    #[error("a mailbox holds an envelope its count of {held_bytes} held bytes does not include")]
    MailboxUndercounted {
        /// The bytes the mailbox counts as held for the envelope's slice.
        held_bytes: u64,
    },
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
        Ok(Self {
            database,
            receipts,
            escrow,
            relay,
        })
    }

    /// The witness's receipts.
    #[must_use]
    pub fn receipts(&self) -> FjallReceiptStore {
        FjallReceiptStore::new(self.database.clone(), self.receipts.clone())
    }

    /// The relay's device mailboxes, each holding `budgets`.
    #[must_use]
    pub fn relay(&self, budgets: MailboxBudgets) -> FjallRelayQueue {
        FjallRelayQueue::new(self.database.clone(), self.relay.clone(), budgets)
    }

    /// The witness's escrow, bounded by `limits`.
    #[must_use]
    pub fn escrow(&self, limits: EscrowLimits) -> FjallEscrowStore {
        FjallEscrowStore::new(self.database.clone(), self.escrow.clone(), limits)
    }
}
