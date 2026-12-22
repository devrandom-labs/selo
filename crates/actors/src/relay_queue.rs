//! The sealed envelopes a relay holds for each device until the device acknowledges them.
//!
//! A device's mailbox has two byte budgets. The owner slice is reserved for the mailbox
//! owner's own devices, so envelopes from other senders can fill the external slice and
//! never keep the owner from reaching its own device.

mod in_memory;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::{
    MailboxBatch, MailboxEnqueue, MailboxFetch, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt,
};
use selo_core::DeviceNodeAid;

pub use self::in_memory::{InMemoryRelayQueue, InMemoryRelayTable, RelayTableCall};
use crate::store_fault::StoreFault;

/// Whose budget an envelope's bytes are charged to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxSlice {
    /// The slice reserved for the mailbox owner's own devices.
    Owner,
    /// The slice every other sender shares.
    External,
}

/// The sealed-envelope bytes one device's mailbox holds for each slice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxBudgets {
    /// The bytes held for the owner slice.
    pub owner_bytes: u64,
    /// The bytes held for the external slice.
    pub external_bytes: u64,
}

impl MailboxBudgets {
    /// The bytes held for `slice`.
    #[must_use]
    pub const fn of(self, slice: MailboxSlice) -> u64 {
        match slice {
            MailboxSlice::Owner => self.owner_bytes,
            MailboxSlice::External => self.external_bytes,
        }
    }
}

/// Queue an envelope in its recipient's mailbox, unless the mailbox already queues it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnqueueEnvelope {
    /// The envelope and its routing context.
    pub envelope: MailboxEnqueue,
    /// Whose budget its sealed bytes are charged to.
    pub slice: MailboxSlice,
}

/// Why an envelope was not queued.
#[derive(Debug, thiserror::Error)]
pub enum RelayEnqueueRefusal {
    /// The envelope does not fit what is left of the owner slice.
    #[error("the envelope does not fit the {budget_bytes}-byte owner slice")]
    OwnerSliceFull {
        /// The owner slice's budget.
        budget_bytes: u64,
    },
    /// The envelope does not fit what is left of the external slice.
    #[error("the envelope does not fit the {budget_bytes}-byte external slice")]
    ExternalSliceFull {
        /// The external slice's budget.
        budget_bytes: u64,
    },
    /// The mailbox has given out its last position.
    #[error("the mailbox has no position left to give")]
    PositionsExhausted,
    /// The backend failed before queueing anything.
    #[error("the relay queue failed before queueing the envelope")]
    Unavailable(#[source] StoreFault),
}

impl From<StoreFault> for RelayEnqueueRefusal {
    fn from(fault: StoreFault) -> Self {
        Self::Unavailable(fault)
    }
}

impl OwnedItem for EnqueueEnvelope {
    type Accepted = RelayEnqueueReceipt;
    type Rejection = RelayEnqueueRefusal;
    type Prerequisite = Never;
}

/// Read the envelopes queued for a device after a cursor, in ascending position order.
///
/// The batch holds at most the fetch's limit and at most one reply's bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchEnvelopes {
    /// The device whose mailbox is read.
    pub recipient: DeviceNodeAid,
    /// Where to read from, and how many to read.
    pub fetch: MailboxFetch,
}

impl OwnedItem for FetchEnvelopes {
    type Accepted = MailboxBatch;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Delete every envelope queued for a device at or before a position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AckEnvelopes {
    /// The device whose mailbox is acknowledged.
    pub recipient: DeviceNodeAid,
    /// The last position acknowledged.
    pub through: MailboxSeq,
}

impl OwnedItem for AckEnvelopes {
    type Accepted = RelayAckReceipt;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// A backend of the relay's device mailboxes.
///
/// A completed operation is durable. A rejected one changed nothing. An uncertain one may
/// have taken effect, and repeating it is safe: every write is idempotent.
pub trait RelayQueue:
    Service<EnqueueEnvelope, StoreFault>
    + Service<FetchEnvelopes, StoreFault>
    + Service<AckEnvelopes, StoreFault>
{
}

impl<Backend> RelayQueue for Backend where
    Backend: Service<EnqueueEnvelope, StoreFault>
        + Service<FetchEnvelopes, StoreFault>
        + Service<AckEnvelopes, StoreFault>
{
}
