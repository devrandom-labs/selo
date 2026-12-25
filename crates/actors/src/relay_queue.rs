//! The sealed envelopes a relay holds for each device until the device acknowledges them.
//!
//! A device's mailbox has three byte budgets, one for each class of sender: the owner's own
//! controller, the senders on the owner's allowlist, and everyone else. A slice that fills
//! takes no room from another, so envelopes from strangers never keep the owner, or an
//! organization the owner joined, from reaching the device.

mod in_memory;
mod quota;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::{
    MailboxBatch, MailboxEnqueue, MailboxFetch, MailboxSeq, RelayAckReceipt, RelayEnqueueReceipt,
};
use selo_core::{DeviceNodeAid, EventSaid};

pub use self::in_memory::{InMemoryRelayQueue, InMemoryRelayTable, RelayTableCall};
pub use self::quota::{
    MailboxQuotaPolicy, MailboxQuotaRefusal, MailboxSenderClass, MailboxUsageUndercounted,
    SliceUsage,
};
use crate::store_fault::StoreFault;

/// Queue an envelope in its recipient's mailbox, unless the mailbox already queues it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnqueueEnvelope {
    /// The envelope and its routing context.
    pub envelope: MailboxEnqueue,
    /// What the sender is to the mailbox's owner, which names the slice its sealed bytes
    /// are charged to.
    ///
    /// The bytes are also charged to `envelope.sender_aid` within that slice, so whoever
    /// asks for the enqueue must already hold that the envelope's sender is who sent it.
    pub sender_class: MailboxSenderClass,
}

/// What a sender proven by its own signed message, rather than by its call, is to the
/// mailbox's owner.
///
/// It has no owner class, so an envelope delivered this way cannot reach the slice reserved
/// for the owner's own controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalSenderClass {
    /// A sender on the allowlist the owner's root keys signed.
    TrustedAllowlisted,
    /// Any other sender.
    OpenExternal,
}

impl From<ExternalSenderClass> for MailboxSenderClass {
    fn from(class: ExternalSenderClass) -> Self {
        match class {
            ExternalSenderClass::TrustedAllowlisted => Self::TrustedAllowlisted,
            ExternalSenderClass::OpenExternal => Self::OpenExternal,
        }
    }
}

/// Queue an envelope whose sender is proven by a signed `exn`, and remember the `exn` so that
/// it delivers no other envelope to the same device.
///
/// The memory of the `exn` outlives the envelope: acknowledging the envelope does not let the
/// `exn` be used again before `replay_expires_at_unix_s`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnqueueExternalEnvelope {
    /// The envelope and its routing context.
    pub envelope: MailboxEnqueue,
    /// What the proven sender is to the mailbox's owner.
    pub sender_class: ExternalSenderClass,
    /// SAID of the signed `exn` that proves the sender.
    pub exn_said: EventSaid,
    /// When the relay judged the `exn`, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
    /// When the `exn` may be forgotten, in seconds since the Unix epoch.
    pub replay_expires_at_unix_s: u64,
}

impl OwnedItem for EnqueueExternalEnvelope {
    type Accepted = RelayEnqueueReceipt;
    type Rejection = RelayEnqueueRefusal;
    type Prerequisite = Never;
}

/// Forget every `exn` whose time to be remembered has passed, answering how many.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictExpiredExternalReplays {
    /// The time to judge expiry at, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
}

impl OwnedItem for EvictExpiredExternalReplays {
    type Accepted = u64;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Why an envelope was not queued.
#[derive(Debug, thiserror::Error)]
pub enum RelayEnqueueRefusal {
    /// The envelope does not fit its slice, or takes its sender past its cap.
    #[error("the mailbox has no room for the envelope")]
    OverQuota(#[from] MailboxQuotaRefusal),
    /// The mailbox has given out its last position.
    #[error("the mailbox has no position left to give")]
    PositionsExhausted,
    /// The signed `exn` already delivered another envelope to this device.
    #[error("the signed message {exn_said} already delivered another envelope")]
    ReplayedExternalExn {
        /// SAID of the `exn` that was used before.
        exn_said: EventSaid,
    },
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
    + Service<EnqueueExternalEnvelope, StoreFault>
    + Service<FetchEnvelopes, StoreFault>
    + Service<AckEnvelopes, StoreFault>
{
}

impl<Backend> RelayQueue for Backend where
    Backend: Service<EnqueueEnvelope, StoreFault>
        + Service<EnqueueExternalEnvelope, StoreFault>
        + Service<FetchEnvelopes, StoreFault>
        + Service<AckEnvelopes, StoreFault>
{
}
