//! What a relay does with an envelope offered to a device's mailbox: check the SAID it is
//! queued under, charge it to the slice its sender fills, queue it, and announce it.
//!
//! The steps run in that order and each is its own backend, so a refusal names the step it
//! stopped at.
//!
//! A wake is announced only for an envelope the queue has just made durable, so nothing is
//! announced that a fetch would not find. The announcement is not part of the delivery: an
//! envelope whose wake could not be announced stays queued, its sender is still answered,
//! and its device reads it the next time it fetches. An envelope the mailbox already holds
//! is not announced again, so repeating a queued envelope costs its sender no quota and
//! buys it no wake.

use std::convert::Infallible;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use selo_bombay::{
    EnqueueDisposition, MailboxEnqueue, RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal,
};
use selo_core::{ControllerAid, DeviceNodeAid, EnvelopeSaid, RelayCryptoError};

use crate::backend_call::asked;
use crate::bada_directory::TrustedMailboxSenders;
use crate::relay_queue::{
    EnqueueEnvelope, MailboxQuotaRefusal, MailboxSenderClass, RelayEnqueueRefusal,
};
use crate::store_fault::StoreFault;

/// Name the controller that owns a device, and the senders that controller trusts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveMailboxOwner {
    /// The device whose mailbox an envelope is offered to.
    pub device: DeviceNodeAid,
}

/// Who owns a device's mailbox, and whom the owner lets into its trusted slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxOwnership {
    /// The controller the device is delegated by.
    pub owner: ControllerAid,
    /// The senders the owner's root keys allowlist.
    pub trusted_senders: TrustedMailboxSenders,
}

/// Why a device's owner was not named.
#[derive(Debug, thiserror::Error)]
pub enum MailboxOwnerRefusal {
    /// No controller is known to own the device, so it has no mailbox here.
    #[error("no controller is known to own the device")]
    UnknownDevice,
    /// The lookup failed.
    #[error("the device's owner could not be looked up")]
    Unavailable(#[source] StoreFault),
}

impl From<StoreFault> for MailboxOwnerRefusal {
    fn from(fault: StoreFault) -> Self {
        Self::Unavailable(fault)
    }
}

impl OwnedItem for ResolveMailboxOwner {
    type Accepted = MailboxOwnership;
    type Rejection = MailboxOwnerRefusal;
    type Prerequisite = Never;
}

/// Announce that a mailbox has just queued an envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnnounceWake {
    /// The wake of the queued envelope.
    pub signal: RelayWakeSignal,
}

impl OwnedItem for AnnounceWake {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Deliver an envelope to the mailbox of the device it is sealed to.
///
/// Whoever asks must already hold that `envelope.sender_aid` is who offers the envelope:
/// the sender is classed, and its bytes capped, under that identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliverEnvelope {
    /// The envelope and its routing context.
    pub envelope: MailboxEnqueue,
}

/// What became of the wake of a delivered envelope.
#[derive(Debug)]
pub enum WakeAnnouncement {
    /// The envelope was queued by this delivery, and its wake announced.
    Announced,
    /// The mailbox already held the envelope, so nothing was announced.
    AlreadyQueued,
    /// The envelope was queued by this delivery, and its wake may not have been announced.
    Unconfirmed(StoreFault),
}

/// The mailbox holds the envelope.
#[derive(Debug)]
pub struct Delivered {
    /// Where the mailbox holds it, and whether this delivery put it there.
    pub receipt: RelayEnqueueReceipt,
    /// What became of its wake.
    pub wake: WakeAnnouncement,
}

/// Why an envelope was not delivered, by the step that refused. The mailbox is unchanged.
#[derive(Debug, thiserror::Error)]
pub enum DeliveryRefusal {
    /// The SAID the envelope states is not the one its sealed bytes derive.
    #[error("the envelope states a SAID its sealed bytes do not derive")]
    EnvelopeSaidMismatch {
        /// The SAID the sealed bytes derive.
        derived: EnvelopeSaid,
    },
    /// The SAID of the sealed bytes could not be derived.
    #[error("the SAID of the envelope's sealed bytes could not be derived")]
    EnvelopeSaidUnderivable(#[source] RelayCryptoError<Infallible>),
    /// The device's owner was not named, so the sender could not be classed.
    #[error("the owner of the envelope's device was not named")]
    Owner(#[source] MailboxOwnerRefusal),
    /// The mailbox did not queue the envelope.
    #[error("the mailbox did not queue the envelope")]
    Queue(#[source] RelayEnqueueRefusal),
}

impl DeliveryRefusal {
    /// What the sender is told.
    ///
    /// A sender learns which slice refused it, and not whether the slice or its own share
    /// of the slice is what ran out. A failure inside the relay is told as unavailability.
    #[must_use]
    pub const fn to_wire(&self) -> RelayRefusal {
        match self {
            Self::EnvelopeSaidMismatch { .. } => RelayRefusal::EnvelopeSaidMismatch,
            Self::Owner(MailboxOwnerRefusal::UnknownDevice) => RelayRefusal::UnknownRecipient,
            Self::Queue(RelayEnqueueRefusal::OverQuota(over)) => match over {
                MailboxQuotaRefusal::OwnerSliceFull { .. } => RelayRefusal::OwnerQuotaExceeded,
                MailboxQuotaRefusal::TrustedSliceFull { .. }
                | MailboxQuotaRefusal::TrustedSenderCapReached { .. } => {
                    RelayRefusal::TrustedQuotaExceeded
                }
                MailboxQuotaRefusal::OpenSliceFull { .. }
                | MailboxQuotaRefusal::OpenSenderCapReached { .. } => {
                    RelayRefusal::ExternalQuotaExceeded
                }
            },
            Self::Queue(RelayEnqueueRefusal::ReplayedExternalExn { .. }) => {
                RelayRefusal::ReplayedExternalExn
            }
            Self::EnvelopeSaidUnderivable(_)
            | Self::Owner(MailboxOwnerRefusal::Unavailable(_))
            | Self::Queue(
                RelayEnqueueRefusal::PositionsExhausted | RelayEnqueueRefusal::Unavailable(_),
            ) => RelayRefusal::Unavailable,
        }
    }
}

impl OwnedItem for DeliverEnvelope {
    type Accepted = Delivered;
    type Rejection = DeliveryRefusal;
    type Prerequisite = Never;
}

/// The backends a relay delivers envelopes with.
///
/// An uncertain delivery is one whose queue could not say whether it queued the envelope.
/// Delivering the envelope again is safe: a mailbox queues an envelope once.
#[derive(Clone, Debug)]
pub struct MailboxDelivery<Owners, Queue, Wakes> {
    /// Names the owner of a device, and the senders the owner trusts.
    pub owners: Owners,
    /// Holds the devices' mailboxes.
    pub queue: Queue,
    /// Announces the envelopes the mailboxes queue.
    pub wakes: Wakes,
}

impl<Owners, Queue, Wakes> Service<DeliverEnvelope, StoreFault>
    for MailboxDelivery<Owners, Queue, Wakes>
where
    Owners: Service<ResolveMailboxOwner, StoreFault> + Clone + 'static,
    Queue: Service<EnqueueEnvelope, StoreFault> + Clone + 'static,
    Wakes: Service<AnnounceWake, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut delivery: Self,
        operation: DeliverEnvelope,
    ) -> Outcome<DeliverEnvelope, StoreFault> {
        match delivery.delivered(&operation.envelope).await {
            Ok(delivered) => Outcome::Completed(delivered),
            Err(Undelivered::Refused(reason)) => Outcome::Rejected { operation, reason },
            Err(Undelivered::Uncertain(reason)) => Outcome::Uncertain { operation, reason },
        }
    }
}

/// Why a delivery settled without the mailbox being known to hold the envelope.
enum Undelivered {
    Refused(DeliveryRefusal),
    Uncertain(StoreFault),
}

/// Refuse `envelope` unless the SAID it states is the one its sealed bytes derive.
///
/// A mailbox deduplicates on the stated SAID and the wake names it, so an envelope queued
/// under another's SAID would take that envelope's place.
fn said_bound_to_sealed_bytes(envelope: &MailboxEnqueue) -> Result<(), DeliveryRefusal> {
    let derived = EnvelopeSaid::derive(&envelope.sealed_envelope)
        .map_err(DeliveryRefusal::EnvelopeSaidUnderivable)?;
    if derived == envelope.envelope_said {
        Ok(())
    } else {
        Err(DeliveryRefusal::EnvelopeSaidMismatch { derived })
    }
}

impl<Owners, Queue, Wakes> MailboxDelivery<Owners, Queue, Wakes>
where
    Owners: Service<ResolveMailboxOwner, StoreFault>,
    Queue: Service<EnqueueEnvelope, StoreFault>,
    Wakes: Service<AnnounceWake, StoreFault>,
{
    async fn delivered(&mut self, envelope: &MailboxEnqueue) -> Result<Delivered, Undelivered> {
        said_bound_to_sealed_bytes(envelope).map_err(Undelivered::Refused)?;
        let sender_class = self.sender_class_of(envelope).await?;
        let receipt = self.queued(envelope, sender_class).await?;
        let wake = match receipt.disposition {
            EnqueueDisposition::Enqueued => self.announced(envelope).await,
            EnqueueDisposition::Deduplicated => WakeAnnouncement::AlreadyQueued,
        };
        Ok(Delivered { receipt, wake })
    }

    /// What the envelope's sender is to the owner of the device it is sealed to.
    async fn sender_class_of(
        &mut self,
        envelope: &MailboxEnqueue,
    ) -> Result<MailboxSenderClass, Undelivered> {
        let lookup = ResolveMailboxOwner {
            device: envelope.recipient_node.clone(),
        };
        let refusal = match asked(&mut self.owners, lookup).await {
            Outcome::Completed(ownership) => {
                return Ok(ownership
                    .trusted_senders
                    .class_of(&ownership.owner, &envelope.sender_aid));
            }
            Outcome::Rejected { reason, .. } => reason,
            // A lookup writes nothing, so one that failed left nothing to be uncertain of.
            Outcome::Uncertain { reason, .. } => MailboxOwnerRefusal::Unavailable(reason),
        };
        Err(Undelivered::Refused(DeliveryRefusal::Owner(refusal)))
    }

    async fn queued(
        &mut self,
        envelope: &MailboxEnqueue,
        sender_class: MailboxSenderClass,
    ) -> Result<RelayEnqueueReceipt, Undelivered> {
        // The sealed bytes are reference-counted, so the queue's copy shares them.
        let enqueue = EnqueueEnvelope {
            envelope: envelope.clone(),
            sender_class,
        };
        match asked(&mut self.queue, enqueue).await {
            Outcome::Completed(receipt) => Ok(receipt),
            Outcome::Rejected { reason, .. } => {
                Err(Undelivered::Refused(DeliveryRefusal::Queue(reason)))
            }
            Outcome::Uncertain { reason, .. } => Err(Undelivered::Uncertain(reason)),
        }
    }

    async fn announced(&mut self, envelope: &MailboxEnqueue) -> WakeAnnouncement {
        let announce = AnnounceWake {
            signal: RelayWakeSignal::for_enqueue(envelope),
        };
        match asked(&mut self.wakes, announce).await {
            Outcome::Completed(()) => WakeAnnouncement::Announced,
            Outcome::Rejected { reason, .. } | Outcome::Uncertain { reason, .. } => {
                WakeAnnouncement::Unconfirmed(reason)
            }
        }
    }
}
