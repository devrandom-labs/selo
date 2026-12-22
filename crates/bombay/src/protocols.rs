//! Typed call, reply, and refusal contracts of the Selo mesh protocols.
//!
//! Every protocol is served by a `#[bombay::actor(remote = "<name>", wire = "binary")]`
//! actor. Bombay derives read-only fan-out from a `&self` receiver and key routing from a
//! `#[bombay(route_key)]` parameter, both per method, so a contract here is the argument and
//! reply vocabulary of one method rather than a single message enum per protocol.

use selo_core::{
    BoundedTeaserBytes, CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, EnvelopeSaid,
    EventSaid, SequenceNo, WakeClass,
};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::handle::NormalizedHandle;
use crate::wire::{
    FrameBatch, KelRangeLimit, MailboxFetchLimit, MailboxSeq, WireBoundError, check_batch_budget,
};

/// Protocol name of the witness ingress actor.
pub const WITNESS_PROTOCOL: &str = "selo.witness";

/// Protocol name of the registrar ingress actor.
pub const REGISTRAR_PROTOCOL: &str = "selo.registrar";

/// Protocol name of the key-routed device mailbox actor.
pub const DEVICE_MAILBOX_PROTOCOL: &str = "selo.relay";

/// Protocol name of the watcher ingress actor.
pub const WATCHER_PROTOCOL: &str = "selo.watcher";

/// Read-only request for a contiguous run of one controller's key events.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KelRangeQuery {
    /// Controller whose key event log is read.
    pub subject: ControllerAid,
    /// First sequence number to return.
    pub from_sn: SequenceNo,
    /// Most events to return.
    pub limit: KelRangeLimit,
}

/// Why a witness is holding an event instead of receipting it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EscrowCause {
    /// An earlier sequence number has not arrived.
    OutOfOrder,
    /// The controller signatures do not yet meet the signing threshold.
    PartialSignatures,
    /// The delegator has not anchored this delegated event.
    UnanchoredDelegation,
}

/// What a witness did with a submitted key event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WitnessAck {
    /// The event is committed and this witness's receipt is stored.
    Receipted {
        /// The witness receipt for the event.
        receipt: CesrFrame,
    },
    /// The event is held until its dependency arrives.
    Escrowed {
        /// The missing dependency.
        cause: EscrowCause,
    },
}

/// Whether a KEL range reply reached the end of the committed log.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RangeCompleteness {
    /// The reply ends at the latest committed event.
    Complete,
    /// More events follow; query again from `resume_from`.
    More {
        /// Sequence number of the first event not returned.
        resume_from: SequenceNo,
    },
}

/// Committed key events with their receipts, in sequence order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KelRange {
    /// The events, each framed with its attached receipts.
    pub frames: FrameBatch,
    /// Whether the log continues past this reply.
    pub completeness: RangeCompleteness,
}

/// Why a witness refused a call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum WitnessRefusal {
    /// A different validly signed event already holds this sequence number.
    #[error("a conflicting event is already recorded at this sequence number")]
    Duplicitous {
        /// SAID of the event already recorded.
        recorded: EventSaid,
    },
    /// The frame is not a valid key event for the controller's current key state.
    #[error("the event failed verification")]
    InvalidEvent,
    /// The witness holds no key event log for the controller.
    #[error("the controller is unknown to this witness")]
    UnknownSubject,
    /// The caller exhausted its rate or byte budget.
    #[error("the caller's quota is exhausted")]
    QuotaExceeded,
    /// The commit outcome is unknown; resubmitting the same event is safe.
    #[error("the commit outcome is unknown")]
    CommitUncertain,
    /// The witness cannot serve the call right now.
    #[error("the witness is unavailable")]
    Unavailable,
}

/// Claim of a handle by a controller, proven by its root-signed reply message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleClaim {
    /// Handle being claimed.
    pub handle: NormalizedHandle,
    /// Controller claiming it.
    pub controller: ControllerAid,
    /// The claim as a reply message signed by the controller's root keys.
    pub root_signed_reply: CesrFrame,
}

/// Publication of a controller's device directory, proven by its root-signed reply message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDirectoryPublication {
    /// Controller whose devices are listed.
    pub controller: ControllerAid,
    /// The directory as a reply message signed by the controller's root keys.
    pub root_signed_reply: CesrFrame,
}

/// The registrar recorded a handle claim.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleClaimReceipt {
    /// Handle now held.
    pub handle: NormalizedHandle,
    /// Controller holding it.
    pub controller: ControllerAid,
}

/// The registrar accepted a newer device directory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BadaRevisionReceipt {
    /// Controller whose directory advanced.
    pub controller: ControllerAid,
    /// Key event sequence number the accepted directory was signed under.
    pub kel_sn: SequenceNo,
}

/// A handle claim together with the signed message that proves it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedHandleRecord {
    /// Handle held.
    pub handle: NormalizedHandle,
    /// Controller holding it.
    pub controller: ControllerAid,
    /// The root-signed reply message a resolver re-verifies.
    pub root_signed_reply: CesrFrame,
}

/// Whether a handle is currently held.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HandleResolution {
    /// The handle is held.
    Claimed {
        /// The claim and its proof.
        record: Box<VerifiedHandleRecord>,
    },
    /// Nobody holds the handle.
    Unclaimed,
}

/// Why the registrar refused a call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum RegistrarRefusal {
    /// Another controller already holds the handle.
    #[error("the handle is held by another controller")]
    HandleTaken {
        /// Controller holding the handle.
        holder: ControllerAid,
    },
    /// The signed message does not bind the handle and controller named in the call.
    #[error("the signed message does not match the call")]
    InvalidClaimBinding,
    /// The signed message is not newer than the one already accepted.
    #[error("the signed message is stale or replayed")]
    StaleOrReplayedClaim,
    /// The message is not signed by the controller's root keys.
    #[error("the message is not signed by the controller's root keys")]
    UnauthorizedController,
    /// The caller exhausted its rate or byte budget.
    #[error("the caller's quota is exhausted")]
    QuotaExceeded,
    /// The commit outcome is unknown; repeating the same call is safe.
    #[error("the commit outcome is unknown")]
    CommitUncertain,
    /// The registrar cannot serve the call right now.
    #[error("the registrar is unavailable")]
    Unavailable,
}

/// One sealed envelope offered to a device mailbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxEnqueue {
    /// SAID the mailbox deduplicates the envelope on.
    pub envelope_said: EnvelopeSaid,
    /// Deterministic identifier of the command the envelope carries.
    pub command_id: CommandSaid,
    /// The end-to-end encrypted envelope.
    pub sealed_envelope: CesrFrame,
    /// Encrypted teaser to forward with the wake, when the sender supplies one.
    pub sealed_push_teaser: Option<BoundedTeaserBytes>,
    /// Urgency of the wake.
    pub wake_class: WakeClass,
}

/// Request for the envelopes queued after one mailbox position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxFetch {
    /// Position the device has already received through.
    pub after_seq: MailboxSeq,
    /// Most envelopes to return.
    pub limit: MailboxFetchLimit,
}

/// Whether an enqueue stored a new envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EnqueueDisposition {
    /// The envelope was stored.
    Enqueued,
    /// The mailbox already held this envelope.
    Deduplicated,
}

/// The mailbox holds the envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEnqueueReceipt {
    /// Mailbox position of the envelope.
    pub seq: MailboxSeq,
    /// Whether this call stored it.
    pub disposition: EnqueueDisposition,
}

/// One queued envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayQueuedItem {
    /// Mailbox position of the envelope.
    pub seq: MailboxSeq,
    /// SAID of the envelope.
    pub envelope_said: EnvelopeSaid,
    /// The end-to-end encrypted envelope.
    pub sealed_envelope: CesrFrame,
}

/// Queued envelopes returned together, bounded so the reply fits the high-assurance wire.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct MailboxBatch {
    items: Vec<RelayQueuedItem>,
}

impl MailboxBatch {
    /// Bound `items` to the shared batch item and byte budget.
    ///
    /// # Errors
    /// Returns [`WireBoundError`] if either bound is exceeded.
    pub fn new(items: Vec<RelayQueuedItem>) -> Result<Self, WireBoundError> {
        check_batch_budget(
            items.len(),
            items
                .iter()
                .map(|item| item.sealed_envelope.as_bytes().len()),
        )?;
        Ok(Self { items })
    }

    /// Borrow the queued envelopes in mailbox order.
    #[must_use]
    pub fn items(&self) -> &[RelayQueuedItem] {
        &self.items
    }

    /// Take the queued envelopes in mailbox order.
    #[must_use]
    pub fn into_items(self) -> Vec<RelayQueuedItem> {
        self.items
    }
}

impl<'de> Deserialize<'de> for MailboxBatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<RelayQueuedItem>::deserialize(deserializer)
            .and_then(|items| Self::new(items).map_err(de::Error::custom))
    }
}

/// The mailbox deleted every envelope through one position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAckReceipt {
    /// Position the mailbox is now empty through.
    pub acked_through: MailboxSeq,
}

/// Why a device mailbox refused a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum RelayRefusal {
    /// The slice reserved for the device's own controller is full.
    #[error("the owner-reserved mailbox slice is full")]
    OwnerQuotaExceeded,
    /// The slice shared by external senders is full or the sender exceeded its rate.
    #[error("the external-sender mailbox slice is full")]
    ExternalQuotaExceeded,
    /// Only the mailbox's own device may fetch or acknowledge.
    #[error("the caller is not the mailbox's device")]
    UnauthorizedCaller,
    /// The relay hosts no mailbox for the recipient.
    #[error("the recipient has no mailbox on this relay")]
    UnknownRecipient,
    /// The commit outcome is unknown; repeating the same call is safe.
    #[error("the commit outcome is unknown")]
    CommitUncertain,
    /// The relay cannot serve the call right now.
    #[error("the relay is unavailable")]
    Unavailable,
}

/// Two validly signed, different events one controller issued at one sequence number.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicityEvidence {
    /// SAID of the recorded evidence.
    pub evidence_said: DelEvidenceSaid,
    /// Controller that issued both events.
    pub subject: ControllerAid,
    /// Sequence number both events claim.
    pub sn: SequenceNo,
    /// One of the conflicting events.
    pub first: CesrFrame,
    /// The other conflicting event.
    pub second: CesrFrame,
}

/// What a watcher has concluded about one controller's key event log.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DuplicityStanding {
    /// The watcher has seen no events for the controller.
    Unobserved,
    /// Every witness agrees through this sequence number.
    Consistent {
        /// Latest sequence number the watcher compared.
        observed_through: SequenceNo,
    },
    /// The controller issued conflicting events.
    Duplicitous {
        /// The two conflicting events.
        evidence: Box<DuplicityEvidence>,
    },
}

/// Why a watcher refused a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, thiserror::Error)]
pub enum WatcherRefusal {
    /// The caller exhausted its rate budget.
    #[error("the caller's quota is exhausted")]
    QuotaExceeded,
    /// The watcher cannot serve the call right now.
    #[error("the watcher is unavailable")]
    Unavailable,
}
