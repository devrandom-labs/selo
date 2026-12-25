//! Typed call, reply, and refusal contracts of the Selo mesh protocols.
//!
//! Every protocol is served by a `#[bombay::actor(remote = "<name>", wire = "binary")]`
//! actor. Bombay derives read-only fan-out from a `&self` receiver and key routing from a
//! `#[bombay(route_key)]` parameter, both per method, so a contract here is the argument and
//! reply vocabulary of one method rather than a single message enum per protocol.

use selo_core::{
    CesrFrame, CommandSaid, ControllerAid, DelEvidenceSaid, DeviceNodeAid, EnvelopeContext,
    EnvelopeSaid, EventSaid, PushTeaserContext, SealedPushTeaser, SealedRelayEnvelope, SenderAid,
    SequenceNo, WakeClass,
};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::handle::NormalizedHandle;
use crate::wire::{
    FrameBatch, KelRangeLimit, MailboxCursor, MailboxFetchLimit, MailboxSeq, WireBoundError,
    check_batch_budget,
};

/// Protocol name of the witness ingress actor.
pub const WITNESS_PROTOCOL: &str = "selo.witness";

/// Protocol name of the registrar ingress actor.
pub const REGISTRAR_PROTOCOL: &str = "selo.registrar";

/// Protocol name of the key-routed device mailbox actor.
pub const DEVICE_MAILBOX_PROTOCOL: &str = "selo.relay";

/// Protocol name of the watcher ingress actor.
pub const WATCHER_PROTOCOL: &str = "selo.watcher";

/// Protocol name of the transaction event log registry ingress actor.
pub const TEL_REGISTRY_PROTOCOL: &str = "selo.tel";

/// Protocol name of the short-lived authorization grant ingress actor.
pub const OAUTH_GRANT_PROTOCOL: &str = "selo.oauth_grants";

/// Endpoint role in which a controller's root keys list one of its devices in its directory.
pub const DEVICE_DIRECTORY_ROLE: &str = "selo.device";

/// Endpoint role in which a controller's root keys allowlist a sender for the trusted slice
/// of its devices' mailboxes.
pub const TRUSTED_MAILBOX_SENDER_ROLE: &str = "selo.trusted-mailbox-sender";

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

/// A KEL range reply that would stall the reader following it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KelRangeError {
    /// The reply carries no event yet claims more follow.
    #[error("a KEL range with no events claims more events follow")]
    EmptyRangeClaimsMore,
    /// The reply resumes at or before the sequence number it was asked from.
    #[error(
        "a KEL range asked from sequence number {} resumes at {}",
        .asked_from.value(),
        .resume_from.value()
    )]
    DidNotAdvance {
        /// First sequence number the query asked for.
        asked_from: SequenceNo,
        /// Sequence number the reply says to continue from.
        resume_from: SequenceNo,
    },
}

/// Committed key events with their receipts, in sequence order.
///
/// A range that says more events follow always carries at least one event,
/// and [`KelRange::next_query`] refuses a reply that does not move past the
/// query it answers, so a reader paging through a log advances on every reply.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "KelRangeWire")]
pub struct KelRange {
    frames: FrameBatch,
    completeness: RangeCompleteness,
}

/// Wire form of [`KelRange`] before its invariant is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename = "KelRange")]
struct KelRangeWire {
    frames: FrameBatch,
    completeness: RangeCompleteness,
}

impl TryFrom<KelRangeWire> for KelRange {
    type Error = KelRangeError;

    fn try_from(wire: KelRangeWire) -> Result<Self, Self::Error> {
        Self::new(wire.frames, wire.completeness)
    }
}

impl KelRange {
    /// Pair `frames` with whether the log continues past them.
    ///
    /// # Errors
    /// Returns [`KelRangeError::EmptyRangeClaimsMore`] for no frames with
    /// [`RangeCompleteness::More`].
    pub fn new(frames: FrameBatch, completeness: RangeCompleteness) -> Result<Self, KelRangeError> {
        if frames.frames().is_empty() && matches!(completeness, RangeCompleteness::More { .. }) {
            return Err(KelRangeError::EmptyRangeClaimsMore);
        }
        Ok(Self {
            frames,
            completeness,
        })
    }

    /// The events, each framed with its attached receipts.
    #[must_use]
    pub const fn frames(&self) -> &FrameBatch {
        &self.frames
    }

    /// Take the events, each framed with its attached receipts.
    #[must_use]
    pub fn into_frames(self) -> FrameBatch {
        self.frames
    }

    /// Whether the log continues past this reply.
    #[must_use]
    pub const fn completeness(&self) -> RangeCompleteness {
        self.completeness
    }

    /// The query that continues after this reply to `asked`, or `None` once
    /// the log is complete.
    ///
    /// # Errors
    /// Returns [`KelRangeError::DidNotAdvance`] if the reply resumes at or
    /// before `asked.from_sn`.
    pub fn next_query(
        &self,
        asked: &KelRangeQuery,
    ) -> Result<Option<KelRangeQuery>, KelRangeError> {
        match self.completeness {
            RangeCompleteness::Complete => Ok(None),
            RangeCompleteness::More { resume_from } if resume_from > asked.from_sn => {
                Ok(Some(KelRangeQuery {
                    subject: asked.subject.clone(),
                    from_sn: resume_from,
                    limit: asked.limit,
                }))
            }
            RangeCompleteness::More { resume_from } => Err(KelRangeError::DidNotAdvance {
                asked_from: asked.from_sn,
                resume_from,
            }),
        }
    }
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

/// Query a delegated device's current BADA directory standing under its root controller.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStandingQuery {
    /// Root controller whose directory is queried.
    pub controller: ControllerAid,
    /// Delegated device whose standing is checked.
    pub device: DeviceNodeAid,
}

/// Whether a delegated device is currently listed in its root controller's BADA directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DeviceStanding {
    /// The device is actively listed (`/end/role/add` is the latest BADA record).
    Listed,
    /// The device was explicitly withdrawn (`/end/role/cut` is the latest BADA record).
    Withdrawn,
    /// The controller has no directory record for this device.
    Unlisted,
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

/// One sealed envelope offered to a device mailbox, with the context its seal is bound to.
///
/// A sealed frame carries none of `sender_aid`, `recipient_node`, `command_said`, and
/// `wake_class`, yet its seal binds all four, so the recipient can open it only if the relay
/// hands every one of them on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxEnqueue {
    /// SAID the mailbox deduplicates the envelope on.
    pub envelope_said: EnvelopeSaid,
    /// Device the envelope is sealed to, whose mailbox the call must be routed to.
    pub recipient_node: DeviceNodeAid,
    /// Identifier the envelope is signed as.
    pub sender_aid: SenderAid,
    /// Deterministic identifier of the command the envelope carries.
    pub command_said: CommandSaid,
    /// Urgency of the wake.
    pub wake_class: WakeClass,
    /// The end-to-end encrypted envelope.
    pub sealed_envelope: SealedRelayEnvelope,
    /// Key push services collapse this wake on, when it is not the command's own SAID.
    pub collapse_key: Option<CommandSaid>,
    /// Encrypted teaser to forward with the wake, when the sender supplies one.
    pub push_teaser: Option<SealedPushTeaser>,
}

impl MailboxEnqueue {
    /// Context the sealed envelope is bound to.
    #[must_use]
    pub fn context(&self) -> EnvelopeContext {
        EnvelopeContext::new(
            self.sender_aid.clone(),
            self.recipient_node.clone(),
            self.command_said.clone(),
            self.wake_class,
        )
    }

    /// Context the push teaser is bound to: the envelope's own and the envelope's SAID.
    #[must_use]
    pub fn teaser_context(&self) -> PushTeaserContext {
        PushTeaserContext::new(self.context(), self.envelope_said.clone())
    }

    /// This envelope as the recipient's mailbox holds it at `seq`.
    #[must_use]
    pub fn queued_at(&self, seq: MailboxSeq) -> RelayQueuedItem {
        RelayQueuedItem {
            seq,
            envelope_said: self.envelope_said.clone(),
            sender_aid: self.sender_aid.clone(),
            command_said: self.command_said.clone(),
            wake_class: self.wake_class,
            sealed_envelope: self.sealed_envelope.clone(),
        }
    }
}

/// What proves the sender of an envelope that reached the mesh through a gateway.
///
/// The caller of such an enqueue is the gateway, so the sender is proven by a message it
/// signed rather than by the call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSenderProof {
    /// The `exn` message the sender signed over this delivery.
    pub signed_exn: CesrFrame,
    /// The sender's key event log, for a sender the relay's directory does not know.
    pub inline_sender_kel: Option<FrameBatch>,
}

/// One sealed envelope a gateway offers to a device mailbox for a sender outside the mesh.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalMailboxEnqueue {
    /// The envelope and the context its seal is bound to.
    pub envelope: MailboxEnqueue,
    /// What proves that `envelope.sender_aid` sent it.
    pub proof: ExternalSenderProof,
}

/// Request for the envelopes queued after one mailbox position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxFetch {
    /// How far the device has already received.
    pub after: MailboxCursor,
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

/// One queued envelope with everything but the recipient that its seal is bound to.
///
/// The device fetching its own mailbox supplies the recipient: itself.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayQueuedItem {
    /// Mailbox position of the envelope.
    pub seq: MailboxSeq,
    /// SAID of the envelope.
    pub envelope_said: EnvelopeSaid,
    /// Identifier the envelope is signed as.
    pub sender_aid: SenderAid,
    /// Deterministic identifier of the command the envelope carries.
    pub command_said: CommandSaid,
    /// Urgency the envelope was enqueued with.
    pub wake_class: WakeClass,
    /// The end-to-end encrypted envelope.
    pub sealed_envelope: SealedRelayEnvelope,
}

impl RelayQueuedItem {
    /// Context the sealed envelope is bound to, for the device `recipient_node` whose
    /// mailbox held it.
    #[must_use]
    pub fn context(&self, recipient_node: &DeviceNodeAid) -> EnvelopeContext {
        EnvelopeContext::new(
            self.sender_aid.clone(),
            recipient_node.clone(),
            self.command_said.clone(),
            self.wake_class,
        )
    }
}

/// A set of queued envelopes that cannot be one mailbox reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MailboxBatchError {
    /// The batch exceeds the shared item or byte budget.
    #[error(transparent)]
    Budget(#[from] WireBoundError),
    /// An envelope does not sit at a later position than the one before it.
    #[error(
        "mailbox batch position {} does not follow position {}",
        .next.value(),
        .previous.value()
    )]
    OutOfOrder {
        /// Position of the earlier item.
        previous: MailboxSeq,
        /// Position of the item after it.
        next: MailboxSeq,
    },
    /// Two items carry the same envelope.
    #[error("mailbox batch repeats an envelope at position {}", .seq.value())]
    DuplicateEnvelope {
        /// Position of the repeated envelope.
        seq: MailboxSeq,
    },
}

/// Queued envelopes returned together, bounded so the reply fits the high-assurance wire.
///
/// Positions rise strictly and no envelope appears twice, on construction and on decode.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct MailboxBatch {
    items: Vec<RelayQueuedItem>,
}

impl MailboxBatch {
    /// Admit `items` as one reply.
    ///
    /// # Errors
    /// Returns [`MailboxBatchError::Budget`] if the shared item or byte budget is exceeded,
    /// [`MailboxBatchError::OutOfOrder`] unless positions rise strictly, or
    /// [`MailboxBatchError::DuplicateEnvelope`] if an envelope SAID repeats.
    pub fn new(items: Vec<RelayQueuedItem>) -> Result<Self, MailboxBatchError> {
        check_batch_budget(
            items.len(),
            items
                .iter()
                .map(|item| item.sealed_envelope.as_bytes().len()),
        )?;
        if let Some((previous, next)) = items
            .iter()
            .zip(items.iter().skip(1))
            .find(|(previous, next)| previous.seq >= next.seq)
        {
            return Err(MailboxBatchError::OutOfOrder {
                previous: previous.seq,
                next: next.seq,
            });
        }
        // At most `MAX_FRAME_BATCH_ITEMS` items, so the quadratic scan allocates nothing.
        if let Some((_index, repeated)) = items.iter().enumerate().find(|(index, item)| {
            items
                .iter()
                .take(*index)
                .any(|earlier| earlier.envelope_said == item.envelope_said)
        }) {
            return Err(MailboxBatchError::DuplicateEnvelope { seq: repeated.seq });
        }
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
    /// The slice reserved for the senders the device's controller allowlisted is full, or
    /// the sender already holds its share of it.
    #[error("the trusted-sender mailbox slice has no room for this sender")]
    TrustedQuotaExceeded,
    /// The slice every other sender shares is full, or the sender already holds its share
    /// of it.
    ///
    /// The two are told alike, so a sender learns nothing of what others queued.
    #[error("the external-sender mailbox slice has no room for this sender")]
    ExternalQuotaExceeded,
    /// Only the mailbox's own device may fetch or acknowledge.
    #[error("the caller is not the mailbox's device")]
    UnauthorizedCaller,
    /// The envelope is sealed to a different device than the mailbox the call reached.
    #[error("the envelope is sealed to a different device than this mailbox's")]
    MisroutedEnvelope,
    /// The SAID the envelope states is not the one its sealed bytes derive.
    ///
    /// A mailbox deduplicates on that SAID and its wake names it, so an envelope queued
    /// under another's SAID would take that envelope's place.
    #[error("the envelope's SAID is not the digest of its sealed bytes")]
    EnvelopeSaidMismatch,
    /// The sender's signed `exn` does not verify, or proves a different delivery.
    #[error("the external sender's proof does not verify for this envelope")]
    InvalidExternalSenderProof,
    /// The sender's signed `exn` is dated outside the relay's freshness window.
    #[error("the external sender's signed message is stale or dated in the future")]
    StaleOrFutureExternalExn,
    /// The sender's signed `exn` already delivered another envelope to this device.
    #[error("the external sender's signed message was already used")]
    ReplayedExternalExn,
    /// The relay cannot establish the sender's current keys.
    #[error("the external sender's key state is unavailable")]
    SenderKeyStateUnavailable,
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
