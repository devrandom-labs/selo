//! Delivery to a device mailbox for a sender outside the mesh.
//!
//! A gateway forwards the envelope, so the call proves only the gateway. The sender proves
//! itself with an `exn` it signed over this delivery, checked under keys the relay
//! establishes: from its own directory for a sender the owner trusts, and from the key event
//! log the sender supplies only for a stranger, who is never classed above
//! [`ExternalSenderClass::OpenExternal`].

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::num::NonZeroU16;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use bombay::ports::identity::PrincipalAid;
use keri_codec::{ExnAttributes, JsonObjectView};
use selo_bombay::{
    EnqueueDisposition, ExternalMailboxEnqueue, FrameBatch, PrincipalRole, RelayEnqueueReceipt,
    RelayRefusal, RelayWakeSignal, principal_role,
};
use selo_core::{ControllerAid, EnvelopeSaid, EventSaid, InfraNodeAid};
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, UtcTimestamp, VerificationPolicy, VerifiedEnvelope, VerifiedKel,
    Verifier,
};

use crate::backend_call::asked;
use crate::device_mailbox::{
    DeliverExternalEnvelope, MailboxBackend, MailboxOperation, MailboxOperationKind,
    MailboxOutcome, MailboxSettlement,
};
use crate::mailbox_delivery::{
    AnnounceWake, DeliveryRefusal, MailboxOwnerRefusal, MailboxOwnership, ResolveMailboxOwner,
};
use crate::relay_queue::{
    AckEnvelopes, EnqueueEnvelope, EnqueueExternalEnvelope, ExternalSenderClass, FetchEnvelopes,
    MailboxSenderClass,
};
use crate::store_fault::StoreFault;
use crate::witness_ingress::WitnessClock;
use crate::witness_quorum::WitnessTailStatus;

/// How much longer than its freshness window an `exn` is remembered, in seconds.
///
/// It covers a clock set back a little between two deliveries.
const REPLAY_MEMORY_MARGIN_S: u64 = 60;

/// Look up a sender's witness-verified key event log in the relay's own directory.
///
/// `None` means the directory does not know the sender. A directory that cannot say is a
/// refusal, because only a sender known to be absent may be judged by the log it supplies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveSenderVerifiedKel {
    /// The sender asked about.
    pub sender: ControllerAid,
}

impl OwnedItem for ResolveSenderVerifiedKel {
    type Accepted = Option<ResolvedSenderKel>;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// A sender's verified key event log, and whether its witnesses hold a later event.
#[derive(Clone, Debug)]
pub struct ResolvedSenderKel {
    /// The log at the longest fully witnessed prefix.
    pub verified: VerifiedKel,
    /// Whether an authenticated but under-witnessed event follows that prefix.
    pub tail_status: WitnessTailStatus,
}

/// Judge whether the sender of an externally proven delivery is who its proof names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmitExternalSender {
    /// The delivery and its verified caller.
    pub delivery: DeliverExternalEnvelope,
    /// Who owns the recipient's mailbox, and whom the owner trusts.
    pub ownership: MailboxOwnership,
}

/// A sender whose signed message proves the delivery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedExternalSender {
    /// What the sender is to the mailbox's owner.
    pub sender_class: ExternalSenderClass,
    /// SAID of the signed `exn`.
    pub exn_said: EventSaid,
    /// When the proof was judged, in seconds since the Unix epoch.
    pub evaluated_at_unix_s: u64,
    /// When the `exn` may be forgotten, in seconds since the Unix epoch.
    pub replay_expires_at_unix_s: u64,
}

impl OwnedItem for AdmitExternalSender {
    type Accepted = AdmittedExternalSender;
    type Rejection = RelayRefusal;
    type Prerequisite = Never;
}

/// Judges which mesh callers may forward externally proven deliveries, and whom they forward.
pub trait ExternalSenderCheck: Service<AdmitExternalSender, StoreFault> {
    /// Judge `caller` alone, before anything is read or computed on its behalf.
    ///
    /// # Errors
    /// Returns [`RelayRefusal::UnauthorizedCaller`] if `caller` may not forward deliveries.
    fn verify_caller(&self, caller: &PrincipalAid) -> Result<(), RelayRefusal>;
}

/// Admit `caller` if it is one of `gateway_aids`.
///
/// A non-transferable principal is the key of the node that signed the call, so a pinned one
/// is that gateway acting as itself.
pub(crate) fn admit_gateway(
    gateway_aids: &BTreeSet<InfraNodeAid>,
    caller: &PrincipalAid,
) -> Result<(), RelayRefusal> {
    match principal_role(caller) {
        Ok(PrincipalRole::Infra(gateway)) if gateway_aids.contains(&gateway) => Ok(()),
        Ok(_) | Err(_) => Err(RelayRefusal::UnauthorizedCaller),
    }
}

/// Admits senders proven by a signed `exn` that a pinned gateway forwards.
#[derive(Clone, Debug)]
pub struct ExnExternalSenderVerifier<DirectoryKels> {
    /// Looks senders up in the relay's own directory.
    pub directory_kels: DirectoryKels,
    /// Gateways allowed to forward deliveries.
    pub gateway_aids: BTreeSet<InfraNodeAid>,
    /// Fewest witnesses a log supplied by a stranger must name.
    ///
    /// A log with no witnesses costs nothing to make, so admitting one would let a single
    /// stranger appear as any number of senders.
    pub min_external_sender_witnesses: NonZeroU16,
    /// Oldest an `exn` may be dated, in seconds before the relay's clock.
    pub max_past_age_s: u64,
    /// Furthest ahead an `exn` may be dated, in seconds after the relay's clock.
    pub max_future_drift_s: u64,
    /// The relay's clock.
    pub clock: WitnessClock,
}

impl<DirectoryKels> Service<AdmitExternalSender, StoreFault>
    for ExnExternalSenderVerifier<DirectoryKels>
where
    DirectoryKels: Service<ResolveSenderVerifiedKel, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut verifier: Self,
        operation: AdmitExternalSender,
    ) -> Outcome<AdmitExternalSender, StoreFault> {
        match verifier.admitted(&operation).await {
            Ok(admitted) => Outcome::Completed(admitted),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}

impl<DirectoryKels> ExternalSenderCheck for ExnExternalSenderVerifier<DirectoryKels>
where
    DirectoryKels: Service<ResolveSenderVerifiedKel, StoreFault> + Clone + 'static,
{
    fn verify_caller(&self, caller: &PrincipalAid) -> Result<(), RelayRefusal> {
        admit_gateway(&self.gateway_aids, caller)
    }
}

/// The dates an `exn` may carry at one reading of the relay's clock.
struct FreshnessWindow {
    evaluated_at_unix_s: u64,
    /// Oldest date admitted, or `None` when the window reaches back past the epoch.
    earliest: Option<UtcTimestamp>,
    latest: UtcTimestamp,
    replay_expires_at_unix_s: u64,
}

impl FreshnessWindow {
    fn admits(&self, dated: UtcTimestamp) -> bool {
        self.earliest.is_none_or(|earliest| earliest <= dated) && dated <= self.latest
    }
}

fn instant(since_unix_epoch: Duration) -> Result<UtcTimestamp, RelayRefusal> {
    i128::try_from(since_unix_epoch.as_nanos())
        .map(UtcTimestamp::from_unix_nanos)
        .map_err(|_past_range| RelayRefusal::Unavailable)
}

/// The class of the envelope's sender, refusing the mailbox's own controller.
///
/// The owner reaches its devices over the mesh, where the call itself proves it, so its
/// reserved slice stays out of a gateway's reach.
fn external_class(
    request: &ExternalMailboxEnqueue,
    ownership: &MailboxOwnership,
) -> Result<ExternalSenderClass, RelayRefusal> {
    match ownership
        .trusted_senders
        .class_of(&ownership.owner, &request.envelope.sender_aid)
    {
        MailboxSenderClass::OwnerController => Err(RelayRefusal::UnauthorizedCaller),
        MailboxSenderClass::TrustedAllowlisted => Ok(ExternalSenderClass::TrustedAllowlisted),
        MailboxSenderClass::OpenExternal => Ok(ExternalSenderClass::OpenExternal),
    }
}

/// Whether the attributes of `exn` name `owner` as the recipient.
fn addressed_to(exn: &VerifiedEnvelope, owner: &ControllerAid) -> bool {
    let ExnAttributes::Block(attributes) = exn.exn().attributes() else {
        return false;
    };
    JsonObjectView::parse(
        attributes.payload().as_bytes(),
        DEFAULT_CESR_FRAME_LIMITS.json,
    )
    .is_ok_and(|view| view.get_str("i") == Some(owner.to_qb64().as_str()))
}

/// The `exn` that proves `request`, authenticated under the current keys of `sender_kel`.
fn proven_exn(
    request: &ExternalMailboxEnqueue,
    owner: &ControllerAid,
    sender_kel: &VerifiedKel,
) -> Result<VerifiedEnvelope, RelayRefusal> {
    let envelope = &request.envelope;
    Verifier::new(VerificationPolicy::standard())
        .verify_signed_message_against(sender_kel, request.proof.signed_exn.as_bytes())
        .ok()
        .filter(|exn| {
            exn.signer_aid() == envelope.sender_aid.as_identifier()
                && exn.envelope_said() == envelope.command_said.as_said()
                && addressed_to(exn, owner)
        })
        .ok_or(RelayRefusal::InvalidExternalSenderProof)
}

impl<DirectoryKels> ExnExternalSenderVerifier<DirectoryKels>
where
    DirectoryKels: Service<ResolveSenderVerifiedKel, StoreFault>,
{
    async fn admitted(
        &mut self,
        admit: &AdmitExternalSender,
    ) -> Result<AdmittedExternalSender, RelayRefusal> {
        let request = &admit.delivery.request;
        admit_gateway(&self.gateway_aids, &admit.delivery.caller)?;
        let sender_class = external_class(request, &admit.ownership)?;
        let sender = ControllerAid::new(request.envelope.sender_aid.as_identifier().clone())
            .map_err(|_not_a_controller| RelayRefusal::InvalidExternalSenderProof)?;
        let window = self.freshness_window()?;
        let sender_kel = match (self.directory_kel(sender).await?, sender_class) {
            (Some(known), _) => known,
            // The owner's trust is in the sender this relay knows, so a log the sender
            // supplies never stands in for a missing one.
            (None, ExternalSenderClass::TrustedAllowlisted) => {
                return Err(RelayRefusal::SenderKeyStateUnavailable);
            }
            (None, ExternalSenderClass::OpenExternal) => {
                self.supplied_kel(request.proof.inline_sender_kel.as_ref())?
            }
        };
        let exn = proven_exn(request, &admit.ownership.owner, &sender_kel)?;
        let dated = UtcTimestamp::parse(exn.datetime())
            .map_err(|_undated| RelayRefusal::InvalidExternalSenderProof)?;
        if !window.admits(dated) {
            return Err(RelayRefusal::StaleOrFutureExternalExn);
        }
        Ok(AdmittedExternalSender {
            sender_class,
            exn_said: EventSaid::new(exn.envelope_said().clone()),
            evaluated_at_unix_s: window.evaluated_at_unix_s,
            replay_expires_at_unix_s: window.replay_expires_at_unix_s,
        })
    }

    fn freshness_window(&self) -> Result<FreshnessWindow, RelayRefusal> {
        let now_ms = (self.clock)()
            .map_err(|_unread| RelayRefusal::Unavailable)?
            .unix_millis();
        let now = Duration::from_millis(now_ms);
        let latest = now
            .checked_add(Duration::from_secs(self.max_future_drift_s))
            .ok_or(RelayRefusal::Unavailable)
            .and_then(instant)?;
        // Rounded up, so that no `exn` is forgotten while its date is still admitted.
        let replay_expires_at_unix_s = now_ms
            .div_ceil(1_000)
            .checked_add(self.max_past_age_s)
            .and_then(|expiry| expiry.checked_add(self.max_future_drift_s))
            .and_then(|expiry| expiry.checked_add(REPLAY_MEMORY_MARGIN_S))
            .ok_or(RelayRefusal::Unavailable)?;
        Ok(FreshnessWindow {
            evaluated_at_unix_s: now.as_secs(),
            earliest: now
                .checked_sub(Duration::from_secs(self.max_past_age_s))
                .map(instant)
                .transpose()?,
            latest,
            replay_expires_at_unix_s,
        })
    }

    /// The log this relay's directory holds for `sender`, or `None` for one it does not know.
    ///
    /// A log with an under-witnessed event after it is refused, because that event may be the
    /// rotation that retired the keys the log ends with.
    async fn directory_kel(
        &mut self,
        sender: ControllerAid,
    ) -> Result<Option<VerifiedKel>, RelayRefusal> {
        match asked(
            &mut self.directory_kels,
            ResolveSenderVerifiedKel { sender },
        )
        .await
        {
            Outcome::Completed(None) => Ok(None),
            Outcome::Completed(Some(ResolvedSenderKel {
                verified,
                tail_status: WitnessTailStatus::Clean,
            })) => Ok(Some(verified)),
            Outcome::Completed(Some(_)) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                Err(RelayRefusal::SenderKeyStateUnavailable)
            }
        }
    }

    /// The log a sender unknown to this relay supplied for itself, once it verifies.
    fn supplied_kel(&self, supplied: Option<&FrameBatch>) -> Result<VerifiedKel, RelayRefusal> {
        let frames = supplied.ok_or(RelayRefusal::SenderKeyStateUnavailable)?;
        let stream = frames
            .frames()
            .iter()
            .flat_map(|frame| frame.as_bytes().iter().copied())
            .collect::<Vec<u8>>();
        let policy = VerificationPolicy::standard()
            .min_witnesses(u32::from(self.min_external_sender_witnesses.get()));
        Verifier::new(policy)
            .verify_kel_stream(&stream)
            .map_err(|_unverified| RelayRefusal::InvalidExternalSenderProof)
    }
}

/// The backends of a relay that also serves externally proven deliveries.
///
/// Built by [`MailboxBackend::with_external`].
#[derive(Clone, Debug)]
pub struct ExternalMailboxBackend<Owners, Queue, Wakes, External> {
    /// Serves every other mailbox operation.
    pub mailbox: MailboxBackend<Owners, Queue, Wakes>,
    /// Admits the senders of externally proven deliveries.
    pub external: External,
}

impl<Owners, Queue, Wakes, External> Service<MailboxOperation, Infallible>
    for ExternalMailboxBackend<Owners, Queue, Wakes, External>
where
    Owners: Service<ResolveMailboxOwner, StoreFault> + Clone + 'static,
    Queue: Service<EnqueueEnvelope, StoreFault>
        + Service<EnqueueExternalEnvelope, StoreFault>
        + Service<FetchEnvelopes, StoreFault>
        + Service<AckEnvelopes, StoreFault>
        + Clone
        + 'static,
    Wakes: Service<AnnounceWake, StoreFault> + Clone + 'static,
    External: ExternalSenderCheck + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut backend: Self,
        operation: MailboxOperation,
    ) -> Outcome<MailboxOperation, Infallible> {
        let MailboxOperation { ticket, kind } = operation;
        match kind {
            MailboxOperationKind::DeliverExternal(delivery) => {
                Outcome::Completed(MailboxSettlement {
                    ticket,
                    outcome: MailboxOutcome::Enqueued(backend.deliver_external(*delivery).await),
                })
            }
            kind @ (MailboxOperationKind::Deliver(_)
            | MailboxOperationKind::Fetch(_)
            | MailboxOperationKind::Ack(_)) => {
                asked(&mut backend.mailbox, MailboxOperation { ticket, kind }).await
            }
        }
    }
}

impl<Owners, Queue, Wakes, External> ExternalMailboxBackend<Owners, Queue, Wakes, External>
where
    Owners: Service<ResolveMailboxOwner, StoreFault>,
    Queue: Service<EnqueueExternalEnvelope, StoreFault>,
    Wakes: Service<AnnounceWake, StoreFault>,
    External: ExternalSenderCheck,
{
    async fn deliver_external(
        &mut self,
        delivery: DeliverExternalEnvelope,
    ) -> Result<RelayEnqueueReceipt, RelayRefusal> {
        self.external.verify_caller(&delivery.caller)?;
        let envelope = delivery.request.envelope.clone();
        let derived = EnvelopeSaid::derive(&envelope.sealed_envelope)
            .map_err(|fault| DeliveryRefusal::EnvelopeSaidUnderivable(fault).to_wire())?;
        if derived != envelope.envelope_said {
            return Err(RelayRefusal::EnvelopeSaidMismatch);
        }
        let ownership = self.ownership_of(&delivery).await?;
        let admit = AdmitExternalSender {
            delivery,
            ownership,
        };
        let admitted = match asked(&mut self.external, admit).await {
            Outcome::Completed(admitted) => admitted,
            Outcome::Rejected { reason, .. } => return Err(reason),
            // Judging a proof writes nothing, so a failure left nothing to be uncertain of.
            Outcome::Uncertain { .. } => return Err(RelayRefusal::Unavailable),
        };
        let wake = AnnounceWake {
            signal: RelayWakeSignal::for_enqueue(&envelope),
        };
        let enqueue = EnqueueExternalEnvelope {
            envelope,
            sender_class: admitted.sender_class,
            exn_said: admitted.exn_said,
            evaluated_at_unix_s: admitted.evaluated_at_unix_s,
            replay_expires_at_unix_s: admitted.replay_expires_at_unix_s,
        };
        let receipt = match asked(&mut self.mailbox.queue, enqueue).await {
            Outcome::Completed(receipt) => receipt,
            Outcome::Rejected { reason, .. } => {
                return Err(DeliveryRefusal::Queue(reason).to_wire());
            }
            Outcome::Uncertain { .. } => return Err(RelayRefusal::CommitUncertain),
        };
        if receipt.disposition == EnqueueDisposition::Enqueued {
            self.announce(wake).await;
        }
        Ok(receipt)
    }

    async fn ownership_of(
        &mut self,
        delivery: &DeliverExternalEnvelope,
    ) -> Result<MailboxOwnership, RelayRefusal> {
        let lookup = ResolveMailboxOwner {
            device: delivery.request.envelope.recipient_node.clone(),
        };
        let refusal = match asked(&mut self.mailbox.owners, lookup).await {
            Outcome::Completed(ownership) => return Ok(ownership),
            Outcome::Rejected { reason, .. } => reason,
            // A lookup writes nothing, so one that failed left nothing to be uncertain of.
            Outcome::Uncertain { reason, .. } => MailboxOwnerRefusal::Unavailable(reason),
        };
        Err(DeliveryRefusal::Owner(refusal).to_wire())
    }

    /// Announce a queued envelope. One whose wake is lost stays queued, and its device reads
    /// it the next time it fetches.
    async fn announce(&mut self, wake: AnnounceWake) {
        match asked(&mut self.mailbox.wakes, wake).await {
            Outcome::Completed(()) | Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {}
        }
    }
}
