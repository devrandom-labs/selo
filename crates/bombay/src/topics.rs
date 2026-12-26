//! Closed set of Selo mesh topics, their typed payloads, and who may subscribe to them.

use std::collections::BTreeSet;

use bombay::ports::identity::{
    AuthorizationDenial, CallerSession, ConcreteSegmentError, PrincipalAid, TopicName,
    TopicPublicationBinding, TopicPublisherId,
};
use selo_core::{
    CommandSaid, ControllerAid, DeviceNodeAid, EnvelopeContext, EnvelopeSaid, EventSaid,
    InfraNodeAid, PushTeaserContext, SealedPushTeaser, SenderAid, SequenceNo, WakeClass,
};
use serde::{Deserialize, Serialize};

use crate::key_directory::{InfraTrustStatus, KeyDirectory, KeyLookupError};
use crate::mesh_aid::{PrincipalRole, infra_node_aid, principal_role};
use crate::protocols::MailboxEnqueue;
use crate::witness_bindings::WitnessBindings;

/// Topic a witness publishes on once its receipt for a committed event is stored.
pub const WITNESS_RECEIPTED_TOPIC: &str = "selo/witness/receipted";

/// Topic a relay publishes on when a device mailbox accepts an envelope.
pub const RELAY_WAKE_SIGNAL_TOPIC: &str = "selo/relay/wake";

/// Topic a hub publishes on once it has committed a credential revocation.
pub const TEL_REVOKED_TOPIC: &str = "selo/tel/revoked";

/// Topic a registrar publishes on once it has recorded a device's withdrawal.
pub const REGISTRAR_CUT_TOPIC: &str = "selo/registrar/cut";

/// Every topic a Selo node publishes; a name outside this set is never subscribable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SeloTopic {
    /// Carries [`WitnessReceipted`].
    WitnessReceipted,
    /// Carries [`RelayWakeSignal`].
    RelayWakeSignal,
    /// Carries [`TelRevokedNotice`].
    TelRevoked,
    /// Carries [`RegistrarCutNotice`].
    RegistrarCut,
}

impl SeloTopic {
    /// Every topic, in declaration order.
    pub const ALL: [Self; 4] = [
        Self::WitnessReceipted,
        Self::RelayWakeSignal,
        Self::TelRevoked,
        Self::RegistrarCut,
    ];

    /// Canonical slash-separated path of this topic.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::WitnessReceipted => WITNESS_RECEIPTED_TOPIC,
            Self::RelayWakeSignal => RELAY_WAKE_SIGNAL_TOPIC,
            Self::TelRevoked => TEL_REVOKED_TOPIC,
            Self::RegistrarCut => REGISTRAR_CUT_TOPIC,
        }
    }

    /// The topic `name` denotes, matched on its exact path.
    #[must_use]
    pub fn classify(name: &TopicName) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|topic| topic.path() == name.as_str())
    }
}

impl TryFrom<SeloTopic> for TopicName {
    type Error = ConcreteSegmentError;

    fn try_from(topic: SeloTopic) -> Result<Self, Self::Error> {
        Self::try_from(topic.path())
    }
}

/// Whether an infrastructure node holds a subscription grant for one [`SeloTopic`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicSubscriberStatus {
    /// The deployment granted this node the topic.
    Authorized,
    /// No grant covers this node for the topic.
    Unauthorized,
}

/// Admit `subscriber` to `topic` only when the topic is in the closed set, the subscriber is
/// an infrastructure node the deployment trusts right now, and the directory holds a grant
/// for that node and topic.
///
/// Every Selo topic carries deployment-wide traffic, so a device or controller principal is
/// refused whatever the directory answers.
pub(crate) fn authorize_topic_subscriber<D: KeyDirectory>(
    directory: &D,
    subscriber: &CallerSession,
    topic: &TopicName,
) -> Result<(), AuthorizationDenial> {
    let topic = SeloTopic::classify(topic).ok_or(AuthorizationDenial::Forbidden)?;
    let Ok(PrincipalRole::Infra(node)) = principal_role(&subscriber.principal) else {
        return Err(AuthorizationDenial::Forbidden);
    };
    // `AuthorizationDenial` carries no cause, so a directory outage denies like a missing grant.
    match (
        directory.infra_trust(&node),
        directory.topic_subscriber(topic, &node),
    ) {
        (Ok(InfraTrustStatus::Trusted), Ok(TopicSubscriberStatus::Authorized)) => Ok(()),
        (Ok(_) | Err(_), Ok(_) | Err(_)) => Err(AuthorizationDenial::Forbidden),
    }
}

/// Whether the node that signed a publication may publish on its topic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TopicPublisherStanding {
    /// The topic is outside the closed set, or its publisher is a trusted infrastructure node
    /// publishing as itself.
    Admitted,
    /// The topic is in the closed set and its publisher is not such a node.
    Refused,
}

/// The infrastructure node that signed a publication as its own principal, or `None` when the
/// publisher is no such node.
fn infrastructure_publisher(publisher: &TopicPublisherId) -> Option<InfraNodeAid> {
    let node = infra_node_aid(&publisher.node).ok()?;
    (publisher.principal == PrincipalAid::from(publisher.node.clone())).then_some(node)
}

/// Decide whether `binding`'s publisher may publish on its topic.
///
/// A topic in the closed set is published only by an infrastructure node the deployment
/// trusts right now, acting as its own principal. Other topics are left to the directory's
/// publication grants.
pub(crate) fn topic_publisher_standing<D: KeyDirectory>(
    directory: &D,
    binding: &TopicPublicationBinding,
) -> Result<TopicPublisherStanding, KeyLookupError> {
    if SeloTopic::classify(&binding.topic).is_none() {
        return Ok(TopicPublisherStanding::Admitted);
    }
    let Some(node) = infrastructure_publisher(&binding.publisher) else {
        return Ok(TopicPublisherStanding::Refused);
    };
    Ok(match directory.infra_trust(&node)? {
        InfraTrustStatus::Trusted => TopicPublisherStanding::Admitted,
        InfraTrustStatus::Untrusted => TopicPublisherStanding::Refused,
    })
}

/// A witness's notice that it stored its receipt for one committed key event, as published.
///
/// The notice names its own witness, which a publisher could set to any node. The fields are
/// readable only through [`VerifiedWitnessReceipted`], which requires the named witness to be
/// the node that signed the publication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessReceipted {
    aid: ControllerAid,
    sn: SequenceNo,
    event_said: EventSaid,
    witness: InfraNodeAid,
}

impl WitnessReceipted {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::WitnessReceipted;

    /// The notice `witness` publishes for its receipt of `aid`'s event `event_said` at `sn`.
    #[must_use]
    pub const fn new(
        aid: ControllerAid,
        sn: SequenceNo,
        event_said: EventSaid,
        witness: InfraNodeAid,
    ) -> Self {
        Self {
            aid,
            sn,
            event_said,
            witness,
        }
    }
}

/// Why a delivered [`WitnessReceipted`] notice was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WitnessNoticeRefusal {
    /// The publication was not signed by an infrastructure node acting as itself.
    #[error("the publisher is not an infrastructure node")]
    PublisherNotInfrastructure,
    /// The notice names a witness other than the node that signed the publication.
    #[error("the notice names a witness other than its publisher")]
    WitnessNotPublisher,
}

/// A [`WitnessReceipted`] notice whose named witness is the node that signed its publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedWitnessReceipted {
    notice: WitnessReceipted,
}

impl VerifiedWitnessReceipted {
    /// Admit `notice` as delivered in a publication signed by `publisher`.
    ///
    /// # Errors
    /// Returns [`WitnessNoticeRefusal::PublisherNotInfrastructure`] if the publisher is not an
    /// infrastructure node acting as itself, or [`WitnessNoticeRefusal::WitnessNotPublisher`]
    /// if the notice names a different witness.
    pub fn admit(
        publisher: &TopicPublisherId,
        notice: WitnessReceipted,
    ) -> Result<Self, WitnessNoticeRefusal> {
        let publishing_node = infrastructure_publisher(publisher)
            .ok_or(WitnessNoticeRefusal::PublisherNotInfrastructure)?;
        if publishing_node != notice.witness {
            return Err(WitnessNoticeRefusal::WitnessNotPublisher);
        }
        Ok(Self { notice })
    }

    /// Admit `notice` when its publisher is the mesh node `bindings` pairs with its witness.
    ///
    /// A witness whose receipt key cannot sign mesh proofs publishes from a transport node
    /// with another identifier, which [`VerifiedWitnessReceipted::admit`] would refuse.
    ///
    /// # Errors
    /// Returns [`WitnessNoticeRefusal::PublisherNotInfrastructure`] if the publisher is not an
    /// infrastructure node acting as itself, or [`WitnessNoticeRefusal::WitnessNotPublisher`]
    /// if that node is unbound or bound to another witness.
    pub fn admit_with_bindings(
        publisher: &TopicPublisherId,
        notice: WitnessReceipted,
        bindings: &WitnessBindings,
    ) -> Result<Self, WitnessNoticeRefusal> {
        let publishing_node = infrastructure_publisher(publisher)
            .ok_or(WitnessNoticeRefusal::PublisherNotInfrastructure)?;
        if bindings.witness_for_transport(&publishing_node) != Some(&notice.witness) {
            return Err(WitnessNoticeRefusal::WitnessNotPublisher);
        }
        Ok(Self { notice })
    }

    /// Controller whose event was receipted.
    #[must_use]
    pub const fn aid(&self) -> &ControllerAid {
        &self.notice.aid
    }

    /// Sequence number of the receipted event.
    #[must_use]
    pub const fn sn(&self) -> SequenceNo {
        self.notice.sn
    }

    /// SAID of the receipted event.
    #[must_use]
    pub const fn event_said(&self) -> &EventSaid {
        &self.notice.event_said
    }

    /// Witness that stored the receipt and signed this notice's publication.
    #[must_use]
    pub const fn witness(&self) -> &InfraNodeAid {
        &self.notice.witness
    }
}

/// A device mailbox accepted an envelope and its device should be woken.
///
/// Carries the whole context the push teaser is sealed under, because the code that opens a
/// teaser on the device runs with no network access and can ask nobody for a missing field.
/// That context names the one envelope the teaser announces, so a teaser published beside
/// any other envelope does not open.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayWakeSignal {
    /// Device whose mailbox received the envelope.
    pub recipient_node_aid: DeviceNodeAid,
    /// Identifier the envelope is signed as.
    pub sender_aid: SenderAid,
    /// Deterministic identifier of the command the envelope carries.
    pub command_said: CommandSaid,
    /// SAID of the envelope the mailbox accepted, which the push teaser is bound to.
    pub envelope_said: EnvelopeSaid,
    /// Urgency the push service must honour.
    pub wake_class: WakeClass,
    /// Key push services collapse duplicate wakes on: the sender's, else the command's SAID.
    pub collapse_key: CommandSaid,
    /// Encrypted teaser forwarded inline to the push service, when the sender supplied one.
    pub push_teaser: Option<SealedPushTeaser>,
}

impl RelayWakeSignal {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::RelayWakeSignal;

    /// The wake a relay publishes once a mailbox accepts `enqueue`.
    #[must_use]
    pub fn for_enqueue(enqueue: &MailboxEnqueue) -> Self {
        Self {
            recipient_node_aid: enqueue.recipient_node.clone(),
            sender_aid: enqueue.sender_aid.clone(),
            command_said: enqueue.command_said.clone(),
            envelope_said: enqueue.envelope_said.clone(),
            wake_class: enqueue.wake_class,
            collapse_key: enqueue
                .collapse_key
                .as_ref()
                .unwrap_or(&enqueue.command_said)
                .clone(),
            push_teaser: enqueue.push_teaser.clone(),
        }
    }

    /// Context the push teaser is bound to: the envelope's routing fields and its SAID.
    #[must_use]
    pub fn teaser_context(&self) -> PushTeaserContext {
        PushTeaserContext::new(
            EnvelopeContext::new(
                self.sender_aid.clone(),
                self.recipient_node_aid.clone(),
                self.command_said.clone(),
                self.wake_class,
            ),
            self.envelope_said.clone(),
        )
    }
}

/// Why a delivered hub notice was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HubNoticeRefusal {
    /// The publication was not signed by an infrastructure node acting as itself.
    #[error("the publisher is not an infrastructure node")]
    PublisherNotInfrastructure,
    /// The publishing node is not one of the hubs the subscriber pinned.
    #[error("the publisher is not in the pinned trusted Hub set")]
    UntrustedHubPublisher,
}

/// The hub that signed a publication, if `trusted_hubs` pins it.
fn pinned_hub(
    publisher: &TopicPublisherId,
    trusted_hubs: &BTreeSet<InfraNodeAid>,
) -> Result<InfraNodeAid, HubNoticeRefusal> {
    let hub =
        infrastructure_publisher(publisher).ok_or(HubNoticeRefusal::PublisherNotInfrastructure)?;
    if trusted_hubs.contains(&hub) {
        Ok(hub)
    } else {
        Err(HubNoticeRefusal::UntrustedHubPublisher)
    }
}

/// A hub's notice that it committed the revocation of one credential, as published.
///
/// The fields are readable only through [`VerifiedTelRevokedNotice`], which requires a pinned
/// hub to have signed the publication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelRevokedNotice {
    registry_said: EventSaid,
    subject_said: EventSaid,
    issuer: ControllerAid,
    tel_sn: u64,
    tel_event_said: EventSaid,
    revoked_at_dt: String,
}

impl TelRevokedNotice {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::TelRevoked;

    /// The notice of the revocation `tel_event_said`, at `tel_sn`, of `subject_said` in the
    /// registry `registry_said` of `issuer`, dated `revoked_at_dt` by the issuer.
    #[must_use]
    pub const fn new(
        registry_said: EventSaid,
        subject_said: EventSaid,
        issuer: ControllerAid,
        tel_sn: u64,
        tel_event_said: EventSaid,
        revoked_at_dt: String,
    ) -> Self {
        Self {
            registry_said,
            subject_said,
            issuer,
            tel_sn,
            tel_event_said,
            revoked_at_dt,
        }
    }
}

/// A [`TelRevokedNotice`] published by a hub the subscriber pinned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTelRevokedNotice {
    notice: TelRevokedNotice,
    publisher: InfraNodeAid,
}

impl VerifiedTelRevokedNotice {
    /// Admit `notice` as delivered in a publication signed by `publisher`.
    ///
    /// # Errors
    /// Returns [`HubNoticeRefusal::PublisherNotInfrastructure`] if the publisher is not an
    /// infrastructure node acting as itself, or [`HubNoticeRefusal::UntrustedHubPublisher`]
    /// if `trusted_hubs` does not pin it.
    pub fn admit(
        publisher: &TopicPublisherId,
        notice: TelRevokedNotice,
        trusted_hubs: &BTreeSet<InfraNodeAid>,
    ) -> Result<Self, HubNoticeRefusal> {
        pinned_hub(publisher, trusted_hubs).map(|publisher| Self { notice, publisher })
    }

    /// Registry that holds the revocation.
    #[must_use]
    pub const fn registry_said(&self) -> &EventSaid {
        &self.notice.registry_said
    }

    /// Credential, or blindable registry, that was revoked.
    #[must_use]
    pub const fn subject_said(&self) -> &EventSaid {
        &self.notice.subject_said
    }

    /// Controller that issued and revoked it.
    #[must_use]
    pub const fn issuer(&self) -> &ControllerAid {
        &self.notice.issuer
    }

    /// Sequence number of the revocation in its transaction event log.
    #[must_use]
    pub const fn tel_sn(&self) -> u64 {
        self.notice.tel_sn
    }

    /// SAID of the revocation event.
    #[must_use]
    pub const fn tel_event_said(&self) -> &EventSaid {
        &self.notice.tel_event_said
    }

    /// Datetime the issuer declared for the revocation.
    #[must_use]
    pub fn revoked_at_dt(&self) -> &str {
        &self.notice.revoked_at_dt
    }

    /// Hub that signed this notice's publication.
    #[must_use]
    pub const fn publisher(&self) -> &InfraNodeAid {
        &self.publisher
    }
}

/// A registrar's notice that a controller withdrew one of its devices, as published.
///
/// The fields are readable only through [`VerifiedRegistrarCutNotice`], which requires a
/// pinned hub to have signed the publication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarCutNotice {
    controller: ControllerAid,
    device: DeviceNodeAid,
    kel_sn: SequenceNo,
}

impl RegistrarCutNotice {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::RegistrarCut;

    /// The notice that `controller` withdrew `device` under its key state at `kel_sn`.
    #[must_use]
    pub const fn new(controller: ControllerAid, device: DeviceNodeAid, kel_sn: SequenceNo) -> Self {
        Self {
            controller,
            device,
            kel_sn,
        }
    }
}

/// A [`RegistrarCutNotice`] published by a hub the subscriber pinned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRegistrarCutNotice {
    notice: RegistrarCutNotice,
    publisher: InfraNodeAid,
}

impl VerifiedRegistrarCutNotice {
    /// Admit `notice` as delivered in a publication signed by `publisher`.
    ///
    /// # Errors
    /// Returns [`HubNoticeRefusal::PublisherNotInfrastructure`] if the publisher is not an
    /// infrastructure node acting as itself, or [`HubNoticeRefusal::UntrustedHubPublisher`]
    /// if `trusted_hubs` does not pin it.
    pub fn admit(
        publisher: &TopicPublisherId,
        notice: RegistrarCutNotice,
        trusted_hubs: &BTreeSet<InfraNodeAid>,
    ) -> Result<Self, HubNoticeRefusal> {
        pinned_hub(publisher, trusted_hubs).map(|publisher| Self { notice, publisher })
    }

    /// Controller that withdrew the device.
    #[must_use]
    pub const fn controller(&self) -> &ControllerAid {
        &self.notice.controller
    }

    /// Device that was withdrawn.
    #[must_use]
    pub const fn device(&self) -> &DeviceNodeAid {
        &self.notice.device
    }

    /// Key event sequence number the withdrawal was signed under.
    #[must_use]
    pub const fn kel_sn(&self) -> SequenceNo {
        self.notice.kel_sn
    }

    /// Hub that signed this notice's publication.
    #[must_use]
    pub const fn publisher(&self) -> &InfraNodeAid {
        &self.publisher
    }
}
