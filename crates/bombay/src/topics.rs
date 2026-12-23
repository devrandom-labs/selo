//! Closed set of Selo mesh topics, their typed payloads, and who may subscribe to them.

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

/// Topic a witness publishes on once its receipt for a committed event is stored.
pub const WITNESS_RECEIPTED_TOPIC: &str = "selo/witness/receipted";

/// Topic a relay publishes on when a device mailbox accepts an envelope.
pub const RELAY_WAKE_SIGNAL_TOPIC: &str = "selo/relay/wake";

/// Every topic a Selo node publishes; a name outside this set is never subscribable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SeloTopic {
    /// Carries [`WitnessReceipted`].
    WitnessReceipted,
    /// Carries [`RelayWakeSignal`].
    RelayWakeSignal,
}

impl SeloTopic {
    /// Every topic, in declaration order.
    pub const ALL: [Self; 2] = [Self::WitnessReceipted, Self::RelayWakeSignal];

    /// Canonical slash-separated path of this topic.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::WitnessReceipted => WITNESS_RECEIPTED_TOPIC,
            Self::RelayWakeSignal => RELAY_WAKE_SIGNAL_TOPIC,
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
    let Ok(node) = infra_node_aid(&binding.publisher.node) else {
        return Ok(TopicPublisherStanding::Refused);
    };
    if binding.publisher.principal != PrincipalAid::from(binding.publisher.node.clone()) {
        return Ok(TopicPublisherStanding::Refused);
    }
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
    /// The publication was signed by a node that is not an infrastructure node.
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
    /// Returns [`WitnessNoticeRefusal::PublisherNotInfrastructure`] if the publishing node is
    /// not a non-transferable basic prefix, or [`WitnessNoticeRefusal::WitnessNotPublisher`]
    /// if the notice names a different witness.
    pub fn admit(
        publisher: &TopicPublisherId,
        notice: WitnessReceipted,
    ) -> Result<Self, WitnessNoticeRefusal> {
        let Ok(publishing_node) = infra_node_aid(&publisher.node) else {
            return Err(WitnessNoticeRefusal::PublisherNotInfrastructure);
        };
        if publishing_node != notice.witness {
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
