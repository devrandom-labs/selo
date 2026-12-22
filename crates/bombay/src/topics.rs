//! Closed set of Selo mesh topics, their typed payloads, and who may subscribe to them.

use bombay::ports::identity::{
    AuthorizationDenial, CallerSession, ConcreteSegmentError, TopicName,
};
use selo_core::{
    BoundedTeaserBytes, CommandSaid, ControllerAid, DeviceNodeAid, EventSaid, InfraNodeAid,
    SequenceNo, WakeClass,
};
use serde::{Deserialize, Serialize};

use crate::key_directory::KeyDirectory;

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

/// Whether a principal holds a subscription grant for one [`SeloTopic`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicSubscriberStatus {
    /// The deployment granted this principal the topic.
    Authorized,
    /// No grant covers this principal for the topic.
    Unauthorized,
}

/// Admit `subscriber` to `topic` only when the topic is in the closed set and the directory
/// holds a grant for that exact principal and topic.
pub(crate) fn authorize_topic_subscriber<D: KeyDirectory>(
    directory: &D,
    subscriber: &CallerSession,
    topic: &TopicName,
) -> Result<(), AuthorizationDenial> {
    let topic = SeloTopic::classify(topic).ok_or(AuthorizationDenial::Forbidden)?;
    match directory.topic_subscriber(topic, &subscriber.principal) {
        Ok(TopicSubscriberStatus::Authorized) => Ok(()),
        // `AuthorizationDenial` carries no cause, so a directory outage denies like a missing grant.
        Ok(TopicSubscriberStatus::Unauthorized) | Err(_) => Err(AuthorizationDenial::Forbidden),
    }
}

/// A witness stored its receipt for one committed key event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessReceipted {
    /// Controller whose event was receipted.
    pub aid: ControllerAid,
    /// Sequence number of the receipted event.
    pub sn: SequenceNo,
    /// SAID of the receipted event.
    pub event_said: EventSaid,
    /// Witness that stored the receipt.
    pub witness: InfraNodeAid,
}

impl WitnessReceipted {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::WitnessReceipted;
}

/// A device mailbox accepted an envelope and its device should be woken.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayWakeSignal {
    /// Device whose mailbox received the envelope.
    pub recipient_node_aid: DeviceNodeAid,
    /// Urgency the push service must honour.
    pub wake_class: WakeClass,
    /// Deterministic command identifier push services collapse duplicate wakes on.
    pub collapse_key: CommandSaid,
    /// Encrypted teaser forwarded inline to the push service, when the sender supplied one.
    pub push_teaser: Option<BoundedTeaserBytes>,
}

impl RelayWakeSignal {
    /// Topic this payload is published on.
    pub const TOPIC: SeloTopic = SeloTopic::RelayWakeSignal;
}
