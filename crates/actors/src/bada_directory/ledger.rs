//! The durable events of one controller's directory.

use keri::ReplyVersion;
use mnesis::DomainEvent;
use selo_core::{CesrFrame, SequenceNo};
use serde::{Deserialize, Serialize};

use super::grant::DirectoryGrant;

/// Whether a controller's latest accepted reply grants an endpoint its role or takes it back.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DirectoryStanding {
    /// The controller grants the role.
    Listed,
    /// The controller took the role back.
    Withdrawn,
}

/// The replay marker of an accepted reply: a later reply about the same grant must be signed
/// under a later establishment event, or under the same one and dated later.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryVersion {
    /// Sequence number of the establishment event the reply was signed under.
    pub establishment_sn: SequenceNo,
    /// The reply's date, in nanoseconds since the Unix epoch.
    pub utc_nanos: i128,
}

impl From<ReplyVersion> for DirectoryVersion {
    fn from(version: ReplyVersion) -> Self {
        Self {
            establishment_sn: SequenceNo::new(version.establishment_sn),
            utc_nanos: version.utc_nanos,
        }
    }
}

impl From<DirectoryVersion> for ReplyVersion {
    fn from(version: DirectoryVersion) -> Self {
        Self {
            establishment_sn: version.establishment_sn.value(),
            utc_nanos: version.utc_nanos,
        }
    }
}

/// One grant as the controller's latest accepted reply leaves it, with that reply.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryRecord {
    /// The endpoint and the role it is granted.
    pub grant: DirectoryGrant,
    /// Whether the reply grants the role or takes it back.
    pub standing: DirectoryStanding,
    /// The reply's replay marker.
    pub version: DirectoryVersion,
    /// The reply with the root signatures it was accepted with, which a resolver verifies
    /// again.
    pub root_signed_reply: CesrFrame,
}

/// What a controller's directory durably records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum BadaDirectoryEvent {
    /// A newer reply about one grant was accepted and replaces the record held for it.
    GrantRecorded(DirectoryRecord),
}
