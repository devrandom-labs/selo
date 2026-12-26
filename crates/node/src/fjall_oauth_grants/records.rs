//! The records a hub's Fjall grant tables keep.

use selo_bombay::{
    StoredAuthCodeGrant, StoredDeviceFlowState, StoredParRequest, StoredVleiPresentation,
};
use selo_core::CommandSaid;
use serde::{Deserialize, Serialize};

/// One of the tables of the grant keyspace. Every key of a table begins with its mark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GrantTable {
    /// Pushed authorization requests, by `request_uri`.
    Par,
    /// Authorization code grants, by code digest.
    AuthCode,
    /// Used challenges, by challenge digest.
    Challenge,
    /// Used `DPoP` proof identifiers, by thumbprint and identifier.
    DpopJti,
    /// Device authorizations, by device code digest.
    DeviceFlow,
    /// The device code digest of each device authorization, by user code.
    UserCode,
    /// Verified vLEI presentations, by presentation SAID.
    Vlei,
}

impl GrantTable {
    /// The byte every key of this table begins with.
    pub(super) const fn mark(self) -> u8 {
        match self {
            Self::Par => b'p',
            Self::AuthCode => b'a',
            Self::Challenge => b'c',
            Self::DpopJti => b'd',
            Self::DeviceFlow => b'f',
            Self::UserCode => b'u',
            Self::Vlei => b'v',
        }
    }

    /// The key of the record this table holds under `id`.
    pub(super) fn key(self, id: &[u8]) -> Vec<u8> {
        [self.mark()]
            .into_iter()
            .chain(id.iter().copied())
            .collect()
    }
}

/// A record that is live until a time the store is told.
pub(super) trait ExpiringRecord {
    fn expires_at_unix_s(&self) -> u64;

    fn is_live(&self, now_unix_s: u64) -> bool {
        self.expires_at_unix_s() > now_unix_s
    }
}

/// A record that counts toward what one client may hold, until it is used up.
pub(super) trait ClientRecord: ExpiringRecord {
    /// Client the record was made for, or `None` once the record is used up.
    fn active_client(&self) -> Option<&str>;
}

/// Whether a pushed authorization request was taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum ParStanding {
    Staged,
    Consumed,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldPar {
    pub(super) entry: StoredParRequest,
    pub(super) standing: ParStanding,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldAuthCode {
    pub(super) grant: StoredAuthCodeGrant,
    pub(super) consumed_by: Option<CommandSaid>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldDeviceFlow {
    pub(super) flow: StoredDeviceFlowState,
    pub(super) consumed_by: Option<CommandSaid>,
}

/// A single-use value that was used, remembered until it could not be accepted anyway.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SpentNonce {
    pub(super) expires_at_unix_s: u64,
}

impl ExpiringRecord for HeldPar {
    fn expires_at_unix_s(&self) -> u64 {
        self.entry.expires_at_unix_s
    }
}

impl ExpiringRecord for HeldAuthCode {
    fn expires_at_unix_s(&self) -> u64 {
        self.grant.expires_at_unix_s
    }
}

impl ExpiringRecord for HeldDeviceFlow {
    fn expires_at_unix_s(&self) -> u64 {
        self.flow.expires_at_unix_s
    }
}

impl ExpiringRecord for SpentNonce {
    fn expires_at_unix_s(&self) -> u64 {
        self.expires_at_unix_s
    }
}

impl ExpiringRecord for StoredVleiPresentation {
    fn expires_at_unix_s(&self) -> u64 {
        self.expires_at_unix_s
    }
}

impl ClientRecord for HeldPar {
    fn active_client(&self) -> Option<&str> {
        (self.standing == ParStanding::Staged).then_some(self.entry.client_id.as_str())
    }
}

impl ClientRecord for HeldAuthCode {
    fn active_client(&self) -> Option<&str> {
        self.consumed_by
            .is_none()
            .then_some(self.grant.client_id.as_str())
    }
}

impl ClientRecord for HeldDeviceFlow {
    fn active_client(&self) -> Option<&str> {
        self.consumed_by
            .is_none()
            .then_some(self.flow.client_id.as_str())
    }
}
