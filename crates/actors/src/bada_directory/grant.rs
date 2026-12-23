//! What a controller grants in its directory, and how many grants a directory keeps.

use std::num::NonZeroU32;

use keri_events::Identifier;
use selo_bombay::{DEVICE_DIRECTORY_ROLE, TRUSTED_MAILBOX_SENDER_ROLE};
use selo_core::{DeviceNodeAid, RoleIdentifierError, SenderAid};
use serde::{Deserialize, Serialize};

/// A role a controller grants an endpoint in its directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DirectoryRole {
    Device,
    TrustedMailboxSender,
}

impl DirectoryRole {
    /// The role an endpoint-role reply names with `text`, when the directory keeps it.
    pub(super) fn named(text: &str) -> Option<Self> {
        match text {
            DEVICE_DIRECTORY_ROLE => Some(Self::Device),
            TRUSTED_MAILBOX_SENDER_ROLE => Some(Self::TrustedMailboxSender),
            _ => None,
        }
    }
}

/// One endpoint in the role a controller grants it.
///
/// The directory holds at most one record per grant, so the same identifier listed as a
/// device and allowlisted as a sender is two grants.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum DirectoryGrant {
    /// The endpoint is one of the controller's devices.
    ///
    /// The directory records the controller's word for it. That the device's key event log
    /// is delegated by the controller is proven from that log, not from this record.
    Device(DeviceNodeAid),
    /// The endpoint fills the trusted slice of the mailboxes of the controller's devices.
    TrustedMailboxSender(SenderAid),
}

impl DirectoryGrant {
    /// `endpoint` in `role`.
    ///
    /// # Errors
    /// Returns [`RoleIdentifierError::DeviceNotSelfAddressing`] for a device that is a bare
    /// public key.
    pub(super) fn admit(
        role: DirectoryRole,
        endpoint: Identifier<'static>,
    ) -> Result<Self, RoleIdentifierError> {
        match role {
            DirectoryRole::Device => DeviceNodeAid::new(endpoint).map(Self::Device),
            DirectoryRole::TrustedMailboxSender => {
                Ok(Self::TrustedMailboxSender(SenderAid::new(endpoint)))
            }
        }
    }
}

/// Most grants a registrar keeps in one controller's directory.
///
/// A withdrawn grant keeps its place: its record is what makes an older reply that listed
/// the endpoint stale, so dropping it would let that reply list the endpoint again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryEntryLimit(NonZeroU32);

impl DirectoryEntryLimit {
    /// Keep at most `entries` grants per controller.
    #[must_use]
    pub const fn new(entries: NonZeroU32) -> Self {
        Self(entries)
    }

    /// The most grants kept per controller.
    #[must_use]
    pub const fn entries(self) -> NonZeroU32 {
        self.0
    }

    /// Whether a directory holding `held` grants has room for one more.
    pub(super) fn admits_another(self, held: usize) -> bool {
        u32::try_from(held).is_ok_and(|held| held < self.0.get())
    }
}
