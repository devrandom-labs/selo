//! The senders a controller allowlists for the trusted slice of its devices' mailboxes.

use std::collections::BTreeSet;

use selo_core::{ControllerAid, SenderAid};

use crate::relay_queue::MailboxSenderClass;

/// The senders a controller's root keys currently allowlist for the trusted slice of its
/// devices' mailboxes.
///
/// Only a directory builds one, from the grants it holds listed, so every sender in it was
/// named by a reply the controller's root keys signed and has not since been withdrawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedMailboxSenders {
    senders: BTreeSet<SenderAid>,
}

impl TrustedMailboxSenders {
    /// An empty allowlist, admitting only the mailbox owner to its reserved slice and placing
    /// every other sender on the open slice.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            senders: BTreeSet::new(),
        }
    }

    pub(super) fn listing<'held>(senders: impl Iterator<Item = &'held SenderAid>) -> Self {
        Self {
            senders: senders.cloned().collect(),
        }
    }

    /// Number of allowlisted senders.
    #[must_use]
    pub fn len(&self) -> usize {
        self.senders.len()
    }

    /// Whether no sender is allowlisted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }

    /// The allowlisted senders, in canonical identifier order.
    pub fn iter(&self) -> impl Iterator<Item = &SenderAid> {
        self.senders.iter()
    }

    /// The mailbox slice `sender` fills in a mailbox of a device `owner` controls.
    ///
    /// The owner fills its own slice whether or not it allowlisted itself.
    #[must_use]
    pub fn class_of(&self, owner: &ControllerAid, sender: &SenderAid) -> MailboxSenderClass {
        if sender.as_identifier() == owner.as_identifier() {
            MailboxSenderClass::OwnerController
        } else if self.senders.contains(sender) {
            MailboxSenderClass::TrustedAllowlisted
        } else {
            MailboxSenderClass::OpenExternal
        }
    }
}
