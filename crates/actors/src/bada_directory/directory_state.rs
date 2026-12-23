//! One controller's directory, folded from its durable events.

use std::collections::BTreeMap;
use std::sync::Arc;

use mnesis::AggregateState;
use selo_core::{ControllerAid, DeviceNodeAid};
use selo_verify::EndpointRoleClaim;

use super::grant::{DirectoryGrant, DirectoryRole};
use super::ledger::{BadaDirectoryEvent, DirectoryRecord, DirectoryStanding};
use super::trusted_senders::TrustedMailboxSenders;

/// The grants one controller's root keys made, each as its latest accepted reply leaves it.
///
/// Replaying a directory judges nothing again. The key state a reply was accepted under is
/// not in the log, and every record was decided against the directory the records before it
/// fold into, so the order of the log is what a replay restores.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BadaDirectoryState {
    records: Arc<BTreeMap<DirectoryGrant, DirectoryRecord>>,
}

impl AggregateState for BadaDirectoryState {
    type Event = BadaDirectoryEvent;

    fn initial() -> Self {
        Self {
            records: Arc::new(BTreeMap::new()),
        }
    }

    fn apply(mut self, event: &Self::Event) -> Self {
        let BadaDirectoryEvent::GrantRecorded(record) = event;
        Arc::make_mut(&mut self.records).insert(record.grant.clone(), record.clone());
        self
    }
}

impl BadaDirectoryState {
    /// Number of grants held, withdrawn ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the directory holds no grant.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Every grant held, withdrawn ones included, in canonical order.
    pub fn records(&self) -> impl Iterator<Item = &DirectoryRecord> {
        self.records.values()
    }

    /// The record held for `grant`.
    #[must_use]
    pub fn record_of(&self, grant: &DirectoryGrant) -> Option<&DirectoryRecord> {
        self.records.get(grant)
    }

    /// The devices the controller currently lists.
    pub fn devices(&self) -> impl Iterator<Item = &DeviceNodeAid> {
        self.listed().filter_map(|grant| match grant {
            DirectoryGrant::Device(device) => Some(device),
            DirectoryGrant::TrustedMailboxSender(_) => None,
        })
    }

    /// The senders the controller currently allowlists for the trusted slice of its devices'
    /// mailboxes.
    #[must_use]
    pub fn trusted_mailbox_senders(&self) -> TrustedMailboxSenders {
        TrustedMailboxSenders::listing(self.listed().filter_map(|grant| match grant {
            DirectoryGrant::TrustedMailboxSender(sender) => Some(sender),
            DirectoryGrant::Device(_) => None,
        }))
    }

    fn listed(&self) -> impl Iterator<Item = &DirectoryGrant> {
        self.records
            .values()
            .filter(|record| record.standing == DirectoryStanding::Listed)
            .map(|record| &record.grant)
    }

    /// The record `claim` would replace in the directory of `controller`.
    ///
    /// A claim that names another controller, a role the directory does not keep or an
    /// endpoint that cannot hold its role replaces nothing here: the decision refuses it by
    /// name once the reply is authenticated.
    pub(super) fn held_for(
        &self,
        controller: &ControllerAid,
        claim: &EndpointRoleClaim<'_>,
    ) -> Option<&DirectoryRecord> {
        (claim.controller() == controller.as_identifier())
            .then(|| DirectoryRole::named(claim.role()))
            .flatten()
            .and_then(|role| {
                DirectoryGrant::admit(role, claim.endpoint().clone().into_static()).ok()
            })
            .and_then(|grant| self.records.get(&grant))
    }
}
