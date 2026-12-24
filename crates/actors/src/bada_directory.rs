//! The directory of one controller as one registrar keeps it: a durable aggregate that
//! records which endpoints the controller's root keys grant a role, decides each published
//! reply against the grants it holds, and writes nothing on a refusal.

mod aggregate_id;
mod decision;
mod directory_state;
mod grant;
mod ledger;
mod rejection;
mod snapshot;
mod trusted_senders;

use keri::KeyStateSnapshot;
use mnesis::{Events, Handle, aggregate};
use selo_core::{CesrFrame, ControllerAid};

pub use aggregate_id::BadaDirectoryId;
pub use directory_state::BadaDirectoryState;
pub use grant::{DirectoryEntryLimit, DirectoryGrant};
pub use ledger::{BadaDirectoryEvent, DirectoryRecord, DirectoryStanding, DirectoryVersion};
pub use rejection::BadaRejection;
pub use trusted_senders::TrustedMailboxSenders;

/// One signed endpoint-role reply published to the directory of `controller`.
#[derive(Clone, Debug)]
pub struct PublishDirectoryGrant {
    /// Controller whose directory decides the reply.
    pub controller: ControllerAid,
    /// The `/end/role/add` or `/end/role/cut` reply with the controller's root signatures.
    pub root_signed_reply: CesrFrame,
    /// The controller's current key state, as its witnesses hold it. A reply signed under any
    /// other establishment event is refused, so keys the controller rotated away sign
    /// nothing into its directory.
    pub controller_state: KeyStateSnapshot,
    /// Most grants this registrar keeps for one controller.
    pub entry_limit: DirectoryEntryLimit,
}

/// The directory of one controller, kept by one registrar.
///
/// A reply is recorded only when the controller's current keys signed it and it is newer
/// than the reply held for the same endpoint and role: signed under a later establishment
/// event, or under the same one and dated later. Which of two replies is newer is the
/// discovery judge's rule, applied by the verifier, and the directory keeps the replay
/// marker of every grant it ever accepted, withdrawn ones included.
#[aggregate(state = BadaDirectoryState, error = BadaRejection, id = BadaDirectoryId)]
pub struct BadaDirectoryEntity;

impl Handle<PublishDirectoryGrant> for BadaDirectoryEntity {
    fn handle(
        state: &BadaDirectoryState,
        publication: PublishDirectoryGrant,
    ) -> Result<Option<Events<BadaDirectoryEvent>>, BadaRejection> {
        decision::decide(state, &publication)
    }
}
