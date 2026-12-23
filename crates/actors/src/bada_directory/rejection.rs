//! Why a controller's directory refused a published reply.

use keri_events::Identifier;
use selo_core::RoleIdentifierError;
use selo_verify::VerifyError;

use super::grant::DirectoryEntryLimit;

/// Why a controller's directory recorded nothing for a published reply.
#[derive(Debug, thiserror::Error)]
pub enum BadaRejection {
    /// The bytes are not an endpoint-role reply signed under the controller's current
    /// establishment event.
    #[error("the reply is not authenticated by the controller's current keys: {0}")]
    Reply(#[source] VerifyError),
    /// The reply is not newer than the one the directory holds for the same grant.
    #[error("the reply is not newer than the one held for the same endpoint and role")]
    StaleOrReplayed,
    /// The reply is authentic, and states the grant of another controller.
    #[error("the reply states the grant of another controller")]
    OtherController {
        /// The controller the reply names.
        named: Identifier<'static>,
    },
    /// The reply names a role this directory keeps no grants in.
    #[error("the directory keeps no grants in the role {role:?}")]
    UnknownRole {
        /// The role the reply names.
        role: String,
    },
    /// The endpoint cannot hold the role the reply grants it.
    #[error("the endpoint cannot hold the role: {0}")]
    Endpoint(#[source] RoleIdentifierError),
    /// The directory already holds as many grants as this registrar keeps for one controller.
    #[error("the directory already holds {} grants, the most this registrar keeps", .limit.entries())]
    EntryLimitReached {
        /// The limit the directory reached.
        limit: DirectoryEntryLimit,
    },
}
