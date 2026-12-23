//! The decision a controller's directory takes on one published reply.

use keri::DiscoveryError;
use mnesis::{Events, events};
use selo_verify::{
    EndpointRoleAuthorization, EndpointRoleStanding, VerificationPolicy, Verifier, VerifyError,
};

use super::PublishDirectoryGrant;
use super::directory_state::BadaDirectoryState;
use super::grant::{DirectoryGrant, DirectoryRole};
use super::ledger::{BadaDirectoryEvent, DirectoryRecord, DirectoryStanding};
use super::rejection::BadaRejection;

pub(super) fn decide(
    state: &BadaDirectoryState,
    publication: &PublishDirectoryGrant,
) -> Result<Option<Events<BadaDirectoryEvent>>, BadaRejection> {
    let mut held = None;
    let judged = Verifier::new(VerificationPolicy::standard()).judge_endpoint_role_reply(
        publication.root_signed_reply.as_bytes(),
        Some(&publication.controller_state),
        |claim| {
            held = state.held_for(&publication.controller, claim);
            held.map(|record| record.version.into())
        },
    );
    match judged {
        Ok(authorization) => accepted_record(state, publication, &authorization)
            .map(|record| Some(events![BadaDirectoryEvent::GrantRecorded(record)])),
        Err(VerifyError::Discovery(DiscoveryError::Stale)) => repeated(held, publication),
        Err(fault) => Err(BadaRejection::Reply(fault)),
    }
}

/// A reply that is not newer decides nothing when it is the very reply the directory holds,
/// so a publisher that never learned whether its publication committed can repeat it.
fn repeated(
    held: Option<&DirectoryRecord>,
    publication: &PublishDirectoryGrant,
) -> Result<Option<Events<BadaDirectoryEvent>>, BadaRejection> {
    if held.is_some_and(|record| record.root_signed_reply == publication.root_signed_reply) {
        Ok(None)
    } else {
        Err(BadaRejection::StaleOrReplayed)
    }
}

/// The record the authenticated, newer `authorization` leaves in the directory.
fn accepted_record(
    state: &BadaDirectoryState,
    publication: &PublishDirectoryGrant,
    authorization: &EndpointRoleAuthorization,
) -> Result<DirectoryRecord, BadaRejection> {
    if authorization.controller() != publication.controller.as_identifier() {
        return Err(BadaRejection::OtherController {
            named: authorization.controller().clone(),
        });
    }
    let role =
        DirectoryRole::named(authorization.role()).ok_or_else(|| BadaRejection::UnknownRole {
            role: authorization.role().to_owned(),
        })?;
    let grant = DirectoryGrant::admit(role, authorization.endpoint().clone())
        .map_err(BadaRejection::Endpoint)?;
    if state.record_of(&grant).is_none() && !publication.entry_limit.admits_another(state.len()) {
        return Err(BadaRejection::EntryLimitReached {
            limit: publication.entry_limit,
        });
    }
    Ok(DirectoryRecord {
        grant,
        standing: match authorization.standing() {
            EndpointRoleStanding::Authorized => DirectoryStanding::Listed,
            EndpointRoleStanding::Withdrawn => DirectoryStanding::Withdrawn,
        },
        version: authorization.version().into(),
        root_signed_reply: publication.root_signed_reply.clone(),
    })
}
