//! Durable handle ownership aggregate (`HandleEntity`), keyed by canonical [`NormalizedHandle`].
//!
//! Concurrent claims for the same handle serialize on one stream key: the first root-signed
//! claim moves the handle from [`HandleStanding::Available`] to [`HandleStanding::Claimed`],
//! and every rival controller fails deterministically with [`HandleRejection::AlreadyTaken`].

use std::fmt;
use std::hash::{Hash, Hasher};

use keri::{Authority, KeyStateSnapshot};
use keri_codec::RoutedMessage;
use keri_events::MessageType;
use mnesis::{AggregateState, DomainEvent, Events, Handle, aggregate, events};
use selo_bombay::NormalizedHandle;
use selo_core::{CesrFrame, ControllerAid, SequenceNo};
use selo_verify::VerificationPolicy;
use serde::{Deserialize, Serialize};

/// Canonical KERI reply route on which a root controller claims a Selo handle.
pub const HANDLE_CLAIM_ROUTE: &str = "/selo/handle/claim";

/// Stream key of one handle in the event store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandleAggregateId {
    handle: NormalizedHandle,
}

impl HandleAggregateId {
    /// The handle this stream key names.
    #[must_use]
    pub const fn handle(&self) -> &NormalizedHandle {
        &self.handle
    }
}

impl From<NormalizedHandle> for HandleAggregateId {
    fn from(handle: NormalizedHandle) -> Self {
        Self { handle }
    }
}

impl Hash for HandleAggregateId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.handle.as_str().hash(state);
    }
}

impl fmt::Display for HandleAggregateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.handle.as_str())
    }
}

impl AsRef<[u8]> for HandleAggregateId {
    fn as_ref(&self) -> &[u8] {
        self.handle.as_str().as_bytes()
    }
}

/// Canonical compact JSON `a` attribute block for a `/selo/handle/claim` reply.
///
/// Both `controller` (`Base64URL` characters only) and `handle` (canonical lowercase ASCII
/// handle characters only) contain no JSON escape characters, so exact text comparison
/// prevents duplicate-key smuggling and whitespace malleability.
#[must_use]
pub fn canonical_handle_claim_payload(
    controller: &ControllerAid,
    handle: &NormalizedHandle,
) -> String {
    format!(
        r#"{{"cid":"{}","handle":"{}"}}"#,
        controller.to_qb64(),
        handle.as_str()
    )
}

/// The durable proof that a root controller claimed one handle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleClaimRecord {
    /// Handle held.
    pub handle: NormalizedHandle,
    /// Root controller holding the handle.
    pub controller: ControllerAid,
    /// Establishment sequence number of the root key state that signed the claim.
    pub claimed_at_sn: SequenceNo,
    /// Root-signed `/selo/handle/claim` reply message.
    pub root_signed_reply: CesrFrame,
}

/// Durable event emitted by [`HandleEntity`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, DomainEvent)]
pub enum HandleEvent {
    /// The handle moved from available to claimed.
    Claimed(HandleClaimRecord),
}

/// Folded ownership standing of one handle.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum HandleStanding {
    /// Nobody holds the handle yet.
    #[default]
    Available,
    /// One root controller holds the handle.
    Claimed(Box<HandleClaimRecord>),
}

impl AggregateState for HandleStanding {
    type Event = HandleEvent;

    fn initial() -> Self {
        Self::Available
    }

    fn apply(self, event: &Self::Event) -> Self {
        match event {
            HandleEvent::Claimed(record) => Self::Claimed(Box::new(record.clone())),
        }
    }
}

/// Command to claim one handle, paired with the controller's live witness-quorum key state.
#[derive(Clone, Debug)]
pub struct ClaimHandleCommand {
    /// Claimed handle, controller, and root-signed reply.
    pub claim: selo_bombay::HandleClaim,
    /// Witness-quorum current key state of `claim.controller`.
    pub controller_state: KeyStateSnapshot,
}

/// Why [`HandleEntity`] refused a handle claim.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HandleRejection {
    /// Another controller already holds this handle.
    #[error("handle is already held by another controller")]
    AlreadyTaken {
        /// Controller currently holding the handle.
        holder: ControllerAid,
    },
    /// The same controller already holds this handle under a different signed reply.
    #[error("handle is already claimed by this controller under a different signed reply")]
    AlreadyClaimedDifferently,
    /// A delegated sub-AID cannot claim a root handle.
    #[error("a delegated identifier cannot claim a root handle")]
    DelegatedControllerNotRoot,
    /// The supplied frame is not a single valid KERI reply message.
    #[error("the claim frame is not a valid KERI reply message")]
    InvalidReplyFrame,
    /// The reply route is not `/selo/handle/claim`.
    #[error("the claim reply route does not match `/selo/handle/claim`")]
    RouteMismatch,
    /// The reply attributes do not bind the claimed controller and handle.
    #[error("the claim reply attributes do not bind the controller and handle")]
    BindingMismatch,
    /// The reply is not validly signed by the controller's current root establishment keys.
    #[error("the claim reply is not signed by the controller's current root establishment keys")]
    UnauthorizedSignature,
}

/// One handle's durable ownership aggregate.
#[aggregate(state = HandleStanding, error = HandleRejection, id = HandleAggregateId)]
pub struct HandleEntity;

impl Handle<ClaimHandleCommand> for HandleEntity {
    fn handle(
        state: &HandleStanding,
        command: ClaimHandleCommand,
    ) -> Result<Option<Events<HandleEvent>>, HandleRejection> {
        let claimed_at_sn = verify_root_handle_claim(&command.claim, &command.controller_state)?;
        match state {
            HandleStanding::Available => {
                Ok(Some(events![HandleEvent::Claimed(HandleClaimRecord {
                    handle: command.claim.handle,
                    controller: command.claim.controller,
                    claimed_at_sn,
                    root_signed_reply: command.claim.root_signed_reply,
                })]))
            }
            HandleStanding::Claimed(held) => {
                if held.controller != command.claim.controller {
                    return Err(HandleRejection::AlreadyTaken {
                        holder: held.controller.clone(),
                    });
                }
                if held.root_signed_reply == command.claim.root_signed_reply {
                    Ok(None)
                } else {
                    Err(HandleRejection::AlreadyClaimedDifferently)
                }
            }
        }
    }
}

fn verify_root_handle_claim(
    claim: &selo_bombay::HandleClaim,
    controller_state: &KeyStateSnapshot,
) -> Result<SequenceNo, HandleRejection> {
    let view = controller_state.view();
    if view.prefix() != claim.controller.as_identifier() {
        return Err(HandleRejection::UnauthorizedSignature);
    }
    if view.delegator().is_some() {
        return Err(HandleRejection::DelegatedControllerNotRoot);
    }
    let policy = VerificationPolicy::standard();
    let (message, trailing) = RoutedMessage::parse_with_genus(
        claim.root_signed_reply.as_bytes(),
        policy.frame_limits(),
        policy.genus(),
    )
    .map_err(|_parse_err| HandleRejection::InvalidReplyFrame)?;
    if !trailing.is_empty() || message.routed().kind() != MessageType::Rpy {
        return Err(HandleRejection::InvalidReplyFrame);
    }
    if message.routed().route() != HANDLE_CLAIM_ROUTE {
        return Err(HandleRejection::RouteMismatch);
    }
    let expected_payload = canonical_handle_claim_payload(&claim.controller, &claim.handle);
    if message.routed().payload().payload() != expected_payload {
        return Err(HandleRejection::BindingMismatch);
    }
    let [signer] = message.transferable_signers() else {
        return Err(HandleRejection::UnauthorizedSignature);
    };
    if !message.nontransferable_signers().is_empty() {
        return Err(HandleRejection::UnauthorizedSignature);
    }
    let current = view.last_establishment();
    if signer.receiptor() != view.prefix()
        || signer.sn().value() != current.sn.value()
        || signer.said() != current.said
    {
        return Err(HandleRejection::UnauthorizedSignature);
    }
    let authority = Authority::new(view.keys(), view.threshold());
    authority
        .verify(message.body(), signer.signatures())
        .map_err(|_sig_err| HandleRejection::UnauthorizedSignature)?;
    Ok(SequenceNo::from(current.sn))
}
