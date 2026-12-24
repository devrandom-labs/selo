//! Live authority a deployment supplies to [`SeloMeshIdentity`](crate::SeloMeshIdentity).

use bombay::ports::identity::{
    AuthorizationDenial, AuthorizationRefusal, CallerSession, EvidenceClaims, ForwardingRefusal,
    RequestBinding, TopicAuthorityRequest, TopicName, TopicPublicationBinding,
};
use bombay::remote::OwnedResponderAuthority;

use crate::delegation_authority::DelegationAuthority;

/// Live hosting, inbound delegation, forwarding, and topic authority backing
/// [`SeloMeshIdentity`](crate::SeloMeshIdentity).
///
/// Every default hook fails closed (`None`, `AuthorizationDenial::Forbidden`,
/// `ForwardingRefusal::PolicyDenied`, `AuthorizationRefusal::Hosting`).
pub trait MeshAuthority: Send + Sync + 'static {
    /// Caller-side live hosting authority for verifying replies (`None` refuses pre-send).
    fn responder_authority(&self, request: &RequestBinding) -> Option<OwnedResponderAuthority>;

    /// Root and current issuer state for `request` (`None` refuses the request).
    ///
    /// The mesh identity checks the request's verified delegation against this view itself:
    /// exact operation scope, descent from the root, and each issuer live at its grant's
    /// revision and unexpired. That happens before [`MeshAuthority::authorize_inbound`] or
    /// [`MeshAuthority::authorize_forwarding`] runs.
    fn delegation_authority(&self, request: &RequestBinding) -> Option<DelegationAuthority>;

    /// Server-side inbound request authorization, evaluated after the cryptographic,
    /// freshness, and delegation checks pass.
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to refuse execution.
    fn authorize_inbound(
        &self,
        claims: &EvidenceClaims,
        request: &RequestBinding,
    ) -> Result<(), AuthorizationDenial>;

    /// Server-side inbound topic publication authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to drop the publication.
    fn authorize_inbound_publication(
        &self,
        _claims: &EvidenceClaims,
        _binding: &TopicPublicationBinding,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }

    /// Gateway forwarding policy check, evaluated after the freshness, delegation, and
    /// provenance checks pass (default fails closed with `PolicyDenied`).
    ///
    /// # Errors
    /// Returns [`ForwardingRefusal`] to drop the relay.
    fn authorize_forwarding(
        &self,
        _claims: &EvidenceClaims,
        _request: &RequestBinding,
    ) -> Result<(), ForwardingRefusal> {
        Err(ForwardingRefusal::PolicyDenied)
    }

    /// Local topic publish/subscribe authorization (default fails closed).
    ///
    /// # Errors
    /// Returns [`AuthorizationRefusal`] to refuse the topic handle.
    fn authorize_topic(
        &self,
        _request: &TopicAuthorityRequest,
    ) -> Result<(), AuthorizationRefusal> {
        Err(AuthorizationRefusal::Hosting)
    }

    /// Live authorization of one subscriber session for `topic` (default fails closed).
    ///
    /// Runs on subscriber open, on every recheck, and on topic admission and replay queries,
    /// after the subscriber is established as a trusted infrastructure node holding a grant
    /// for the topic. It receives the whole session, runtime included, so a deployment can
    /// refuse a session it has retired.
    ///
    /// # Errors
    /// Returns [`AuthorizationDenial`] to refuse or end the subscription.
    fn authorize_topic_subscribe(
        &self,
        _subscriber: &CallerSession,
        _topic: &TopicName,
    ) -> Result<(), AuthorizationDenial> {
        Err(AuthorizationDenial::Forbidden)
    }
}
