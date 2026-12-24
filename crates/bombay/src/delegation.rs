//! Signed delegation grants and issuer metadata attached to outbound proofs.

use std::sync::Arc;

use bombay::ports::identity::{
    AuthorityTime, NodeAid, PrincipalAid, ProtocolName, RequestBinding, TopicName,
};

use crate::identity_error::SeloIdentityError;
use crate::proof_wire::SignedDelegationGrant;

/// Source supplying signed delegation grants and outbound issuer metadata.
pub trait DelegationSource: Send + Sync + 'static {
    /// Fetch root-first signed delegation grants for an outbound `RequestBinding`.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError`] if delegation material is unavailable.
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError>;

    /// Grant issuer advertised in outbound `RequestBinding::grant_issuer` for `(target, protocol)`.
    fn grant_issuer(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<PrincipalAid> {
        None
    }

    /// Authority revision advertised in outbound `RequestBinding::authority_revision` for `(target, protocol)`.
    fn authority_revision(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<u64> {
        None
    }

    /// Grant issuer advertised in outbound `TopicPublicationBinding::grant_issuer`.
    fn topic_grant_issuer(&self, _topic: &TopicName) -> Option<PrincipalAid> {
        None
    }

    /// Authority revision advertised in outbound `TopicPublicationBinding::authority_revision`.
    fn topic_authority_revision(&self, _topic: &TopicName) -> Option<u64> {
        None
    }

    /// Optional exclusive expiry cap clamped onto outbound `TopicPublicationBinding::expires_at`.
    fn topic_publication_expires_at(&self, _topic: &TopicName) -> Option<AuthorityTime> {
        None
    }
}

/// In-memory [`DelegationSource`] returning a fixed empty or configured grant chain.
pub struct StaticDelegationSource {
    grants: Vec<SignedDelegationGrant>,
    grant_issuer: Option<PrincipalAid>,
    authority_revision: Option<u64>,
}

impl StaticDelegationSource {
    /// Construct an empty delegation source (suitable for host-only responders).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            grants: Vec::new(),
            grant_issuer: None,
            authority_revision: None,
        }
    }

    /// Construct a source returning `grants`, defaulting issuer/revision from `grants.last()`.
    #[must_use]
    pub fn new(grants: Vec<SignedDelegationGrant>) -> Self {
        let grant_issuer = grants.last().map(|leaf| leaf.issuer.clone());
        let authority_revision = grants.last().map(|leaf| leaf.issuer_revision);
        Self {
            grants,
            grant_issuer,
            authority_revision,
        }
    }

    /// Override the advertised issuer and authority revision.
    #[must_use]
    pub fn with_issuer(mut self, issuer: PrincipalAid, revision: u64) -> Self {
        self.grant_issuer = Some(issuer);
        self.authority_revision = Some(revision);
        self
    }
}

impl DelegationSource for StaticDelegationSource {
    fn delegation_for(
        &self,
        _binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        Ok(self.grants.clone())
    }

    fn grant_issuer(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<PrincipalAid> {
        self.grant_issuer.clone()
    }

    fn authority_revision(&self, _target: &NodeAid, _protocol: &ProtocolName) -> Option<u64> {
        self.authority_revision
    }
}

impl<G: DelegationSource + ?Sized> DelegationSource for Arc<G> {
    fn delegation_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Vec<SignedDelegationGrant>, SeloIdentityError> {
        (**self).delegation_for(binding)
    }

    fn grant_issuer(&self, target: &NodeAid, protocol: &ProtocolName) -> Option<PrincipalAid> {
        (**self).grant_issuer(target, protocol)
    }

    fn authority_revision(&self, target: &NodeAid, protocol: &ProtocolName) -> Option<u64> {
        (**self).authority_revision(target, protocol)
    }

    fn topic_grant_issuer(&self, topic: &TopicName) -> Option<PrincipalAid> {
        (**self).topic_grant_issuer(topic)
    }

    fn topic_authority_revision(&self, topic: &TopicName) -> Option<u64> {
        (**self).topic_authority_revision(topic)
    }

    fn topic_publication_expires_at(&self, topic: &TopicName) -> Option<AuthorityTime> {
        (**self).topic_publication_expires_at(topic)
    }
}
