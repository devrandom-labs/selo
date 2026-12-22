//! What a verified delegation chain permits right now.

use std::collections::BTreeMap;

use bombay::ports::identity::{
    AuthorityTime, DelegationChain, DelegationDepth, DelegationGrant, DelegationRoot, GrantRefusal,
    IssuerAuthority, PrincipalAid, RequestBinding,
};

/// The configured root and the current issuer state one request's delegation is checked
/// against.
#[derive(Debug)]
pub struct DelegationAuthority {
    /// Independently configured source of authority for the request's deployment and actor.
    pub root: DelegationRoot,
    /// Current authority of each principal that issued a grant in the request's chain. A
    /// principal absent from this map has no authority.
    pub issuers: BTreeMap<PrincipalAid, IssuerAuthority>,
}

impl DelegationAuthority {
    /// Check a verified `chain` against the exact `request` and this live view at `now`.
    ///
    /// The chain must descend from the root within its depth, end in a grant issued to the
    /// caller for exactly the requested operation, and every grant's issuer must be active at
    /// the revision the grant was issued under and unexpired.
    ///
    /// These are the checks of `DelegationChain::authorize`, in its order and with its
    /// refusals. `bombay-rs 0.20.0` does not export that method's `GrantAuthority` argument
    /// (devrandom-labs/bombay#1008), so they are applied here over `DelegationChain::grants`.
    ///
    /// # Errors
    /// Returns the [`GrantRefusal`] naming the first check that fails.
    pub fn authorize(
        &self,
        chain: &DelegationChain,
        request: &RequestBinding,
        now: AuthorityTime,
    ) -> Result<(), GrantRefusal> {
        let grants = chain.grants();
        let (Some(first), Some(leaf)) = (grants.first(), grants.last()) else {
            return Err(GrantRefusal::Empty);
        };
        self.check_root(first, grants.len(), request)?;
        if leaf.issuer != request.grant_issuer || leaf.issuer_revision != request.authority_revision
        {
            return Err(GrantRefusal::Link);
        }
        if leaf.subject != request.caller.principal {
            return Err(GrantRefusal::WrongCaller);
        }
        if !first.scopes.is_subset(&self.root.scopes) {
            return Err(GrantRefusal::ScopeExpanded);
        }
        if first.expires_at > self.root.expires_at {
            return Err(GrantRefusal::ExpiryExpanded);
        }
        if !leaf.scopes.contains(&request.scope) {
            return Err(GrantRefusal::WrongOperation);
        }
        grants
            .iter()
            .try_for_each(|grant| self.check_issuer(grant, now))
    }

    fn check_root(
        &self,
        first: &DelegationGrant,
        depth: usize,
        request: &RequestBinding,
    ) -> Result<(), GrantRefusal> {
        if self.root.deployment != request.deployment || self.root.deployment != first.deployment {
            return Err(GrantRefusal::WrongDeployment);
        }
        let within_depth = match self.root.depth {
            DelegationDepth::Exactly(exact) => depth == exact.get(),
            DelegationDepth::UpTo(most) => depth <= most.get(),
        };
        if !within_depth {
            return Err(GrantRefusal::WrongDepth);
        }
        if first.issuer != self.root.issuer {
            return Err(GrantRefusal::Link);
        }
        Ok(())
    }

    fn check_issuer(
        &self,
        grant: &DelegationGrant,
        now: AuthorityTime,
    ) -> Result<(), GrantRefusal> {
        match self.issuers.get(&grant.issuer) {
            None => return Err(GrantRefusal::UnknownIssuer),
            Some(IssuerAuthority::Revoked) => return Err(GrantRefusal::Revoked),
            Some(IssuerAuthority::Active { revision }) if *revision != grant.issuer_revision => {
                return Err(GrantRefusal::Stale);
            }
            Some(IssuerAuthority::Active { .. }) => {}
        }
        if now >= grant.expires_at {
            return Err(GrantRefusal::Expired);
        }
        Ok(())
    }
}
