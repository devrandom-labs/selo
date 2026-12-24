//! What a verified delegation chain permits right now.

use std::collections::BTreeMap;

use bombay::ports::identity::{
    AuthorityTime, DelegationChain, DelegationRoot, GrantAuthority, GrantRefusal, IssuerAuthority,
    PrincipalAid, RequestBinding,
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
    /// Check a verified `chain` against the exact `request` and this live view at `now`,
    /// delegating directly to Bombay's authoritative [`DelegationChain::authorize`].
    ///
    /// # Errors
    /// Returns the [`GrantRefusal`] naming the first check that fails.
    pub fn authorize(
        &self,
        chain: &DelegationChain,
        request: &RequestBinding,
        now: AuthorityTime,
    ) -> Result<(), GrantRefusal> {
        chain.authorize(
            request,
            GrantAuthority {
                root: &self.root,
                issuers: &self.issuers,
                now,
            },
        )
    }
}
