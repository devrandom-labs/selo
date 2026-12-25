//! Provenance of a verified delegation: the delegator events a delegate's current signing
//! authority rests on, one for every delegator between it and an undelegated root.

use cesr::core::primitives::Number;
use keri::{DelegationError, Rejection, UtcTimestamp};
use keri_events::{Identifier, Said};
use smallvec::SmallVec;

use crate::VerificationPolicy;
use crate::delegation::{check_delegator_chain_policy, check_delegator_policy, find_active_anchor};
use crate::error::VerifyError;
use crate::kel::{VerifiedEvent, VerifiedKel};

/// Delegators whose anchoring events a chain names without allocating.
const INLINE_DELEGATORS: usize = 4;

/// The delegator events a delegate's current signing authority rests on.
///
/// Constructible solely through [`crate::Verifier::verify_delegation_chain`], so holding one
/// proves every hop was judged: each delegator is the one the identifier below it names,
/// allows delegation, and anchors that identifier's latest delegated establishment event
/// in an event its log still holds.
///
/// It is a statement about the logs it was verified from. A delegator that later recovers
/// past an anchoring event withdraws the authority, and only verifying the chain again
/// against the later log shows it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDelegationChain {
    delegator: Identifier<'static>,
    delegatee: Identifier<'static>,
    authority_chain_saids: SmallVec<[Said<'static>; INLINE_DELEGATORS]>,
    anchoring_kel_sn: Number,
    min_expires_at: Option<UtcTimestamp>,
}

impl VerifiedDelegationChain {
    /// The nearest delegator: the identifier the delegate names as its own.
    #[must_use]
    pub const fn delegator(&self) -> &Identifier<'static> {
        &self.delegator
    }

    /// The delegate whose authority the chain accounts for.
    #[must_use]
    pub const fn delegatee(&self) -> &Identifier<'static> {
        &self.delegatee
    }

    /// SAIDs of the anchoring events, ordered from the nearest delegator to the root.
    ///
    /// The first is the event of [`Self::delegator`] that anchors the delegate's latest
    /// delegated establishment event. Each one after it is the event of the next delegator
    /// up that anchors the latest delegated establishment event of the delegator before
    /// it. The last belongs to the undelegated root, and there is one for every delegator.
    #[must_use]
    pub fn authority_chain_saids(&self) -> &[Said<'static>] {
        &self.authority_chain_saids
    }

    /// Sequence number, in the log of [`Self::delegator`], of the first anchoring event.
    #[must_use]
    pub const fn anchoring_kel_sn(&self) -> Number {
        self.anchoring_kel_sn
    }

    /// The earliest instant at which any hop of the chain lapses, if any hop lapses.
    ///
    /// A key event seal holds an identifier, a sequence number and a digest
    /// ([`keri_events::Seal::Event`]) and no expiry, so a chain verified from key event logs
    /// alone has none.
    #[must_use]
    pub const fn min_expires_at(&self) -> Option<UtcTimestamp> {
        self.min_expires_at
    }
}

const fn refused(reason: DelegationError) -> VerifyError {
    VerifyError::Rejected(Rejection::Delegation(reason))
}

/// The event of `delegator` that anchors the latest delegated establishment event of
/// `subject`, once `delegator` is the identifier `subject` names and allows delegation.
pub(crate) fn anchor_of<'a>(
    subject: &VerifiedKel,
    delegator: &'a VerifiedKel,
) -> Result<&'a VerifiedEvent, VerifyError> {
    let state = subject.state();
    let named = state
        .delegator()
        .ok_or(refused(DelegationError::DelegatorUnknown))?;
    check_delegator_policy(delegator, named)?;
    let establishment = subject
        .events()
        .iter()
        .rev()
        .find(|event| event.delegation_anchor().is_some())
        .ok_or(refused(DelegationError::SealNotFound))?;
    find_active_anchor(delegator, establishment.event())
}

/// Judge every hop from `delegate` up `delegator_chain` (ordered nearest delegator -> root)
/// and name the anchoring events its authority rests on.
pub(crate) fn verify_delegation_chain(
    policy: VerificationPolicy,
    delegate: &VerifiedKel,
    delegator_chain: &[&VerifiedKel],
) -> Result<VerifiedDelegationChain, VerifyError> {
    check_delegator_chain_policy(policy, delegate, delegator_chain)?;

    let subjects = core::iter::once(delegate).chain(delegator_chain.iter().copied());
    let anchors = subjects
        .zip(delegator_chain)
        .map(|(subject, delegator)| anchor_of(subject, delegator))
        .collect::<Result<SmallVec<[&VerifiedEvent; INLINE_DELEGATORS]>, VerifyError>>()?;

    let root = delegator_chain.last().copied().unwrap_or(delegate);
    if root.state().delegator().is_some() {
        return Err(refused(DelegationError::EvidenceRequired));
    }
    let (Some(nearest), Some(nearest_anchor)) = (delegator_chain.first(), anchors.first()) else {
        return Err(refused(DelegationError::DelegatorUnknown));
    };

    Ok(VerifiedDelegationChain {
        delegator: nearest.state().prefix().clone().into_static(),
        delegatee: delegate.state().prefix().clone().into_static(),
        authority_chain_saids: anchors
            .iter()
            .map(|anchor| anchor.coordinate().said().clone())
            .collect(),
        anchoring_kel_sn: nearest_anchor.coordinate().sn(),
        min_expires_at: None,
    })
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::DigestCode;
    use cesr::core::primitives::Number;
    use keri::UtcTimestamp;
    use keri_events::{Identifier, Said};

    use super::VerifiedDelegationChain;

    #[test]
    fn verified_chain_accessors_preserve_all_fields_including_expiry()
    -> Result<(), Box<dyn core::error::Error>> {
        let said_a = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![0x11; 32])?
                .build()?
                .into_static(),
        );
        let said_b = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![0x22; 32])?
                .build()?
                .into_static(),
        );
        let expiry = UtcTimestamp::parse("2026-10-01T12:00:00.000000+00:00")?;
        let chain = VerifiedDelegationChain {
            delegator: Identifier::SelfAddressing(said_a.clone()),
            delegatee: Identifier::SelfAddressing(said_b.clone()),
            authority_chain_saids: smallvec::smallvec![said_a.clone()],
            anchoring_kel_sn: Number::new(7),
            min_expires_at: Some(expiry),
        };
        assert_eq!(
            chain.delegator(),
            &Identifier::SelfAddressing(said_a.clone())
        );
        assert_eq!(chain.delegatee(), &Identifier::SelfAddressing(said_b));
        assert_eq!(
            chain.authority_chain_saids(),
            core::slice::from_ref(&said_a)
        );
        assert_eq!(chain.anchoring_kel_sn(), Number::new(7));
        assert_eq!(chain.min_expires_at(), Some(expiry));
        Ok(())
    }
}
