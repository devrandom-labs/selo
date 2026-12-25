//! A verified delegation chain branded with the roles its identifiers play in Selo.

use keri::UtcTimestamp;
use keri_events::Identifier;
use selo_verify::VerifiedDelegationChain as VerifiedKelDelegationChain;
use smallvec::SmallVec;

use crate::identifiers::{
    ControllerAid, DeviceNodeAid, EventSaid, RoleIdentifierError, SequenceNo,
};

/// Delegators whose anchoring events a chain names without allocating.
const INLINE_DELEGATORS: usize = 4;

/// A verified delegation chain whose identifiers cannot play the roles a device
/// delegation needs.
///
/// The verifier yields no such chain: a non-transferable identifier's log is one inception
/// that carries no seal, so it anchors nothing, and a delegated identifier is the digest of
/// its inception. The roles are judged all the same, so that what this type states rests
/// on this crate and not on the verifier never changing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DelegationChainRoleError {
    /// The delegator cannot hold the key event log a controller delegates from.
    #[error("delegator is not a controller identifier: {0}")]
    Delegator(#[source] RoleIdentifierError),
    /// The delegate is not the digest of a delegated inception.
    #[error("delegate is not a device node identifier: {0}")]
    Delegatee(#[source] RoleIdentifierError),
}

/// The delegator events a device's current signing authority rests on, with the controller
/// that delegated to it.
///
/// It exists only as the branding of a chain the verifier produced, so holding one proves
/// every hop was judged. Branding judges nothing again. It is not decoded from any wire.
///
/// ```compile_fail,E0451
/// use selo_core::{SequenceNo, VerifiedDelegationChain};
/// fn forge(verified: VerifiedDelegationChain) -> VerifiedDelegationChain {
///     VerifiedDelegationChain {
///         anchoring_kel_sn: SequenceNo::ZERO,
///         ..verified
///     }
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDelegationChain {
    delegator: ControllerAid,
    delegatee: DeviceNodeAid,
    authority_chain_saids: SmallVec<[EventSaid; INLINE_DELEGATORS]>,
    anchoring_kel_sn: SequenceNo,
    min_expires_at: Option<UtcTimestamp>,
}

impl VerifiedDelegationChain {
    /// The controller the device names as its delegator.
    #[must_use]
    pub const fn delegator(&self) -> &ControllerAid {
        &self.delegator
    }

    /// The device whose authority the chain accounts for.
    #[must_use]
    pub const fn delegatee(&self) -> &DeviceNodeAid {
        &self.delegatee
    }

    /// SAIDs of the anchoring events, ordered from the device's delegator to the root.
    ///
    /// The first is the event of [`Self::delegator`] that anchors the device's latest
    /// delegated establishment event. Each one after it is the event of the next delegator
    /// up that anchors the latest delegated establishment event of the delegator before
    /// it. The last belongs to the undelegated root, and there is one for every delegator.
    #[must_use]
    pub fn authority_chain_saids(&self) -> &[EventSaid] {
        &self.authority_chain_saids
    }

    /// Sequence number, in the log of [`Self::delegator`], of the first anchoring event.
    #[must_use]
    pub const fn anchoring_kel_sn(&self) -> SequenceNo {
        self.anchoring_kel_sn
    }

    /// The earliest instant at which any hop of the chain lapses, if any hop lapses.
    #[must_use]
    pub const fn min_expires_at(&self) -> Option<UtcTimestamp> {
        self.min_expires_at
    }
}

impl TryFrom<&VerifiedKelDelegationChain> for VerifiedDelegationChain {
    type Error = DelegationChainRoleError;

    fn try_from(verified: &VerifiedKelDelegationChain) -> Result<Self, Self::Error> {
        Ok(Self {
            delegator: delegating_controller(verified.delegator())?,
            delegatee: delegated_device(verified.delegatee())?,
            authority_chain_saids: verified
                .authority_chain_saids()
                .iter()
                .cloned()
                .map(EventSaid::new)
                .collect(),
            anchoring_kel_sn: SequenceNo::from(verified.anchoring_kel_sn()),
            min_expires_at: verified.min_expires_at(),
        })
    }
}

fn delegating_controller(
    identifier: &Identifier<'static>,
) -> Result<ControllerAid, DelegationChainRoleError> {
    ControllerAid::new(identifier.clone()).map_err(DelegationChainRoleError::Delegator)
}

fn delegated_device(
    identifier: &Identifier<'static>,
) -> Result<DeviceNodeAid, DelegationChainRoleError> {
    DeviceNodeAid::new(identifier.clone()).map_err(DelegationChainRoleError::Delegatee)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use keri_events::Identifier;

    use super::{DelegationChainRoleError, delegated_device, delegating_controller};
    use crate::identifiers::{ControllerAid, DeviceNodeAid, InfraNodeAid, RoleIdentifierError};

    const NON_TRANSFERABLE: &str = "BGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const TRANSFERABLE_BASIC: &str = "DGNhbGxlcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SELF_ADDRESSING: &str = "EG5vYm9keQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn identifier_that_can_hold_no_key_event_log_is_no_delegating_controller()
    -> Result<(), RoleIdentifierError> {
        let non_transferable = Identifier::Basic(
            InfraNodeAid::parse(NON_TRANSFERABLE)?
                .as_basic_prefix()
                .clone(),
        );
        let transferable = ControllerAid::parse(TRANSFERABLE_BASIC)?;

        assert_eq!(
            delegating_controller(&non_transferable),
            Err(DelegationChainRoleError::Delegator(
                RoleIdentifierError::NonTransferableController
            ))
        );
        assert_eq!(
            delegating_controller(transferable.as_identifier()),
            Ok(transferable)
        );
        Ok(())
    }

    #[test]
    fn identifier_that_is_not_the_digest_of_an_inception_is_no_delegated_device()
    -> Result<(), RoleIdentifierError> {
        let basic = ControllerAid::parse(TRANSFERABLE_BASIC)?;
        let self_addressing = DeviceNodeAid::parse(SELF_ADDRESSING)?;

        assert_eq!(
            delegated_device(basic.as_identifier()),
            Err(DelegationChainRoleError::Delegatee(
                RoleIdentifierError::DeviceNotSelfAddressing
            ))
        );
        assert_eq!(
            delegated_device(self_addressing.as_identifier()),
            Ok(self_addressing)
        );
        Ok(())
    }

    #[test]
    fn branded_chain_accessors_preserve_all_fields_including_expiry()
    -> Result<(), Box<dyn core::error::Error>> {
        let delegator = ControllerAid::parse(TRANSFERABLE_BASIC)?;
        let delegatee = DeviceNodeAid::parse(SELF_ADDRESSING)?;
        let anchor_said = crate::identifiers::EventSaid::parse(SELF_ADDRESSING)?;
        let expiry = keri::UtcTimestamp::parse("2026-10-01T12:00:00.000000+00:00")?;
        let chain = super::VerifiedDelegationChain {
            delegator: delegator.clone(),
            delegatee: delegatee.clone(),
            authority_chain_saids: smallvec::smallvec![anchor_said.clone()],
            anchoring_kel_sn: crate::identifiers::SequenceNo::new(3),
            min_expires_at: Some(expiry),
        };
        assert_eq!(chain.delegator(), &delegator);
        assert_eq!(chain.delegatee(), &delegatee);
        assert_eq!(
            chain.authority_chain_saids(),
            core::slice::from_ref(&anchor_said)
        );
        assert_eq!(
            chain.anchoring_kel_sn(),
            crate::identifiers::SequenceNo::new(3)
        );
        assert_eq!(chain.min_expires_at(), Some(expiry));
        Ok(())
    }
}
