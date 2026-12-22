//! Which valid events a witness commits, and how many it keeps.

use std::num::NonZeroU32;

use keri::{KeyStateSnapshot, Rejection};
use selo_bombay::EscrowCause;
use selo_core::InfraNodeAid;

use super::rejection::KelRejection;

/// Which valid events a witness commits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessAdmissionPolicy {
    /// Only events whose governing witness set names this witness.
    DesignatedWitnessOnly,
    /// Every valid event; one whose witness set does not name this witness must already
    /// carry enough receipts from the witnesses it does name.
    AcceptAnyValidEvent,
}

/// Most events a witness keeps in one identifier's log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KelEventLimit(NonZeroU32);

impl KelEventLimit {
    /// Keep at most `events` events per identifier.
    #[must_use]
    pub const fn new(events: NonZeroU32) -> Self {
        Self(events)
    }

    /// The most events kept per identifier.
    #[must_use]
    pub const fn events(self) -> NonZeroU32 {
        self.0
    }

    /// Whether a log holding `held` events has room for one more.
    pub(super) fn admits_another(self, held: usize) -> bool {
        u32::try_from(held).is_ok_and(|held| held < self.0.get())
    }
}

/// Whether the receipts an event carries meet the threshold of its governing witness set.
pub(super) enum ReceiptStanding {
    /// Enough witnesses of the governing set receipted the event.
    Met,
    /// Too few did; `shortfall` is the validation failure that reports it.
    Below {
        /// The receipt shortfall, as validation reported it.
        shortfall: Rejection,
    },
}

/// Whether `witness` commits an event that leaves the log in the key state `next`.
///
/// The witness set of `next` governs the event: a rotation is receipted by the set it
/// resolves, not the set it replaces.
pub(super) fn admit(
    next: &KeyStateSnapshot,
    witness: &InfraNodeAid,
    policy: WitnessAdmissionPolicy,
    receipts: ReceiptStanding,
) -> Result<(), KelRejection> {
    let designated = next
        .view()
        .witnesses()
        .iter()
        .any(|member| member == witness.as_basic_prefix());
    match (designated, policy, receipts) {
        (true, _, _)
        | (false, WitnessAdmissionPolicy::AcceptAnyValidEvent, ReceiptStanding::Met) => Ok(()),
        (false, WitnessAdmissionPolicy::DesignatedWitnessOnly, _) => {
            Err(KelRejection::NotDesignated)
        }
        // Only a witness the event names commits it below its threshold: that witness's own
        // receipt is what the event is waiting on.
        (
            false,
            WitnessAdmissionPolicy::AcceptAnyValidEvent,
            ReceiptStanding::Below { shortfall },
        ) => Err(KelRejection::AwaitingEvidence {
            cause: EscrowCause::PartialSignatures,
            awaited: shortfall,
        }),
    }
}
