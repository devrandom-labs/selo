//! The delegator's side of a delegated event: what a witness holds of the delegator's log, and
//! whether that log approves the event.

use keri::{
    AnchoredDelegation, DelegationError, DelegationEvidence, Disposition, EvidenceKind, KeyState,
    KeyStateSnapshot, Rejection,
};
use keri_codec::ParsedCesrFrame;
use selo_core::PreVerifiedEvent;

use super::event_frame::signed_view;

/// What a witness holds of a delegator's committed log for one delegated event: the
/// delegator's key state, and its committed event that seals the delegated event. When no
/// committed event seals it, the delegator's latest committed event stands in and shows the
/// seal absent.
///
/// Only a committed log builds one, through
/// [`KelAggregateState::anchor_for`](super::KelAggregateState::anchor_for), so the event it
/// carries is one this witness committed for the delegator.
#[derive(Clone, Debug)]
pub struct DelegationAnchor {
    pub(super) delegator: KeyStateSnapshot,
    pub(super) delegating_event: ParsedCesrFrame,
    /// Delegator's committed event sealing the incumbent delegated event at the same `sn`,
    /// when a delegated rotation contests an already-committed delegated rotation (Rules B1–B3).
    pub(super) incumbent_delegating_event: Option<Box<ParsedCesrFrame>>,
}

/// The key state the delegated `event` leaves `prior` in, when both its controller and its
/// delegator stand behind it.
///
/// The validating fold runs with the delegator's approval left out, and the approval is then
/// checked on its own. A fault in the event itself is reported ahead of any delegation fault,
/// so an event nobody entitled signed is never held waiting on a delegator. A delegation
/// fault is reported ahead of a receipt shortfall, so receipts are never taken to be all an
/// unapproved event lacks.
pub(super) fn delegated_state(
    prior: Option<&KeyStateSnapshot>,
    event: &PreVerifiedEvent,
    anchor: Option<&DelegationAnchor>,
) -> Result<KeyStateSnapshot, Rejection> {
    let signed = signed_view(event.frame());
    let unapproved = match prior {
        None => KeyState::incept_delegated(&signed, &DelegationEvidence::HostAccepted),
        Some(prior) => prior
            .view()
            .ingest_delegated(&signed, &DelegationEvidence::HostAccepted),
    }
    .map(|next| KeyStateSnapshot::from(&next));
    match unapproved {
        Err(fault) if !awaits_only_receipts(&fault) => Err(fault),
        valid_or_short_of_receipts => {
            approve(event, anchor)?;
            valid_or_short_of_receipts
        }
    }
}

fn awaits_only_receipts(fault: &Rejection) -> bool {
    matches!(
        fault.disposition(),
        Disposition::Awaiting(EvidenceKind::WitnessReceipts { .. })
    )
}

/// Whether the delegator's committed log, as `anchor` holds it, approves `event`.
fn approve(
    event: &PreVerifiedEvent,
    anchor: Option<&DelegationAnchor>,
) -> Result<(), DelegationError> {
    let anchor = anchor.ok_or(DelegationError::EvidenceRequired)?;
    let named = event.delegator().ok_or(DelegationError::DelegatorUnknown)?;
    let delegator = anchor.delegator.view();
    DelegationEvidence::Anchored(AnchoredDelegation {
        delegator: &delegator,
        delegating_event: anchor.delegating_event.event(),
    })
    .authorizes(event.frame().event(), named.as_identifier())
}
