//! Delegated KEL (`dip`/`drt`) anchor resolution, K4 authorization order,
//! and verified multi-level Rule B/C contest chain assembly.

use alloc::vec::Vec;
use keri::{DelegationContest, DelegationError, Rejection};
use keri_events::{ConfigTrait, Identifier, KeriEvent};

use crate::error::VerifyError;
use crate::kel::{EventCoordinate, VerifiedEvent, VerifiedKel};

/// Borrowed zero-allocation coordinate fields for heap-free seal-anchoring proofs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoordinateSlice<'a> {
    /// CESR derivation code string of the identifier prefix.
    pub aid_code: &'a str,
    /// Raw bytes of the identifier prefix.
    pub aid_raw: &'a [u8],
    /// Event sequence number.
    pub sn: u128,
    /// CESR digest code string of the event SAID.
    pub said_code: &'a str,
    /// Raw bytes of the event SAID.
    pub said_raw: &'a [u8],
}

/// Pure verdict returned by heap-free delegation seal coordinate comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealMatchVerdict {
    /// Seal `(i, s, d)` exactly matches the delegated event coordinate.
    Matched,
    /// Seal does not match the delegated event coordinate.
    NotMatched,
}

/// Pure, heap-free seal coordinate check shared across verification and Kani proofs.
#[must_use]
pub fn seal_matches_coordinate(
    seal: CoordinateSlice<'_>,
    target: CoordinateSlice<'_>,
) -> SealMatchVerdict {
    if seal.sn == target.sn
        && seal.aid_code == target.aid_code
        && seal.aid_raw == target.aid_raw
        && seal.said_code == target.said_code
        && seal.said_raw == target.said_raw
    {
        SealMatchVerdict::Matched
    } else {
        SealMatchVerdict::NotMatched
    }
}

/// Check K4 delegator identity and `DoNotDelegate` policy BEFORE scanning for an anchor seal.
///
/// This preserves K4 rule order so a delegator carrying `ConfigTrait::DoNotDelegate`
/// always fails with terminal [`DelegationError::Denied`] rather than awaiting `SealNotFound`.
pub(crate) fn check_delegator_policy(
    delegator: &VerifiedKel,
    expected_delegator: &Identifier<'_>,
) -> Result<(), VerifyError> {
    let state = delegator.state();
    if state.prefix() != expected_delegator {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::DelegatorMismatch,
        )));
    }
    if state
        .config()
        .iter()
        .any(|trait_item| matches!(trait_item, ConfigTrait::DoNotDelegate))
    {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::Denied,
        )));
    }
    Ok(())
}

/// Locate the first-seen active event in `delegator` that anchors `delegated`.
///
/// Only active (non-superseded) events in `delegator.events()` can authorize a new
/// delegated inception or rotation.
pub(crate) fn find_active_anchor<'a>(
    delegator: &'a VerifiedKel,
    delegated: &KeriEvent<'_>,
) -> Result<&'a VerifiedEvent, VerifyError> {
    delegator
        .events()
        .iter()
        .find(|entry| event_anchors_delegated(entry.event(), delegated))
        .ok_or(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound,
        )))
}

/// Assemble verified `DelegationContest` pairs from `delegator_chain` (ordered nearest
/// delegator -> root) for a `drt`-over-`drt` contest.
///
/// Level-0 challenger anchor lookup checks ONLY active `delegator_chain[0].events()`.
/// Incumbent and level `>= 1` lookups search active plus validated superseded history
/// (`event_by_coordinate`), enabling Rules B1, B2, B3, and multi-level Rule C purely
/// over verified KEL material.
pub(crate) fn build_verified_contest_chain<'a>(
    incumbent: &VerifiedEvent,
    challenger: &KeriEvent<'_>,
    delegator_chain: &[&'a VerifiedKel],
) -> Result<Vec<DelegationContest<'a>>, VerifyError> {
    let Some((first_delegator, ancestors)) = delegator_chain.split_first() else {
        return Ok(Vec::new());
    };
    let incumbent_anchor_coord =
        incumbent
            .delegation_anchor()
            .ok_or(VerifyError::Rejected(Rejection::Delegation(
                DelegationError::SealNotFound,
            )))?;
    let incumbent_anchor = first_delegator
        .event_by_coordinate(incumbent_anchor_coord)
        .ok_or(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound,
        )))?;
    let challenger_anchor = find_active_anchor(first_delegator, challenger)?;

    let mut contests = Vec::new();
    contests.push(DelegationContest {
        incumbent: incumbent_anchor.event(),
        challenger: challenger_anchor.event(),
    });

    let mut cur_incumbent = incumbent_anchor;
    let mut cur_challenger = challenger_anchor;
    for ancestor in ancestors {
        let Some(inc_coord) = cur_incumbent.delegation_anchor() else {
            break;
        };
        let Some(chal_coord) = cur_challenger.delegation_anchor() else {
            break;
        };
        let Some(next_incumbent) = ancestor.event_by_coordinate(inc_coord) else {
            break;
        };
        let Some(next_challenger) = ancestor.event_by_coordinate(chal_coord) else {
            break;
        };
        contests.push(DelegationContest {
            incumbent: next_incumbent.event(),
            challenger: next_challenger.event(),
        });
        cur_incumbent = next_incumbent;
        cur_challenger = next_challenger;
    }

    Ok(contests)
}

/// Extract the delegator anchor coordinate for a verified `dip`/`drt` event.
pub(crate) fn anchor_coordinate_of(anchor: &VerifiedEvent) -> EventCoordinate {
    anchor.coordinate().clone()
}

fn event_anchors_delegated(delegating: &KeriEvent<'_>, delegated: &KeriEvent<'_>) -> bool {
    delegating.anchor_position(delegated).is_some()
}
