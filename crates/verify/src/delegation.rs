//! Delegated KEL (`dip`/`drt`) anchor resolution, K4 authorization order,
//! and verified multi-level Rule B/C contest chain assembly.

use alloc::vec::Vec;
use cesr::core::matter::code::CesrCode;
use keri::{DelegationContest, DelegationError, Rejection};
use keri_events::{ConfigTrait, Identifier, KeriEvent, Said, Seal};

use crate::error::VerifyError;
use crate::kel::{EventCoordinate, VerifiedEvent, VerifiedKel};

/// Borrowed zero-allocation coordinate fields for heap-free seal-anchoring proofs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CoordinateSlice<'a> {
    /// CESR derivation code string of the identifier prefix.
    pub(crate) aid_code: &'a str,
    /// Raw bytes of the identifier prefix.
    pub(crate) aid_raw: &'a [u8],
    /// Event sequence number.
    pub(crate) sn: u128,
    /// CESR digest code string of the event SAID.
    pub(crate) said_code: &'a str,
    /// Raw bytes of the event SAID.
    pub(crate) said_raw: &'a [u8],
}

/// Pure verdict returned by heap-free delegation seal coordinate comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealMatchVerdict {
    /// Seal `(i, s, d)` exactly matches the delegated event coordinate.
    Matched,
    /// Seal does not match the delegated event coordinate.
    NotMatched,
}

/// Pure, heap-free seal coordinate check shared across verification and Kani proofs.
#[must_use]
pub(crate) fn seal_matches_coordinate(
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

fn coordinate_slice_of<'a>(
    aid: &'a Identifier<'_>,
    sn: u128,
    said: &'a Said<'_>,
) -> CoordinateSlice<'a> {
    let (aid_code, aid_raw) = match aid {
        Identifier::Basic(basic) => (basic.as_matter().code().as_str(), basic.as_matter().raw()),
        Identifier::SelfAddressing(sa) => (sa.as_matter().code().as_str(), sa.as_matter().raw()),
    };
    CoordinateSlice {
        aid_code,
        aid_raw,
        sn,
        said_code: said.as_matter().code().as_str(),
        said_raw: said.as_matter().raw(),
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

/// Locate the first-seen active event in `delegator` that anchors `delegated` in $O(\log N)$
/// using `delegator`'s active event-seal index, confirmed via [`seal_matches_coordinate`].
///
/// Only active (non-superseded) events in `delegator.events()` can authorize a new
/// delegated inception or rotation.
pub(crate) fn find_active_anchor<'a>(
    delegator: &'a VerifiedKel,
    delegated: &KeriEvent<'_>,
) -> Result<&'a VerifiedEvent, VerifyError> {
    let target_coord = EventCoordinate::from_event(delegated);
    let anchor = delegator
        .active_anchor_event_index(&target_coord)
        .and_then(|event_index| delegator.events().get(event_index))
        .ok_or(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound,
        )))?;
    if event_anchors_delegated(anchor.event(), delegated) != SealMatchVerdict::Matched {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::SealNotFound,
        )));
    }
    Ok(anchor)
}

/// Assemble verified `DelegationContest` pairs from `delegator_chain` (ordered nearest
/// delegator -> root) for a `drt`-over-`drt` contest.
///
/// Enforces K4 delegator identity and `DoNotDelegate` policy on `delegator_chain[0]`
/// before resolving anchors. Level-0 challenger anchor lookup checks ONLY active
/// `delegator_chain[0].events()`. Incumbent and level `>= 1` lookups search active plus
/// validated superseded history (`event_by_coordinate`), enabling Rules B1, B2, B3, and
/// multi-level Rule C purely over verified KEL material.
pub(crate) fn build_verified_contest_chain<'a>(
    incumbent: &VerifiedEvent,
    challenger: &KeriEvent<'_>,
    expected_delegator: Option<&Identifier<'_>>,
    delegator_chain: &[&'a VerifiedKel],
) -> Result<Vec<DelegationContest<'a>>, VerifyError> {
    let Some((first_delegator, ancestors)) = delegator_chain.split_first() else {
        return Ok(Vec::new());
    };
    if let Some(expected) = expected_delegator {
        check_delegator_policy(first_delegator, expected)?;
    }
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
        if ancestor.state().prefix() != inc_coord.aid()
            || ancestor.state().prefix() != chal_coord.aid()
        {
            return Err(VerifyError::Rejected(Rejection::Delegation(
                DelegationError::DelegatorMismatch,
            )));
        }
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

fn event_anchors_delegated(
    delegating: &KeriEvent<'_>,
    delegated: &KeriEvent<'_>,
) -> SealMatchVerdict {
    let target = coordinate_slice_of(delegated.prefix(), delegated.sn().value(), delegated.said());
    for seal in delegating.anchors() {
        if let Seal::Event { i, s, d } = seal
            && seal_matches_coordinate(coordinate_slice_of(i, s.value(), d), target)
                == SealMatchVerdict::Matched
        {
            return SealMatchVerdict::Matched;
        }
    }
    SealMatchVerdict::NotMatched
}
