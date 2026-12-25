//! Delegated KEL (`dip`/`drt`) anchor resolution, K4 authorization order,
//! and verified multi-level Rule B/C contest chain assembly.

use alloc::vec::Vec;
use cesr::core::matter::code::CesrCode;
use keri::{DelegationContest, DelegationError, Rejection};
use keri_events::{ConfigTrait, Identifier, KeriEvent, Seal};

use crate::VerificationPolicy;
use crate::error::VerifyError;
use crate::event_coordinate::EventCoordinate;
use crate::kel::{VerifiedEvent, VerifiedKel};

/// Borrowed zero-allocation coordinate fields for heap-free seal-anchoring checks and Kani proofs.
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

impl<'a> CoordinateSlice<'a> {
    #[must_use]
    fn from_event(event: &'a KeriEvent<'a>) -> Self {
        let (aid_code, aid_raw) = match event.prefix() {
            Identifier::Basic(basic) => {
                (basic.as_matter().code().as_str(), basic.as_matter().raw())
            }
            Identifier::SelfAddressing(said) => {
                (said.as_matter().code().as_str(), said.as_matter().raw())
            }
        };
        let said_matter = event.said().as_matter();
        Self {
            aid_code,
            aid_raw,
            sn: event.sn().value(),
            said_code: said_matter.code().as_str(),
            said_raw: said_matter.raw(),
        }
    }

    #[must_use]
    fn from_seal(seal: &'a Seal<'a>) -> Option<Self> {
        let Seal::Event { i, s, d } = seal else {
            return None;
        };
        let (aid_code, aid_raw) = match i {
            Identifier::Basic(basic) => {
                (basic.as_matter().code().as_str(), basic.as_matter().raw())
            }
            Identifier::SelfAddressing(said) => {
                (said.as_matter().code().as_str(), said.as_matter().raw())
            }
        };
        let said_matter = d.as_matter();
        Some(Self {
            aid_code,
            aid_raw,
            sn: s.value(),
            said_code: said_matter.code().as_str(),
            said_raw: said_matter.raw(),
        })
    }
}

/// Pure verdict returned by heap-free delegation seal coordinate comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealMatchVerdict {
    /// Seal `(i, s, d)` exactly matches the delegated event coordinate.
    Matched,
    /// Seal does not match the delegated event coordinate.
    NotMatched,
}

/// Pure, heap-free seal coordinate check executed by live delegation verification and Kani proofs.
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

/// Pure, heap-free first-matching event-seal scan executed by live delegation verification and Kani proofs.
///
/// Callers pass the filtered subsequence of [`Seal::Event`] coordinates
/// (`anchors.iter().filter_map(CoordinateSlice::from_seal)`), preserving `keripy` and
/// [`KeriEvent::anchor_position`] filtered-subsequence indexing semantics.
pub(crate) fn first_matching_anchor<'a>(
    event_seals: impl IntoIterator<Item = CoordinateSlice<'a>>,
    target: CoordinateSlice<'_>,
) -> Option<usize> {
    for (index, coord) in event_seals.into_iter().enumerate() {
        if seal_matches_coordinate(coord, target) == SealMatchVerdict::Matched {
            return Some(index);
        }
    }
    None
}

/// Refuse a delegator chain deeper than `policy` allows, or one in which `kel` or any
/// delegator was verified under a witness threshold below the policy floor.
pub(crate) fn check_delegator_chain_policy(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    delegator_chain: &[&VerifiedKel],
) -> Result<(), VerifyError> {
    let limit = policy.max_delegation_depth_limit();
    if delegator_chain.len() > limit {
        return Err(VerifyError::DelegationDepthExceeded { limit });
    }
    kel.require_witness_floor(policy)?;
    delegator_chain
        .iter()
        .try_for_each(|delegator| delegator.require_witness_floor(policy))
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
/// using `delegator`'s active event-seal index, confirmed via `event_anchors_delegated`.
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
        debug_assert_eq!(
            inc_coord.aid(),
            chal_coord.aid(),
            "incumbent and challenger in one VerifiedKel share an immutable delegator"
        );
        if ancestor.state().prefix() != inc_coord.aid() {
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
    let target = CoordinateSlice::from_event(delegated);
    let event_seals = delegating
        .anchors()
        .iter()
        .filter_map(CoordinateSlice::from_seal);
    if first_matching_anchor(event_seals, target).is_some() {
        SealMatchVerdict::Matched
    } else {
        SealMatchVerdict::NotMatched
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::primitives::Number;
    use keri_events::{BasicPrefix, Identifier, InteractionEvent, KeriEvent, Said, Seal};
    use proptest::prelude::*;

    use super::{
        CoordinateSlice, SealMatchVerdict, event_anchors_delegated, first_matching_anchor,
    };

    fn make_basic(code: VerKeyCode, byte: u8) -> Result<BasicPrefix<'static>, TestCaseError> {
        let len = match code {
            VerKeyCode::ECDSA256r1 | VerKeyCode::ECDSA256r1N => 33,
            _ => 32,
        };
        let mut raw = vec![byte; len];
        if len == 33 {
            raw[0] = 0x02;
        }
        let matter = MatterBuilder::new()
            .with_code(code)
            .with_raw(raw)
            .map_err(|err| TestCaseError::fail(alloc::format!("{err}")))?
            .build()
            .map_err(|err| TestCaseError::fail(alloc::format!("{err}")))?
            .into_static();
        Ok(BasicPrefix::from_matter(matter))
    }

    fn make_said(code: DigestCode, byte: u8) -> Result<Said<'static>, TestCaseError> {
        let len = match code {
            DigestCode::Blake3_512 => 64,
            _ => 32,
        };
        let matter = MatterBuilder::new()
            .with_code(code)
            .with_raw(vec![byte; len])
            .map_err(|err| TestCaseError::fail(alloc::format!("{err}")))?
            .build()
            .map_err(|err| TestCaseError::fail(alloc::format!("{err}")))?
            .into_static();
        Ok(Said::from_matter(matter))
    }

    fn make_identifier(selector: u8, byte: u8) -> Result<Identifier<'static>, TestCaseError> {
        Ok(match selector % 4 {
            0 => Identifier::Basic(make_basic(VerKeyCode::Ed25519, byte)?),
            1 => Identifier::Basic(make_basic(VerKeyCode::ECDSA256r1, byte)?),
            2 => Identifier::SelfAddressing(make_said(DigestCode::Blake3_256, byte)?),
            _ => Identifier::SelfAddressing(make_said(DigestCode::SHA2_256, byte)?),
        })
    }

    fn make_said_choice(selector: u8, byte: u8) -> Result<Said<'static>, TestCaseError> {
        match selector % 3 {
            0 => make_said(DigestCode::Blake3_256, byte),
            1 => make_said(DigestCode::SHA2_256, byte),
            _ => make_said(DigestCode::Blake3_512, byte),
        }
    }

    #[test]
    fn first_matching_anchor_finds_earliest_match_and_skips_mismatches() {
        let target = CoordinateSlice {
            aid_code: "E",
            aid_raw: b"aid",
            sn: 2,
            said_code: "E",
            said_raw: b"said",
        };
        let other = CoordinateSlice { sn: 3, ..target };

        assert_eq!(first_matching_anchor([], target), None);
        assert_eq!(first_matching_anchor([other], target), None);
        assert_eq!(
            first_matching_anchor([other, target, target], target),
            Some(1)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        #[cfg_attr(miri, ignore = "256-case proptest runs natively; Kani proves exhaustive bounds")]
        fn coordinate_slice_anchor_scan_matches_upstream_anchor_position(
            target_id_sel in 0u8..4,
            target_id_byte in any::<u8>(),
            target_sn in 0u128..64,
            target_said_sel in 0u8..3,
            target_said_byte in any::<u8>(),
            seal_specs in prop::collection::vec(
                (0u8..8, 0u8..4, any::<u8>(), 0u128..64, 0u8..3, any::<u8>()),
                0..10,
            ),
        ) {
            let delegated_prefix = make_identifier(target_id_sel, target_id_byte)?;
            let delegated_said = make_said_choice(target_said_sel, target_said_byte)?;
            let prior = make_said(DigestCode::Blake3_256, 0xEE)?;
            let delegated = KeriEvent::Interaction(InteractionEvent::new(
                delegated_prefix.clone(),
                Number::new(target_sn),
                delegated_said.clone(),
                prior.clone(),
                Vec::new(),
            ));

            let mut seals = Vec::with_capacity(seal_specs.len());
            for (kind, id_sel, id_byte, sn_val, said_sel, said_byte) in seal_specs {
                let seal = match kind {
                    0 => Seal::Event {
                        i: delegated_prefix.clone(),
                        s: Number::new(target_sn),
                        d: delegated_said.clone(),
                    },
                    1 => Seal::Event {
                        i: make_identifier(id_sel, id_byte)?,
                        s: Number::new(sn_val),
                        d: make_said_choice(said_sel, said_byte)?,
                    },
                    2 => Seal::Event {
                        i: delegated_prefix.clone(),
                        s: Number::new(sn_val),
                        d: delegated_said.clone(),
                    },
                    3 => Seal::Digest {
                        d: make_said_choice(said_sel, said_byte)?,
                    },
                    4 => Seal::Root {
                        rd: make_said_choice(said_sel, said_byte)?,
                    },
                    5 => Seal::Source {
                        s: Number::new(sn_val),
                        d: make_said_choice(said_sel, said_byte)?,
                    },
                    6 => Seal::Last {
                        i: make_identifier(id_sel, id_byte)?,
                    },
                    _ => Seal::Back {
                        bi: make_basic(VerKeyCode::Ed25519N, id_byte)?,
                        d: make_said_choice(said_sel, said_byte)?,
                    },
                };
                seals.push(seal);
            }

            let delegating = KeriEvent::Interaction(InteractionEvent::new(
                make_identifier(0, 0xAA)?,
                Number::new(1),
                make_said(DigestCode::Blake3_256, 0xBB)?,
                prior,
                seals,
            ));

            let expected = delegating.anchor_position(&delegated);
            let actual = first_matching_anchor(
                delegating
                    .anchors()
                    .iter()
                    .filter_map(CoordinateSlice::from_seal),
                CoordinateSlice::from_event(&delegated),
            );
            prop_assert_eq!(actual, expected);
            prop_assert_eq!(
                event_anchors_delegated(&delegating, &delegated) == SealMatchVerdict::Matched,
                expected.is_some(),
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        CoordinateSlice, SealMatchVerdict, first_matching_anchor, seal_matches_coordinate,
    };

    const SAMPLE_CODES: [&str; 5] = ["E", "D", "B", "0D", "1AAI"];

    fn pick_code() -> &'static str {
        let index: usize = kani::any();
        kani::assume(index < SAMPLE_CODES.len());
        SAMPLE_CODES[index]
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_seal_matches_coordinate_reflexive_and_symmetric() {
        let a_aid_code = pick_code();
        let a_said_code = pick_code();
        let a_aid_buf: [u8; 4] = kani::any();
        let a_aid_len: usize = kani::any();
        kani::assume(a_aid_len <= a_aid_buf.len());
        let a_said_buf: [u8; 4] = kani::any();
        let a_said_len: usize = kani::any();
        kani::assume(a_said_len <= a_said_buf.len());
        let a = CoordinateSlice {
            aid_code: a_aid_code,
            aid_raw: &a_aid_buf[..a_aid_len],
            sn: kani::any(),
            said_code: a_said_code,
            said_raw: &a_said_buf[..a_said_len],
        };

        let b_aid_code = pick_code();
        let b_said_code = pick_code();
        let b_aid_buf: [u8; 4] = kani::any();
        let b_aid_len: usize = kani::any();
        kani::assume(b_aid_len <= b_aid_buf.len());
        let b_said_buf: [u8; 4] = kani::any();
        let b_said_len: usize = kani::any();
        kani::assume(b_said_len <= b_said_buf.len());
        let b = CoordinateSlice {
            aid_code: b_aid_code,
            aid_raw: &b_aid_buf[..b_aid_len],
            sn: kani::any(),
            said_code: b_said_code,
            said_raw: &b_said_buf[..b_said_len],
        };

        assert_eq!(seal_matches_coordinate(a, a), SealMatchVerdict::Matched);
        assert_eq!(seal_matches_coordinate(a, b), seal_matches_coordinate(b, a));
        let exact_equal = a.sn == b.sn
            && a.aid_code == b.aid_code
            && a.aid_raw == b.aid_raw
            && a.said_code == b.said_code
            && a.said_raw == b.said_raw;
        assert_eq!(
            seal_matches_coordinate(a, b) == SealMatchVerdict::Matched,
            exact_equal
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_seal_matches_coordinate_rejects_any_single_field_mutation() {
        let aid_idx: usize = kani::any();
        kani::assume(aid_idx < SAMPLE_CODES.len());
        let said_idx: usize = kani::any();
        kani::assume(said_idx < SAMPLE_CODES.len());
        let aid_buf: [u8; 4] = kani::any();
        let aid_len: usize = kani::any();
        kani::assume((1..=aid_buf.len()).contains(&aid_len));
        let said_buf: [u8; 4] = kani::any();
        let said_len: usize = kani::any();
        kani::assume((1..=said_buf.len()).contains(&said_len));
        let sn: u128 = kani::any();

        let target = CoordinateSlice {
            aid_code: SAMPLE_CODES[aid_idx],
            aid_raw: &aid_buf[..aid_len],
            sn,
            said_code: SAMPLE_CODES[said_idx],
            said_raw: &said_buf[..said_len],
        };

        let mut diff_sn = target;
        diff_sn.sn = sn.wrapping_add(1);
        assert_eq!(
            seal_matches_coordinate(diff_sn, target),
            SealMatchVerdict::NotMatched
        );

        let mut diff_aid_code = target;
        diff_aid_code.aid_code = SAMPLE_CODES[(aid_idx + 1) % SAMPLE_CODES.len()];
        assert_eq!(
            seal_matches_coordinate(diff_aid_code, target),
            SealMatchVerdict::NotMatched
        );

        let mut diff_said_code = target;
        diff_said_code.said_code = SAMPLE_CODES[(said_idx + 1) % SAMPLE_CODES.len()];
        assert_eq!(
            seal_matches_coordinate(diff_said_code, target),
            SealMatchVerdict::NotMatched
        );

        let mut flipped_aid = aid_buf;
        flipped_aid[0] ^= 0x01;
        let mut diff_aid_raw = target;
        diff_aid_raw.aid_raw = &flipped_aid[..aid_len];
        assert_eq!(
            seal_matches_coordinate(diff_aid_raw, target),
            SealMatchVerdict::NotMatched
        );

        let mut flipped_said = said_buf;
        flipped_said[0] ^= 0x01;
        let mut diff_said_raw = target;
        diff_said_raw.said_raw = &flipped_said[..said_len];
        assert_eq!(
            seal_matches_coordinate(diff_said_raw, target),
            SealMatchVerdict::NotMatched
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_first_matching_anchor_soundness_and_minimality() {
        let target_aid: [u8; 2] = kani::any();
        let target_said: [u8; 2] = kani::any();
        let target = CoordinateSlice {
            aid_code: pick_code(),
            aid_raw: &target_aid,
            sn: kani::any(),
            said_code: pick_code(),
            said_raw: &target_said,
        };

        let s0_aid: [u8; 2] = kani::any();
        let s0_said: [u8; 2] = kani::any();
        let slot0 = CoordinateSlice {
            aid_code: pick_code(),
            aid_raw: &s0_aid,
            sn: kani::any(),
            said_code: pick_code(),
            said_raw: &s0_said,
        };

        let s1_aid: [u8; 2] = kani::any();
        let s1_said: [u8; 2] = kani::any();
        let slot1 = CoordinateSlice {
            aid_code: pick_code(),
            aid_raw: &s1_aid,
            sn: kani::any(),
            said_code: pick_code(),
            said_raw: &s1_said,
        };

        let s2_aid: [u8; 2] = kani::any();
        let s2_said: [u8; 2] = kani::any();
        let slot2 = CoordinateSlice {
            aid_code: pick_code(),
            aid_raw: &s2_aid,
            sn: kani::any(),
            said_code: pick_code(),
            said_raw: &s2_said,
        };

        let slots = [slot0, slot1, slot2];
        let matched = [
            seal_matches_coordinate(slot0, target) == SealMatchVerdict::Matched,
            seal_matches_coordinate(slot1, target) == SealMatchVerdict::Matched,
            seal_matches_coordinate(slot2, target) == SealMatchVerdict::Matched,
        ];

        match first_matching_anchor(slots, target) {
            Some(idx) => {
                assert!(idx < slots.len());
                assert!(matched[idx]);
                if idx > 0 {
                    assert!(!matched[0]);
                }
                if idx > 1 {
                    assert!(!matched[1]);
                }
            }
            None => {
                assert!(!matched[0] && !matched[1] && !matched[2]);
            }
        }
    }
}
