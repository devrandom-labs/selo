//! Key Event Log (KEL) stream verification, canonical event coordinates,
//! $O(1)$-rewind superseding recovery, and verified same-sn contest judgment.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use cesr::core::primitives::{Number, Siger};
use core::cmp::Ordering;
use keri::{
    AnchoredDelegation, DelegationError, DelegationEvidence, EvidenceError, KeyState,
    KeyStateSnapshot, ReceiptedEvent, ReceiptorEstablishment, Rejection, SameSnVerdict, Signed,
    StructuralError, WitnessIndex, Witnessing,
};
use keri_codec::ReceiptMessage;
use keri_events::{BasicPrefix, Identifier, KeriEvent, Seal, Toad};

use crate::VerificationPolicy;
use crate::delegation::{
    anchor_coordinate_of, build_verified_contest_chain, check_delegator_policy, find_active_anchor,
};
use crate::error::VerifyError;
use crate::event_authentication::{authenticate_conflict_candidate, verify_non_adjacent_duplicate};
use crate::event_coordinate::EventCoordinate;
use crate::governing_witnesses::{
    GoverningWitnesses, combine_wigs, receipted_from_pending, resolve_governing_witnesses,
    verify_attached_receipts, verify_event_witness_thresholds,
};
use crate::kel_stream::{ParsedKelStream, PendingEvent, parse_single_aid_stream};
use crate::receipt::collect_verified_inline_witnesses;
use crate::signature_budget::SignatureBudget;

/// Pure, heap-free sequence-number monotonicity check shared across verification and Kani proofs.
///
/// # Errors
/// Returns [`Rejection::Structural`] (`SequenceNumberOverflow`) if `prior_sn == u128::MAX`,
/// or [`Rejection::OutOfOrder`] if `next_sn != prior_sn + 1`.
pub(crate) const fn check_sequential_sn(prior_sn: u128, next_sn: u128) -> Result<u128, Rejection> {
    let Some(expected) = prior_sn.checked_add(1) else {
        return Err(Rejection::Structural(
            StructuralError::SequenceNumberOverflow,
        ));
    };
    if next_sn != expected {
        return Err(Rejection::OutOfOrder {
            expected,
            actual: next_sn,
        });
    }
    Ok(expected)
}

/// Cryptographically verified KERI event accepted into a [`VerifiedKel`].
#[derive(Clone, Debug)]
pub struct VerifiedEvent {
    coordinate: EventCoordinate,
    event: KeriEvent<'static>,
    body_bytes: Vec<u8>,
    governing_witnesses: Vec<BasicPrefix<'static>>,
    governing_toad: Toad,
    verified_witnesses: BTreeSet<WitnessIndex>,
    delegation_anchor: Option<EventCoordinate>,
    prefix_min_toad: u32,
}

impl VerifiedEvent {
    /// Canonical `(aid, sn, event_said)` coordinate of this event.
    #[must_use]
    pub const fn coordinate(&self) -> &EventCoordinate {
        &self.coordinate
    }

    /// Owned parsed KERI event.
    #[must_use]
    pub const fn event(&self) -> &KeriEvent<'static> {
        &self.event
    }

    /// Exact canonical serialized JSON bytes signed by controllers and witnesses.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// Governing witness set for this event (post-cut/add for rotations).
    #[must_use]
    pub fn governing_witnesses(&self) -> &[BasicPrefix<'static>] {
        &self.governing_witnesses
    }

    /// Governing witness threshold (TOAD) for this event.
    #[must_use]
    pub const fn governing_toad(&self) -> Toad {
        self.governing_toad
    }

    /// Borrowed [`Witnessing`] agreement governing receipts for this event.
    #[must_use]
    pub fn witnessing(&self) -> Witnessing<'_> {
        Witnessing::new(&self.governing_witnesses, self.governing_toad)
    }

    /// Borrowed [`ReceiptedEvent`] view for judging detached receipts against this event.
    #[must_use]
    pub fn receipted_event(&self) -> ReceiptedEvent<'_> {
        ReceiptedEvent {
            prefix: self.event.prefix(),
            sn: self.event.sn(),
            said: self.event.said(),
            signed_bytes: &self.body_bytes,
        }
    }

    /// Distinct verified governing witness positions (`WitnessIndex`) recorded on this event.
    #[must_use]
    pub const fn verified_witness_indices(&self) -> &BTreeSet<WitnessIndex> {
        &self.verified_witnesses
    }

    /// Count of distinct verified governing witnesses recorded on this event.
    #[must_use]
    pub fn verified_witness_count(&self) -> usize {
        self.verified_witnesses.len()
    }

    /// Coordinate of the delegator event anchoring this `dip`/`drt`, if delegated.
    #[must_use]
    pub const fn delegation_anchor(&self) -> Option<&EventCoordinate> {
        self.delegation_anchor.as_ref()
    }
}

/// Verified terminal state and canonical accepted event log of a KERI identifier.
///
/// Constructible solely through [`crate::Verifier`]. Retains $O(1)$ last-establishment
/// snapshots and validated superseded event history for verified Rule A/B/C contests.
#[derive(Clone, Debug)]
pub struct VerifiedKel {
    snapshot: KeyStateSnapshot,
    last_est_snapshot: KeyStateSnapshot,
    prior_to_last_est_snapshot: Option<KeyStateSnapshot>,
    events: Vec<VerifiedEvent>,
    superseded_events: Vec<VerifiedEvent>,
    anchor_index: BTreeMap<EventCoordinate, usize>,
    min_verified_toad: u32,
}

impl VerifiedKel {
    /// Borrow the verified latest [`KeyState`].
    #[must_use]
    pub fn state(&self) -> KeyState<'_> {
        self.snapshot.view()
    }

    /// Owned `'static` terminal key state snapshot suitable for caching or storage.
    #[must_use]
    pub const fn snapshot(&self) -> &KeyStateSnapshot {
        &self.snapshot
    }

    /// Owned `'static` key state snapshot at the latest establishment event (`icp`/`dip`/`rot`/`drt`),
    /// required by KERI BADA `DiscoveryJudge::reply` whenever trailing `ixn` events follow
    /// the last establishment event.
    #[must_use]
    pub const fn last_establishment_snapshot(&self) -> &KeyStateSnapshot {
        &self.last_est_snapshot
    }

    /// Number of surviving sequential KERI events in this verified KEL.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Surviving sequential accepted events, ordered strictly `sn = 0..event_count()`.
    #[must_use]
    pub fn events(&self) -> &[VerifiedEvent] {
        &self.events
    }

    /// Look up the surviving accepted event at sequence number `sn` in $O(1)$.
    #[must_use]
    pub fn event_at(&self, sn: u128) -> Option<&VerifiedEvent> {
        let index = usize::try_from(sn).ok()?;
        self.events.get(index)
    }

    /// Look up a validated event by exact canonical coordinate across active and
    /// validated superseded history (used for verified Rule B/C delegation contests).
    #[must_use]
    pub fn event_by_coordinate(&self, coord: &EventCoordinate) -> Option<&VerifiedEvent> {
        if let Some(active) = self.event_at(coord.sn().value())
            && active.coordinate() == coord
        {
            return Some(active);
        }
        self.superseded_events
            .iter()
            .find(|entry| entry.coordinate() == coord)
    }

    /// Return the [`ReceiptorEstablishment`] view if `sn` holds an establishment event
    /// (`icp`, `dip`, `rot`, or `drt`), or `None` if absent or an interaction (`ixn`).
    #[must_use]
    pub fn establishment_at(&self, sn: u128) -> Option<ReceiptorEstablishment<'_>> {
        let entry = self.event_at(sn)?;
        match entry.event() {
            KeriEvent::Inception(icp) => Some(ReceiptorEstablishment {
                said: icp.said(),
                keys: icp.keys(),
            }),
            KeriEvent::DelegatedInception(dip) => Some(ReceiptorEstablishment {
                said: dip.inception().said(),
                keys: dip.inception().keys(),
            }),
            KeriEvent::Rotation(rot) => Some(ReceiptorEstablishment {
                said: rot.said(),
                keys: rot.keys(),
            }),
            KeriEvent::DelegatedRotation(drt) => Some(ReceiptorEstablishment {
                said: drt.rotation().said(),
                keys: drt.rotation().keys(),
            }),
            KeriEvent::Interaction(_) => None,
        }
    }

    /// Minimum verified governing TOAD across all surviving events in this KEL.
    #[must_use]
    pub const fn min_verified_toad(&self) -> u32 {
        self.min_verified_toad
    }

    /// Refuse this log as evidence under `policy` when its weakest verified
    /// witness threshold is below the policy floor.
    ///
    /// A log is verified under the policy of the verifier that produced it,
    /// which may be laxer than the policy now consuming it.
    pub(crate) const fn require_witness_floor(
        &self,
        policy: VerificationPolicy,
    ) -> Result<(), VerifyError> {
        if self.min_verified_toad < policy.min_witness_count() {
            Err(VerifyError::InsufficientWitnessPolicy)
        } else {
            Ok(())
        }
    }

    /// Look up the first-seen active event index anchoring `coord` in $O(\log N)$.
    pub(crate) fn active_anchor_event_index(&self, coord: &EventCoordinate) -> Option<usize> {
        self.anchor_index.get(coord).copied()
    }

    /// The next coordinate this log seals for the identifier of `head` at a sequence number
    /// above it, whatever its SAID. Seals of superseded events do not count.
    pub(crate) fn sealed_after(&self, head: &EventCoordinate) -> Option<&EventCoordinate> {
        self.anchor_index
            .range(head..)
            .map(|(sealed, _index)| sealed)
            .take_while(|sealed| sealed.aid() == head.aid())
            .find(|sealed| sealed.sn().value() > head.sn().value())
    }

    /// The surviving event that first sealed `sealed`, found in $O(\log N)$.
    #[must_use]
    pub fn sealing_event(&self, sealed: &EventCoordinate) -> Option<&VerifiedEvent> {
        self.active_anchor_event_index(sealed)
            .and_then(|index| self.events.get(index))
    }

    /// The latest coordinate this log seals for the identifier of `head` at a sequence number
    /// above it, found in $O(\log N)$. Seals of superseded events do not count.
    #[must_use]
    pub fn latest_sealed_after(&self, head: &EventCoordinate) -> Option<&EventCoordinate> {
        self.latest_sealed_from(head)
            .filter(|sealed| sealed.sn().value() > head.sn().value())
    }

    /// The latest coordinate this log seals for the identifier of `head` that takes its place:
    /// one at a sequence number above it, or another event at its own. Found in $O(\log N)$.
    /// Seals of superseded events do not count.
    #[must_use]
    pub fn replacement_seal_at_or_after(&self, head: &EventCoordinate) -> Option<&EventCoordinate> {
        self.latest_sealed_from(head)
            .filter(|sealed| *sealed != head)
            .or_else(|| {
                // Another event at the sequence number of `head` may also sort before it.
                self.anchor_index
                    .range(..head)
                    .next_back()
                    .map(|(sealed, _index)| sealed)
                    .filter(|sealed| {
                        sealed.aid() == head.aid() && sealed.sn().value() == head.sn().value()
                    })
            })
    }

    /// The last coordinate sealed for the identifier of `head`, if it is not before `head`.
    fn latest_sealed_from(&self, head: &EventCoordinate) -> Option<&EventCoordinate> {
        let ceiling = EventCoordinate::from_seal(head.aid(), Number::new(u128::MAX), head.said());
        // Only seals at the largest sequence number there is can sort at or past the ceiling.
        self.anchor_index
            .range(&ceiling..)
            .take_while(|(sealed, _index)| sealed.aid() == head.aid())
            .last()
            .or_else(|| self.anchor_index.range(head..&ceiling).next_back())
            .map(|(sealed, _index)| sealed)
    }

    /// Compute the $O(1)$ rewound snapshot immediately before `target_sn` for recovery
    /// validation (`target_sn >= last_est_sn`).
    pub(crate) fn rewind_snapshot_before(&self, target_sn: u128) -> Option<KeyStateSnapshot> {
        let last_est_sn = self.snapshot.view().last_establishment().sn.value();
        if target_sn == last_est_sn {
            return self.prior_to_last_est_snapshot.clone();
        }
        let after_est = last_est_sn.checked_add(1)?;
        match target_sn.cmp(&after_est) {
            Ordering::Less => None,
            Ordering::Equal => Some(self.last_est_snapshot.clone()),
            Ordering::Greater => {
                let prior_event = self.event_at(target_sn.checked_sub(1)?)?;
                Some(self.last_est_snapshot.clone().advance(prior_event.event()))
            }
        }
    }
}

/// Verify one standalone (or delegated) KEL stream under `policy`.
pub(crate) fn verify_single_kel_stream(
    policy: VerificationPolicy,
    stream: &[u8],
    delegator: Option<&VerifiedKel>,
) -> Result<VerifiedKel, VerifyError> {
    delegator.map_or(Ok(()), |del_kel| del_kel.require_witness_floor(policy))?;
    let parsed = parse_single_aid_stream(policy, stream)?;
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    fold_parsed_stream(policy, &parsed, delegator, &mut budget)
}

/// Verify a pre-grouped single-AID stream (used by multi-AID delegation chains).
pub(crate) fn verify_parsed_single_aid(
    policy: VerificationPolicy,
    parsed: &ParsedKelStream<'_>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<VerifiedKel, VerifyError> {
    delegator.map_or(Ok(()), |del_kel| del_kel.require_witness_floor(policy))?;
    fold_parsed_stream(policy, parsed, delegator, budget)
}

/// Pass 2: validate genesis and fold all subsequent events (including $O(1)$ recovery).
fn fold_parsed_stream(
    policy: VerificationPolicy,
    parsed: &ParsedKelStream<'_>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<VerifiedKel, VerifyError> {
    let Some((first, rest)) = parsed.events.split_first() else {
        return Err(VerifyError::MissingInception);
    };
    let mut kel = verify_genesis(policy, first, parsed, delegator, budget)?;
    for pending in rest {
        apply_next_event(policy, &mut kel, pending, parsed, delegator, budget)?;
    }
    Ok(kel)
}

struct ResolvedGenesis<'a> {
    governing: GoverningWitnesses,
    anchor: Option<&'a VerifiedEvent>,
}

fn resolve_genesis_governing_and_anchor<'a>(
    event: &KeriEvent<'_>,
    delegator: Option<&'a VerifiedKel>,
) -> Result<ResolvedGenesis<'a>, VerifyError> {
    match (event, delegator) {
        (KeriEvent::Inception(icp), None) => Ok(ResolvedGenesis {
            governing: GoverningWitnesses {
                witnesses: icp
                    .witnesses()
                    .iter()
                    .map(|w| w.clone().into_static())
                    .collect(),
                toad: icp.witness_threshold(),
            },
            anchor: None,
        }),
        (KeriEvent::Inception(_), Some(_)) => Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::NotDelegatedInception,
        ))),
        (KeriEvent::DelegatedInception(_), None) => Err(VerifyError::Rejected(
            Rejection::Delegation(DelegationError::EvidenceRequired),
        )),
        (KeriEvent::DelegatedInception(dip), Some(del_kel)) => {
            check_delegator_policy(del_kel, dip.delegator())?;
            if !matches!(dip.inception().prefix(), Identifier::SelfAddressing(_)) {
                return Err(VerifyError::Rejected(Rejection::Structural(
                    StructuralError::DelegatedPrefixNotDigestive,
                )));
            }
            let anchor = find_active_anchor(del_kel, event)?;
            Ok(ResolvedGenesis {
                governing: GoverningWitnesses {
                    witnesses: dip
                        .inception()
                        .witnesses()
                        .iter()
                        .map(|w| w.clone().into_static())
                        .collect(),
                    toad: dip.inception().witness_threshold(),
                },
                anchor: Some(anchor),
            })
        }
        _ => Err(VerifyError::MissingInception),
    }
}

fn verify_genesis<'a>(
    policy: VerificationPolicy,
    genesis: &PendingEvent<'a>,
    parsed: &'a ParsedKelStream<'a>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<VerifiedKel, VerifyError> {
    let ResolvedGenesis {
        governing,
        anchor: resolved_anchor,
    } = resolve_genesis_governing_and_anchor(&genesis.event, delegator)?;

    let receipted = receipted_from_pending(genesis);
    let witnessing = Witnessing::new(&governing.witnesses, governing.toad);
    let mut verified_witnesses = BTreeSet::new();
    let detached_wigs = verify_attached_receipts(
        &receipted,
        &witnessing,
        parsed.receipts.get(&genesis.coordinate),
        &mut verified_witnesses,
        budget,
    )?;

    let combined_wigs = combine_wigs(&genesis.wigs, &detached_wigs);
    budget.consume(genesis.sigs.len())?;
    budget.consume(combined_wigs.len())?;
    let signed = Signed::from_host_asserted_parts(
        &genesis.event,
        &genesis.body_bytes,
        genesis.sigs.clone(),
        combined_wigs,
    );

    let snapshot = match (delegator, resolved_anchor) {
        (None, _) => {
            let state = KeyState::incept(&signed).map_err(VerifyError::Rejected)?;
            KeyStateSnapshot::from(&state)
        }
        (Some(del_kel), Some(anchor)) => {
            let del_state = del_kel.state();
            let evidence = DelegationEvidence::Anchored(AnchoredDelegation {
                delegator: &del_state,
                delegating_event: anchor.event(),
            });
            let state =
                KeyState::incept_delegated(&signed, &evidence).map_err(VerifyError::Rejected)?;
            KeyStateSnapshot::from(&state)
        }
        (Some(_), None) => {
            return Err(VerifyError::Rejected(Rejection::Delegation(
                DelegationError::SealNotFound,
            )));
        }
    };
    if governing.toad != snapshot.view().witness_threshold() {
        return Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::NotInception,
        )));
    }

    collect_verified_inline_witnesses(
        &witnessing,
        &genesis.body_bytes,
        &genesis.wigs,
        &mut verified_witnesses,
        budget,
    )?;
    verify_event_witness_thresholds(verified_witnesses.len(), governing.toad.value(), policy)?;

    let anchor_coord = resolved_anchor.map(anchor_coordinate_of);
    let mut anchor_index = BTreeMap::new();
    index_event_anchors(&mut anchor_index, &genesis.event, 0);

    let toad_value = governing.toad.value();
    let verified_event = VerifiedEvent {
        coordinate: genesis.coordinate.clone(),
        event: genesis.event.clone(),
        body_bytes: genesis.body_bytes.clone(),
        governing_witnesses: governing.witnesses,
        governing_toad: governing.toad,
        verified_witnesses,
        delegation_anchor: anchor_coord,
        prefix_min_toad: toad_value,
    };

    Ok(VerifiedKel {
        last_est_snapshot: snapshot.clone(),
        snapshot,
        prior_to_last_est_snapshot: None,
        events: alloc::vec![verified_event],
        superseded_events: Vec::new(),
        anchor_index,
        min_verified_toad: toad_value,
    })
}

fn apply_next_event<'a>(
    policy: VerificationPolicy,
    kel: &mut VerifiedKel,
    pending: &PendingEvent<'a>,
    parsed: &'a ParsedKelStream<'a>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    let cur_sn = kel.snapshot.view().sn().value();
    let next_sn = pending.coordinate.sn().value();

    match check_sequential_sn(cur_sn, next_sn) {
        Ok(_) => apply_sequential_event(policy, kel, pending, parsed, delegator, budget),
        Err(_) if next_sn <= cur_sn => {
            apply_contested_event(policy, kel, pending, parsed, delegator, budget)
        }
        Err(rejection) => {
            if !kel.snapshot.view().is_transferable() {
                return Err(VerifyError::Rejected(Rejection::NonTransferableState));
            }
            Err(VerifyError::Rejected(rejection))
        }
    }
}

fn apply_sequential_event<'a>(
    policy: VerificationPolicy,
    kel: &mut VerifiedKel,
    pending: &PendingEvent<'a>,
    parsed: &'a ParsedKelStream<'a>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    let prior_snapshot = kel.snapshot.clone();
    let verified = validate_event_onto_snapshot(
        policy,
        &prior_snapshot,
        pending,
        parsed.receipts.get(&pending.coordinate),
        delegator,
        budget,
    )?;
    let event_category = classify_event(&pending.event);
    let prefix_min = kel
        .min_verified_toad
        .min(verified.event.governing_toad.value());
    let mut verified_event = verified.event;
    verified_event.prefix_min_toad = prefix_min;

    if event_category == EventCategory::Establishment {
        kel.prior_to_last_est_snapshot = Some(prior_snapshot);
        kel.last_est_snapshot = verified.next_snapshot.clone();
    }
    let next_index = kel.events.len();
    index_event_anchors(&mut kel.anchor_index, verified_event.event(), next_index);
    kel.snapshot = verified.next_snapshot;
    kel.min_verified_toad = prefix_min;
    kel.events.push(verified_event);
    Ok(())
}

fn apply_contested_event<'a>(
    policy: VerificationPolicy,
    kel: &mut VerifiedKel,
    pending: &PendingEvent<'a>,
    parsed: &'a ParsedKelStream<'a>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    let target_sn = pending.coordinate.sn().value();
    let recorded = kel.event_at(target_sn).ok_or_else(|| {
        VerifyError::ContestEvidence(EvidenceError::IncomingNotStale {
            incoming_sn: target_sn,
            state_sn: kel.snapshot.view().sn().value(),
        })
    })?;

    if pending.coordinate == *recorded.coordinate() {
        return verify_non_adjacent_duplicate(pending, recorded, kel, budget);
    }

    let delegator_slice: Vec<&VerifiedKel> = delegator.into_iter().collect();
    let last_est_sn = kel.snapshot.view().last_establishment().sn.value();
    let contests = if matches!(pending.event, KeriEvent::DelegatedRotation(_))
        && matches!(recorded.event(), KeriEvent::DelegatedRotation(_))
        && target_sn >= last_est_sn
    {
        build_verified_contest_chain(
            recorded,
            &pending.event,
            kel.snapshot.view().delegator(),
            &delegator_slice,
        )?
    } else {
        Vec::new()
    };

    let verdict = kel
        .snapshot
        .view()
        .judge_same_sn(&pending.event, recorded.event(), &contests)
        .map_err(VerifyError::ContestEvidence)?;

    match verdict {
        SameSnVerdict::Duplicate => verify_non_adjacent_duplicate(pending, recorded, kel, budget),
        SameSnVerdict::Supersedes => apply_superseding_recovery(
            policy,
            kel,
            pending,
            parsed.receipts.get(&pending.coordinate),
            delegator,
            budget,
        ),
        SameSnVerdict::Duplicitous {
            recorded: recorded_said,
        } => {
            let recorded_owned = recorded_said.clone().into_static();
            authenticate_conflict_candidate(kel, pending, budget)?;
            if matches!(pending.event, KeriEvent::Interaction(_))
                && matches!(
                    recorded.event(),
                    KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_)
                )
            {
                return Err(VerifyError::AlreadySupersededEvent {
                    sn: target_sn,
                    recorded_said: recorded_owned,
                });
            }
            Err(VerifyError::DuplicitousEvent {
                sn: target_sn,
                recorded_said: recorded_owned,
            })
        }
        SameSnVerdict::Yields => {
            authenticate_conflict_candidate(kel, pending, budget)?;
            Err(VerifyError::InferiorRecovery { sn: target_sn })
        }
        SameSnVerdict::Undecided => {
            authenticate_conflict_candidate(kel, pending, budget)?;
            Err(VerifyError::UndecidedRecovery { sn: target_sn })
        }
    }
}

fn apply_superseding_recovery<'a>(
    policy: VerificationPolicy,
    kel: &mut VerifiedKel,
    pending: &PendingEvent<'a>,
    detached: Option<&'a Vec<ReceiptMessage<'a>>>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    let target_sn = pending.coordinate.sn().value();
    let rewound_snapshot = kel.rewind_snapshot_before(target_sn).ok_or_else(|| {
        VerifyError::ContestEvidence(EvidenceError::IncomingNotStale {
            incoming_sn: target_sn,
            state_sn: kel.snapshot.view().sn().value(),
        })
    })?;

    let validated = validate_event_onto_snapshot(
        policy,
        &rewound_snapshot,
        pending,
        detached,
        delegator,
        budget,
    )?;

    let Ok(truncate_at) = usize::try_from(target_sn) else {
        return Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::SequenceNumberOverflow,
        )));
    };
    let prior_min = truncate_at
        .checked_sub(1)
        .and_then(|prior| kel.events.get(prior))
        .map_or(u32::MAX, |ev| ev.prefix_min_toad);
    let new_min = prior_min.min(validated.event.governing_toad.value());
    let mut recovered_event = validated.event;
    recovered_event.prefix_min_toad = new_min;

    kel.superseded_events
        .extend(kel.events.drain(truncate_at..));
    kel.anchor_index.retain(|_, idx| *idx < truncate_at);
    index_event_anchors(&mut kel.anchor_index, recovered_event.event(), truncate_at);
    kel.events.push(recovered_event);
    kel.prior_to_last_est_snapshot = Some(rewound_snapshot);
    kel.last_est_snapshot = validated.next_snapshot.clone();
    kel.snapshot = validated.next_snapshot;
    kel.min_verified_toad = new_min;
    Ok(())
}

/// Output of validating one non-genesis event onto a prior snapshot.
pub(crate) struct ValidatedTransition {
    next_snapshot: KeyStateSnapshot,
    event: VerifiedEvent,
}

pub(crate) fn validate_event_onto_snapshot<'a>(
    policy: VerificationPolicy,
    prior_snapshot: &KeyStateSnapshot,
    pending: &PendingEvent<'a>,
    detached: Option<&'a Vec<ReceiptMessage<'a>>>,
    delegator: Option<&VerifiedKel>,
    budget: &mut SignatureBudget,
) -> Result<ValidatedTransition, VerifyError> {
    let prior_state = prior_snapshot.view();
    if !prior_state.is_transferable() {
        return Err(VerifyError::Rejected(Rejection::NonTransferableState));
    }
    let resolved_anchor = check_delegated_step_policy(&pending.event, &prior_state, delegator)?;
    let governing = resolve_governing_witnesses(&prior_state, &pending.event)?;
    let receipted = receipted_from_pending(pending);
    let witnessing = Witnessing::new(&governing.witnesses, governing.toad);

    let mut verified_witnesses = BTreeSet::new();
    let detached_wigs = verify_attached_receipts(
        &receipted,
        &witnessing,
        detached,
        &mut verified_witnesses,
        budget,
    )?;
    let combined_wigs = combine_wigs(&pending.wigs, &detached_wigs);
    budget.consume(pending.sigs.len())?;
    budget.consume(combined_wigs.len())?;

    let next_snapshot = ingest_with_optional_delegator(
        prior_snapshot,
        pending,
        combined_wigs,
        delegator,
        resolved_anchor,
    )?;
    if governing.witnesses.as_slice() != next_snapshot.view().witnesses()
        || governing.toad != next_snapshot.view().witness_threshold()
    {
        return Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::NotInception,
        )));
    }
    collect_verified_inline_witnesses(
        &witnessing,
        &pending.body_bytes,
        &pending.wigs,
        &mut verified_witnesses,
        budget,
    )?;
    verify_event_witness_thresholds(verified_witnesses.len(), governing.toad.value(), policy)?;

    let toad_value = governing.toad.value();
    Ok(ValidatedTransition {
        next_snapshot,
        event: VerifiedEvent {
            coordinate: pending.coordinate.clone(),
            event: pending.event.clone(),
            body_bytes: pending.body_bytes.clone(),
            governing_witnesses: governing.witnesses,
            governing_toad: governing.toad,
            verified_witnesses,
            delegation_anchor: resolved_anchor.map(anchor_coordinate_of),
            prefix_min_toad: toad_value,
        },
    })
}

fn check_delegated_step_policy<'a>(
    event: &KeriEvent<'_>,
    prior_state: &KeyState<'_>,
    delegator: Option<&'a VerifiedKel>,
) -> Result<Option<&'a VerifiedEvent>, VerifyError> {
    if matches!(event, KeriEvent::Rotation(_)) && prior_state.delegator().is_some() {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::PlainRotationOnDelegatedState,
        )));
    }
    let KeriEvent::DelegatedRotation(_) = event else {
        return Ok(None);
    };
    let Some(expected_delegator) = prior_state.delegator() else {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::DelegatorUnknown,
        )));
    };
    let Some(del_kel) = delegator else {
        return Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::EvidenceRequired,
        )));
    };
    check_delegator_policy(del_kel, expected_delegator)?;
    let anchor = find_active_anchor(del_kel, event)?;
    Ok(Some(anchor))
}

fn ingest_with_optional_delegator(
    prior_snapshot: &KeyStateSnapshot,
    pending: &PendingEvent<'_>,
    combined_wigs: Vec<Siger<'_>>,
    delegator: Option<&VerifiedKel>,
    resolved_anchor: Option<&VerifiedEvent>,
) -> Result<KeyStateSnapshot, VerifyError> {
    let signed = Signed::from_host_asserted_parts(
        &pending.event,
        &pending.body_bytes,
        pending.sigs.clone(),
        combined_wigs,
    );
    if matches!(pending.event, KeriEvent::DelegatedRotation(_)) {
        let Some(del_kel) = delegator else {
            return Err(VerifyError::Rejected(Rejection::Delegation(
                DelegationError::EvidenceRequired,
            )));
        };
        let Some(anchor) = resolved_anchor else {
            return Err(VerifyError::Rejected(Rejection::Delegation(
                DelegationError::SealNotFound,
            )));
        };
        let del_state = del_kel.state();
        let evidence = DelegationEvidence::Anchored(AnchoredDelegation {
            delegator: &del_state,
            delegating_event: anchor.event(),
        });
        let next = prior_snapshot
            .view()
            .ingest_delegated(&signed, &evidence)
            .map_err(VerifyError::Rejected)?;
        return Ok(KeyStateSnapshot::from(&next));
    }
    let next = prior_snapshot
        .view()
        .ingest(&signed)
        .map_err(VerifyError::Rejected)?;
    Ok(KeyStateSnapshot::from(&next))
}

/// Structural category of a KERI event inside a KEL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EventCategory {
    Establishment,
    Interaction,
}

pub(crate) const fn classify_event(event: &KeriEvent<'_>) -> EventCategory {
    match event {
        KeriEvent::Inception(_)
        | KeriEvent::DelegatedInception(_)
        | KeriEvent::Rotation(_)
        | KeriEvent::DelegatedRotation(_) => EventCategory::Establishment,
        KeriEvent::Interaction(_) => EventCategory::Interaction,
    }
}

fn index_event_anchors(
    anchor_index: &mut BTreeMap<EventCoordinate, usize>,
    event: &KeriEvent<'_>,
    event_index: usize,
) {
    for seal in event.anchors() {
        if let Seal::Event { i, s, d } = seal {
            let coord = EventCoordinate::from_seal(i, *s, d);
            anchor_index.entry(coord).or_insert(event_index);
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use keri::{Rejection, StructuralError};

    use super::check_sequential_sn;

    #[kani::proof]
    fn proof_check_sequential_sn_monotonicity_and_overflow() {
        let prior_sn: u128 = kani::any();
        let next_sn: u128 = kani::any();

        match check_sequential_sn(prior_sn, next_sn) {
            Ok(accepted) => {
                assert!(prior_sn < u128::MAX);
                assert_eq!(accepted, prior_sn + 1);
                assert_eq!(accepted, next_sn);
                assert!(accepted > prior_sn);
            }
            Err(Rejection::Structural(StructuralError::SequenceNumberOverflow)) => {
                assert_eq!(prior_sn, u128::MAX);
            }
            Err(Rejection::OutOfOrder { expected, actual }) => {
                assert!(prior_sn < u128::MAX);
                assert_eq!(expected, prior_sn + 1);
                assert_eq!(actual, next_sn);
                assert_ne!(next_sn, prior_sn + 1);
            }
            Err(_) => {
                let unexpected_variant = false;
                assert!(unexpected_variant);
            }
        }

        if let Some(expected) = prior_sn.checked_add(1)
            && next_sn == expected
        {
            assert!(matches!(check_sequential_sn(prior_sn, next_sn), Ok(v) if v == expected));
        }
    }
}
