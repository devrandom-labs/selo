//! Longest `toad`-satisfied prefix verification, receipt pooling, authenticated pending-tail
//! detection (`R2-M2`, `R3-H1`, `R3-H2`), and KERI superseding-recovery history reconciliation
//! (`R4-H1`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use cesr::crypto::verify as verify_signature;
use keri::{KeyStateSnapshot, WitnessIndex, Witnessing};
use keri_codec::{EventMessage, ParsedCesrFrame, ReceiptMessage};
use keri_events::{BasicPrefix, KeriEvent, Toad};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{DEFAULT_MAX_STREAM_FRAMES, VerificationPolicy, VerifiedKel, Verifier};

use super::gatherer::GatheredSubjectCandidates;
use super::{
    KelHistoryDecision, KelResolutionError, PersistedKelHistory, ResolvedWitnessKel,
    WitnessTailStatus,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum GenesisKind {
    Root,
    Delegated(ControllerAid),
    Indeterminate,
}

/// Inspect valid genesis (`icp`/`dip`) frames across witness candidates matching `subject`.
pub(super) fn inspect_genesis_kind(
    subject: &ControllerAid,
    kel_candidates: &[Vec<CesrFrame>],
) -> GenesisKind {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let mut delegator_votes: BTreeMap<ControllerAid, usize> = BTreeMap::new();
    let mut root_votes = 0_usize;

    for candidate in kel_candidates {
        let Some(first) = candidate.first() else {
            continue;
        };
        let Ok(parsed) = verifier.parse_event_frame(first.shared().clone()) else {
            continue;
        };
        if parsed.event().prefix() != subject.as_identifier() || parsed.event().sn().value() != 0 {
            continue;
        }
        match parsed.event() {
            KeriEvent::DelegatedInception(dip) => {
                if let Ok(aid) = ControllerAid::new(dip.delegator().clone().into_static()) {
                    let count = delegator_votes.entry(aid).or_insert(0);
                    if let Some(next) = count.checked_add(1) {
                        *count = next;
                    }
                }
            }
            KeriEvent::Inception(_) => {
                if let Some(next) = root_votes.checked_add(1) {
                    root_votes = next;
                }
            }
            KeriEvent::Rotation(_)
            | KeriEvent::DelegatedRotation(_)
            | KeriEvent::Interaction(_) => {}
        }
    }

    let best_delegator = delegator_votes.into_iter().max_by_key(|(_, votes)| *votes);
    match best_delegator {
        Some((aid, votes)) if votes >= root_votes => GenesisKind::Delegated(aid),
        _ if root_votes > 0 => GenesisKind::Root,
        _ => GenesisKind::Indeterminate,
    }
}

fn fold_key_state(
    prior: Option<KeyStateSnapshot>,
    event: &KeriEvent<'_>,
) -> Option<KeyStateSnapshot> {
    match (prior, event) {
        (None, KeriEvent::Inception(icp)) => Some(KeyStateSnapshot::genesis(icp)),
        (None, KeriEvent::DelegatedInception(dip)) => {
            Some(KeyStateSnapshot::genesis(dip.inception()).advance(event))
        }
        (
            None,
            KeriEvent::Rotation(_) | KeriEvent::DelegatedRotation(_) | KeriEvent::Interaction(_),
        ) => None,
        (Some(prev), successor) => Some(prev.advance(successor)),
    }
}

fn verified_single_governing_index(
    subject: &ControllerAid,
    sn: SequenceNo,
    event_said: &EventSaid,
    event_body: &[u8],
    governing: &[BasicPrefix<'static>],
    receipt: &CesrFrame,
    policy: VerificationPolicy,
) -> Option<u32> {
    let (message, rest) =
        ReceiptMessage::parse_with_genus(receipt.as_bytes(), policy.frame_limits(), policy.genus())
            .ok()?;
    if !rest.is_empty()
        || !message.trans_receipts().is_empty()
        || message.wigs().len().checked_add(message.couples().len()) != Some(1)
    {
        return None;
    }
    let rct = message.receipt();
    if rct.prefix() != subject.as_identifier()
        || rct.sn().value() != sn.value()
        || rct.said() != event_said.as_said()
    {
        return None;
    }
    let witnessing = Witnessing::new(governing, Toad::from_wire(0));
    if let [wig] = message.wigs() {
        return witnessing
            .receipt(event_body, wig)
            .ok()
            .map(WitnessIndex::value);
    }
    if let [couple] = message.couples() {
        verify_signature(
            couple.receiptor().as_matter(),
            event_body,
            couple.signature(),
        )
        .ok()?;
        return witnessing
            .witness_index(couple.receiptor())
            .map(WitnessIndex::value);
    }
    None
}

fn index_pooled_receipts(
    subject: &ControllerAid,
    pooled_receipts: &[CesrFrame],
    policy: VerificationPolicy,
) -> BTreeMap<(u128, EventSaid), Vec<CesrFrame>> {
    let mut indexed: BTreeMap<(u128, EventSaid), Vec<CesrFrame>> = BTreeMap::new();
    for receipt in pooled_receipts {
        let Ok((message, rest)) = ReceiptMessage::parse_with_genus(
            receipt.as_bytes(),
            policy.frame_limits(),
            policy.genus(),
        ) else {
            continue;
        };
        if !rest.is_empty() || message.receipt().prefix() != subject.as_identifier() {
            continue;
        }
        let key = (
            message.receipt().sn().value(),
            EventSaid::new(message.receipt().said().clone().into_static()),
        );
        indexed.entry(key).or_default().push(receipt.clone());
    }
    indexed
}

struct VerifiedEventReceipts {
    distinct_count: usize,
    detached_frames: Vec<CesrFrame>,
}

fn collect_event_receipts(
    subject: &ControllerAid,
    raw_frame: &[u8],
    parsed: &ParsedCesrFrame,
    governing: &[BasicPrefix<'static>],
    indexed_receipts: &BTreeMap<(u128, EventSaid), Vec<CesrFrame>>,
    policy: VerificationPolicy,
) -> VerifiedEventReceipts {
    let sn = SequenceNo::new(parsed.event().sn().value());
    let event_said = EventSaid::new(parsed.event().said().clone().into_static());
    let witnessing = Witnessing::new(governing, Toad::from_wire(0));
    let mut seen_witnesses = BTreeSet::new();
    if let Ok((event_msg, rest)) =
        EventMessage::parse_with_genus(raw_frame, policy.frame_limits(), policy.genus())
        && rest.is_empty()
    {
        for wig in event_msg.wigs() {
            if let Ok(index) = witnessing.receipt(parsed.body(), wig) {
                seen_witnesses.insert(index.value());
            }
        }
    }
    let mut detached_frames = Vec::new();
    if let Some(candidates) = indexed_receipts.get(&(sn.value(), event_said.clone())) {
        for receipt in candidates {
            let Some(index) = verified_single_governing_index(
                subject,
                sn,
                &event_said,
                parsed.body(),
                governing,
                receipt,
                policy,
            ) else {
                continue;
            };
            if seen_witnesses.insert(index) {
                detached_frames.push(receipt.clone());
            }
        }
    }
    VerifiedEventReceipts {
        distinct_count: seen_witnesses.len(),
        detached_frames,
    }
}

struct ReceiptedCandidate {
    frames: Vec<CesrFrame>,
    event_frames: Vec<CesrFrame>,
    pooled_receipts: Vec<CesrFrame>,
    raw_stream: Vec<u8>,
    tail_status: WitnessTailStatus,
}

/// Assemble the longest contiguous prefix `0..=m` whose events each satisfy their governing
/// `toad` (using inline wigs plus re-verified pooled/seeded receipts). If event `m + 1` is
/// under `toad`, authenticates its controller signatures against `state_m` so ONLY genuine
/// controller-signed pending tails set [`WitnessTailStatus::PendingTail`] (never faulty junk).
fn interleave_verified_prefix(
    subject: &ControllerAid,
    kel_frames: &[CesrFrame],
    indexed_receipts: &BTreeMap<(u128, EventSaid), Vec<CesrFrame>>,
    policy: VerificationPolicy,
) -> Option<ReceiptedCandidate> {
    let parser = Verifier::new(policy);
    let mut state: Option<KeyStateSnapshot> = None;
    let mut combined_frames = Vec::with_capacity(kel_frames.len());
    let mut event_frames = Vec::with_capacity(kel_frames.len());
    let mut pooled_receipts = Vec::new();
    let mut raw_stream = Vec::new();
    let mut tail_status = WitnessTailStatus::Clean;

    for frame in kel_frames {
        let Ok(parsed) = parser.parse_event_frame(frame.shared().clone()) else {
            break;
        };
        let Some(next_state) = fold_key_state(state.clone(), parsed.event()) else {
            break;
        };
        let governing: Vec<BasicPrefix<'static>> = next_state
            .view()
            .witnesses()
            .iter()
            .map(|member| member.clone().into_static())
            .collect();
        let required_toad =
            usize::try_from(next_state.view().witness_threshold().value()).unwrap_or(usize::MAX);
        let collected = collect_event_receipts(
            subject,
            frame.as_bytes(),
            &parsed,
            &governing,
            indexed_receipts,
            policy,
        );

        if collected.distinct_count < required_toad {
            if let Some(prior_state) = &state
                && parser
                    .verify_against_prior_key_state(prior_state, &parsed)
                    .is_ok()
            {
                tail_status = WitnessTailStatus::PendingTail {
                    highest_seen_sn: SequenceNo::new(parsed.event().sn().value()),
                };
            }
            break;
        }

        combined_frames.push(frame.clone());
        event_frames.push(frame.clone());
        raw_stream.extend_from_slice(frame.as_bytes());
        for receipt in collected.detached_frames {
            combined_frames.push(receipt.clone());
            pooled_receipts.push(receipt.clone());
            raw_stream.extend_from_slice(receipt.as_bytes());
        }
        state = Some(next_state);
    }

    if event_frames.is_empty() {
        return None;
    }
    Some(ReceiptedCandidate {
        frames: combined_frames,
        event_frames,
        pooled_receipts,
        raw_stream,
        tail_status,
    })
}

struct VerifiedCandidate {
    frames: Vec<CesrFrame>,
    event_frames: Vec<CesrFrame>,
    pooled_receipts: Vec<CesrFrame>,
    verified: VerifiedKel,
    tail_status: WitnessTailStatus,
}

fn verify_candidate_stream(
    subject: &ControllerAid,
    receipted: ReceiptedCandidate,
    delegator_kel: Option<&VerifiedKel>,
    base_policy: VerificationPolicy,
) -> Option<VerifiedCandidate> {
    let policy =
        base_policy.max_stream_frames(DEFAULT_MAX_STREAM_FRAMES.max(receipted.frames.len()));
    let kel_verifier = Verifier::new(policy);
    let verified = match delegator_kel {
        Some(root) => kel_verifier
            .verify_delegated_kel_stream(&receipted.raw_stream, root)
            .ok()?,
        None => kel_verifier.verify_kel_stream(&receipted.raw_stream).ok()?,
    };
    let prefix = ControllerAid::new(verified.state().prefix().clone().into_static()).ok()?;
    if prefix != *subject {
        return None;
    }
    Some(VerifiedCandidate {
        frames: receipted.frames,
        event_frames: receipted.event_frames,
        pooled_receipts: receipted.pooled_receipts,
        verified,
        tail_status: receipted.tail_status,
    })
}

fn candidates_compatible(left: &VerifiedCandidate, right: &VerifiedCandidate) -> bool {
    let shared = left
        .verified
        .events()
        .len()
        .min(right.verified.events().len());
    for pos in 0..shared {
        if left.verified.events()[pos].coordinate().said()
            != right.verified.events()[pos].coordinate().said()
        {
            return false;
        }
    }
    true
}

/// Prove via `selo-verify` whether `challenger` legally supersedes `incumbent` under KERI
/// superseding recovery rules (e.g., when a quorum of witnesses has adopted a recovery
/// rotation while a lagging witness still serves the superseded interactions).
fn candidate_legally_supersedes(
    incumbent: &VerifiedCandidate,
    challenger: &VerifiedCandidate,
    delegator_kel: Option<&VerifiedKel>,
) -> bool {
    let inc_saids: Vec<EventSaid> = incumbent
        .verified
        .events()
        .iter()
        .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
        .collect();
    let chal_saids: Vec<EventSaid> = challenger
        .verified
        .events()
        .iter()
        .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
        .collect();
    let Some(diverge_pos) = inc_saids
        .iter()
        .zip(chal_saids.iter())
        .enumerate()
        .find_map(|(pos, (left, right))| (left != right).then_some(pos))
    else {
        return false;
    };
    let persisted = PersistedKelHistory {
        frames: incumbent.frames.clone(),
        event_saids: inc_saids,
    };
    let Some(tip) = challenger.verified.events().last() else {
        return false;
    };
    let resolved = ResolvedWitnessKel {
        frames: challenger.frames.clone(),
        event_frames: challenger.event_frames.clone(),
        pooled_receipts: challenger.pooled_receipts.clone(),
        delegator_chain_frames: Vec::new(),
        verified: challenger.verified.clone(),
        tip_said: EventSaid::new(tip.coordinate().said().clone()),
        tail_status: challenger.tail_status,
        ancestor_tail_status: WitnessTailStatus::Clean,
    };
    verify_superseding_recovery(&persisted, &resolved, diverge_pos, delegator_kel)
        == KelHistoryDecision::AcceptSupersedingRecovery
}

/// Partition verified witness candidates into prefix-compatible branches.
///
/// - If all candidates agree on one branch, returns that branch.
/// - If multiple branches exist, checks whether a unique branch legally supersedes every
///   other branch via KERI superseding recovery. If that winning branch has `>= min_quorum`
///   witnesses, returns it; if it legally supersedes all others but has `< min_quorum`
///   witnesses so far, returns [`KelResolutionError::BackendUnavailable`] so the resumable
///   gatherer can wait for remaining witnesses rather than falsely reporting [`KelResolutionError::Conflict`].
/// - Any irreconcilable divergence returns [`KelResolutionError::Conflict`].
fn select_winning_branch(
    verified_candidates: Vec<VerifiedCandidate>,
    delegator_kel: Option<&VerifiedKel>,
    min_quorum: NonZeroUsize,
) -> Result<Vec<VerifiedCandidate>, KelResolutionError> {
    let mut branches: Vec<Vec<VerifiedCandidate>> = Vec::new();
    for candidate in verified_candidates {
        if let Some(branch) = branches.iter_mut().find(|group| {
            group
                .iter()
                .all(|member| candidates_compatible(member, &candidate))
        }) {
            branch.push(candidate);
        } else {
            branches.push(vec![candidate]);
        }
    }

    if branches.len() <= 1 {
        return branches
            .into_iter()
            .next()
            .ok_or(KelResolutionError::BackendUnavailable);
    }

    let representatives: Vec<&VerifiedCandidate> = branches
        .iter()
        .filter_map(|branch| {
            branch
                .iter()
                .max_by_key(|candidate| candidate.verified.events().len())
        })
        .collect();
    if representatives.len() != branches.len() {
        return Err(KelResolutionError::Conflict);
    }

    let winner_idx = (0..branches.len()).find(|&idx| {
        representatives
            .iter()
            .enumerate()
            .all(|(other_idx, other)| {
                other_idx == idx
                    || candidate_legally_supersedes(other, representatives[idx], delegator_kel)
            })
    });

    let Some(winner_idx) = winner_idx else {
        return Err(KelResolutionError::Conflict);
    };
    let winning_branch = branches.swap_remove(winner_idx);
    if winning_branch.len() < min_quorum.get() {
        return Err(KelResolutionError::BackendUnavailable);
    }
    Ok(winning_branch)
}

fn combine_tail_status(verified_candidates: &[VerifiedCandidate]) -> WitnessTailStatus {
    let mut pending_sn: Option<SequenceNo> = None;
    for candidate in verified_candidates {
        if let WitnessTailStatus::PendingTail { highest_seen_sn } = candidate.tail_status {
            pending_sn = Some(match pending_sn {
                Some(existing) if existing >= highest_seen_sn => existing,
                _ => highest_seen_sn,
            });
        }
    }
    match pending_sn {
        Some(highest_seen_sn) => WitnessTailStatus::PendingTail { highest_seen_sn },
        None => WitnessTailStatus::Clean,
    }
}

pub(super) fn select_quorum_verified_kel(
    gathered: &GatheredSubjectCandidates,
    delegator_kel: Option<&VerifiedKel>,
    min_quorum: NonZeroUsize,
) -> Result<ResolvedWitnessKel, KelResolutionError> {
    let base_policy = VerificationPolicy::standard();
    let indexed_receipts =
        index_pooled_receipts(&gathered.subject, &gathered.pooled_receipts, base_policy);

    let mut verified_candidates = Vec::new();
    for kel_frames in &gathered.kel_candidates {
        let Some(receipted) = interleave_verified_prefix(
            &gathered.subject,
            kel_frames,
            &indexed_receipts,
            base_policy,
        ) else {
            continue;
        };
        if let Some(candidate) =
            verify_candidate_stream(&gathered.subject, receipted, delegator_kel, base_policy)
        {
            verified_candidates.push(candidate);
        }
    }

    if verified_candidates.len() < min_quorum.get() {
        return Err(
            if verified_candidates.is_empty() && gathered.unknown_count >= min_quorum.get() {
                KelResolutionError::NotFound
            } else {
                KelResolutionError::BackendUnavailable
            },
        );
    }

    let winning_branch = select_winning_branch(verified_candidates, delegator_kel, min_quorum)?;
    let tail_status = combine_tail_status(&winning_branch);
    let best = winning_branch
        .into_iter()
        .max_by_key(|candidate| candidate.verified.events().len())
        .ok_or(KelResolutionError::NotFound)?;
    let tip = best
        .verified
        .events()
        .last()
        .ok_or(KelResolutionError::NotFound)?;
    let tip_said = EventSaid::new(tip.coordinate().said().clone());
    Ok(ResolvedWitnessKel {
        frames: best.frames,
        event_frames: best.event_frames,
        pooled_receipts: best.pooled_receipts,
        delegator_chain_frames: Vec::new(),
        verified: best.verified,
        tip_said,
        tail_status,
        ancestor_tail_status: WitnessTailStatus::Clean,
    })
}

/// Compare a newly quorum-resolved KEL against previously persisted verified history (`R4-H1`).
///
/// - Extends or equals persisted history -> [`KelHistoryDecision::Accept`]
/// - Strict prefix of persisted history -> [`KelHistoryDecision::KeepPersisted`]
/// - Diverges AND proves a valid, fully receipted KERI superseding recovery when replayed
///   after the persisted history through `selo-verify` ->
///   [`KelHistoryDecision::AcceptSupersedingRecovery`]
/// - Any other divergence -> [`KelHistoryDecision::Conflict`]
#[must_use]
pub fn reconcile_kel_history(
    persisted: Option<&PersistedKelHistory>,
    resolved: &ResolvedWitnessKel,
    delegator_kel: Option<&VerifiedKel>,
) -> KelHistoryDecision {
    let Some(existing) = persisted else {
        return KelHistoryDecision::Accept;
    };
    let resolved_saids: Vec<EventSaid> = resolved
        .verified
        .events()
        .iter()
        .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
        .collect();

    let first_diff = existing
        .event_saids
        .iter()
        .zip(resolved_saids.iter())
        .enumerate()
        .find_map(|(pos, (left, right))| (left != right).then_some(pos));

    match first_diff {
        None if resolved_saids.len() >= existing.event_saids.len() => KelHistoryDecision::Accept,
        None => KelHistoryDecision::KeepPersisted {
            tail_status: resolved.tail_status,
        },
        Some(diverge_pos) => {
            verify_superseding_recovery(existing, resolved, diverge_pos, delegator_kel)
        }
    }
}

fn verify_superseding_recovery(
    existing: &PersistedKelHistory,
    resolved: &ResolvedWitnessKel,
    diverge_pos: usize,
    delegator_kel: Option<&VerifiedKel>,
) -> KelHistoryDecision {
    if diverge_pos == 0 {
        return KelHistoryDecision::Conflict;
    }
    let Some(recovery_frames) = slice_frames_from_event_sn(&resolved.frames, diverge_pos) else {
        return KelHistoryDecision::Conflict;
    };
    let Some(total_frames) = existing.frames.len().checked_add(recovery_frames.len()) else {
        return KelHistoryDecision::Conflict;
    };
    let mut combined = Vec::new();
    for frame in &existing.frames {
        combined.extend_from_slice(frame.as_bytes());
    }
    for frame in recovery_frames {
        combined.extend_from_slice(frame.as_bytes());
    }
    let policy = VerificationPolicy::standard()
        .max_stream_frames(DEFAULT_MAX_STREAM_FRAMES.max(total_frames));
    let kel_verifier = Verifier::new(policy);
    let verified = match delegator_kel {
        Some(parent) => kel_verifier.verify_delegated_kel_stream(&combined, parent),
        None => kel_verifier.verify_kel_stream(&combined),
    };
    let Ok(superseding) = verified else {
        return KelHistoryDecision::Conflict;
    };
    if superseding.events().len() == resolved.verified.events().len()
        && superseding
            .events()
            .iter()
            .zip(resolved.verified.events().iter())
            .all(|(left, right)| left.coordinate() == right.coordinate())
    {
        KelHistoryDecision::AcceptSupersedingRecovery
    } else {
        KelHistoryDecision::Conflict
    }
}

fn slice_frames_from_event_sn(frames: &[CesrFrame], target_sn: usize) -> Option<&[CesrFrame]> {
    let policy = VerificationPolicy::standard();
    let parser = Verifier::new(policy);
    let target = u128::try_from(target_sn).ok()?;
    for (idx, frame) in frames.iter().enumerate() {
        if let Ok(parsed) = parser.parse_event_frame(frame.shared().clone())
            && parsed.event().sn().value() == target
        {
            return Some(&frames[idx..]);
        }
    }
    None
}
