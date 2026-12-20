//! Key Event Log (KEL) stream verification, canonical event coordinates,
//! $O(1)$-rewind superseding recovery, and verified same-sn contest judgment.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use cesr::core::matter::code::CesrCode;
use cesr::core::primitives::{Number, Siger};
use core::cmp::Ordering;
use keri::{
    AnchoredDelegation, Authority, Commitment, DelegationError, DelegationEvidence, Establishment,
    EvidenceError, KeyState, KeyStateSnapshot, ReceiptedEvent, ReceiptorEstablishment, Rejection,
    SameSnVerdict, Signed, StructuralError, WitnessIndex, WitnessSetError, Witnessing,
};
use keri_codec::{EventMessage, Message, ReceiptMessage};
use keri_events::member_set::MemberSet;
use keri_events::{
    BasicPrefix, Identifier, KeriEvent, MessageType, Receipt, RotationEvent, Said, Seal, Toad,
};

use crate::VerificationPolicy;
use crate::delegation::{
    anchor_coordinate_of, build_verified_contest_chain, check_delegator_policy, find_active_anchor,
};
use crate::error::VerifyError;
use crate::receipt::{
    WitnessThresholdVerdict, check_witness_thresholds, collect_verified_inline_witnesses,
    verify_stream_detached_receipts,
};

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

/// Canonical non-malleable KERI event identity `(aid, sn, event_said)`.
///
/// Used as the sole key for event coalescence, receipt binding, and delegation anchor
/// references (never raw signature bytes, honoring the ECDSA P-256 malleability law).
#[derive(Clone, Debug, Eq)]
pub struct EventCoordinate {
    aid: Identifier<'static>,
    sn: Number,
    said: Said<'static>,
}

impl PartialEq for EventCoordinate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl EventCoordinate {
    /// Extract the canonical coordinate of a parsed KERI event.
    #[must_use]
    pub fn from_event(event: &KeriEvent<'_>) -> Self {
        Self {
            aid: event.prefix().clone().into_static(),
            sn: event.sn(),
            said: event.said().clone().into_static(),
        }
    }

    /// Extract the canonical target coordinate named by a receipt body.
    #[must_use]
    pub fn from_receipt(receipt: &Receipt<'_>) -> Self {
        Self {
            aid: receipt.prefix().clone().into_static(),
            sn: receipt.sn(),
            said: receipt.said().clone().into_static(),
        }
    }

    pub(crate) fn from_seal(aid: &Identifier<'_>, sn: Number, said: &Said<'_>) -> Self {
        Self {
            aid: aid.clone().into_static(),
            sn,
            said: said.clone().into_static(),
        }
    }

    /// Identifier prefix (`i`).
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// Sequence number (`s`).
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// Canonical event SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }
}

impl Ord for EventCoordinate {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_identifier(&self.aid, &other.aid)
            .then_with(|| self.sn.value().cmp(&other.sn.value()))
            .then_with(|| cmp_said(&self.said, &other.said))
    }
}

impl PartialOrd for EventCoordinate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-allocation deterministic comparison for KERI identifiers, consistent with `Eq`.
pub(crate) fn cmp_identifier(lhs: &Identifier<'_>, rhs: &Identifier<'_>) -> Ordering {
    match (lhs, rhs) {
        (Identifier::Basic(a), Identifier::Basic(b)) => a
            .as_matter()
            .code()
            .as_str()
            .cmp(b.as_matter().code().as_str())
            .then_with(|| a.as_matter().raw().cmp(b.as_matter().raw())),
        (Identifier::SelfAddressing(a), Identifier::SelfAddressing(b)) => cmp_said(a, b),
        (Identifier::Basic(_), Identifier::SelfAddressing(_)) => Ordering::Less,
        (Identifier::SelfAddressing(_), Identifier::Basic(_)) => Ordering::Greater,
    }
}

fn cmp_said(lhs: &Said<'_>, rhs: &Said<'_>) -> Ordering {
    lhs.as_matter()
        .code()
        .as_str()
        .cmp(rhs.as_matter().code().as_str())
        .then_with(|| lhs.as_matter().raw().cmp(rhs.as_matter().raw()))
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

    /// Look up the first-seen active event index anchoring `coord` in $O(\log N)$.
    pub(crate) fn active_anchor_event_index(&self, coord: &EventCoordinate) -> Option<usize> {
        self.anchor_index.get(coord).copied()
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

/// Owned `'static` verdict for an authenticated same-sn contest judgment.
///
/// Mirrors [`keri::SameSnVerdict`], except [`crate::Verifier::verify_same_sn_contest`]
/// returns `Supersedes` only after full cryptographic `ingest`/`ingest_delegated`
/// validation on the rewound snapshot and returns `Duplicitous` only after historical
/// controller-signature authentication succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryVerdict {
    /// Identical `(aid, sn, said)` event whose attached signatures verified cleanly.
    Duplicate,
    /// Authenticated recovery event that supersedes the recorded event at `sn`.
    Supersedes,
    /// Authenticated conflicting event at `sn` where no recovery rule applies.
    Duplicitous {
        /// SAID of the already-accepted event at `sn`.
        recorded_said: Said<'static>,
    },
    /// Delegated recovery challenger lost a Rule B2 tie against the incumbent.
    Yields,
    /// Delegated recovery contest lacked deeper ancestor chain evidence (Rule C).
    Undecided,
}

/// Cumulative cryptographic verification budget exceeded during verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SignatureBudgetExceeded {
    pub(crate) limit: usize,
}

impl From<SignatureBudgetExceeded> for VerifyError {
    fn from(err: SignatureBudgetExceeded) -> Self {
        Self::SignatureVerificationLimitExceeded { limit: err.limit }
    }
}

/// Cumulative cryptographic verification budget enforced per verification call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignatureBudget {
    remaining: usize,
    limit: usize,
}

impl SignatureBudget {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            limit,
        }
    }

    pub(crate) const fn consume(&mut self, count: usize) -> Result<(), SignatureBudgetExceeded> {
        let Some(next) = self.remaining.checked_sub(count) else {
            return Err(SignatureBudgetExceeded { limit: self.limit });
        };
        self.remaining = next;
        Ok(())
    }
}

/// Coalesced logical KEL event parsed in Pass 1 before stateful folding.
pub(crate) struct PendingEvent<'a> {
    pub(crate) coordinate: EventCoordinate,
    pub(crate) event: KeriEvent<'static>,
    pub(crate) body_bytes: Vec<u8>,
    pub(crate) sigs: Vec<Siger<'a>>,
    pub(crate) wigs: Vec<Siger<'a>>,
}

/// Parsed single-AID KEL stream ready for Pass 2 sequential validation.
pub(crate) struct ParsedKelStream<'a> {
    pub(crate) events: Vec<PendingEvent<'a>>,
    pub(crate) receipts: BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>>,
}

/// Governing witness set and TOAD resolved for a candidate event.
struct GoverningWitnesses {
    witnesses: Vec<BasicPrefix<'static>>,
    toad: Toad,
}

/// Verify one standalone (or delegated) KEL stream under `policy`.
pub(crate) fn verify_single_kel_stream(
    policy: VerificationPolicy,
    stream: &[u8],
    delegator: Option<&VerifiedKel>,
) -> Result<VerifiedKel, VerifyError> {
    if let Some(del_kel) = delegator
        && del_kel.min_verified_toad() < policy.min_witness_count()
    {
        return Err(VerifyError::InsufficientWitnessPolicy);
    }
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
    if let Some(del_kel) = delegator
        && del_kel.min_verified_toad() < policy.min_witness_count()
    {
        return Err(VerifyError::InsufficientWitnessPolicy);
    }
    fold_parsed_stream(policy, parsed, delegator, budget)
}

/// Pass 1: parse a single-AID CESR stream into bounded coalesced events + grouped detached receipts.
fn parse_single_aid_stream<'a>(
    policy: VerificationPolicy,
    stream: &'a [u8],
) -> Result<ParsedKelStream<'a>, VerifyError> {
    check_stream_size(policy, stream)?;
    let mut remaining = stream;
    let mut raw_frames = 0usize;
    let mut stream_aid: Option<Identifier<'static>> = None;
    let mut events: Vec<PendingEvent<'a>> = Vec::new();
    let mut receipts: BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>> = BTreeMap::new();
    let mut receipt_endorsements: BTreeMap<EventCoordinate, usize> = BTreeMap::new();

    while !remaining.is_empty() {
        raw_frames = increment_frame_count(raw_frames, policy.max_stream_frame_count())?;
        let (message, rest) =
            Message::parse(remaining, policy.limits()).map_err(VerifyError::Message)?;
        remaining = rest;
        match message {
            Message::Event(ev) => {
                push_or_coalesce_event(policy, &mut stream_aid, &mut events, &ev)?;
            }
            Message::Receipt(rct) => {
                push_detached_receipt(policy, &mut receipts, &mut receipt_endorsements, *rct)?;
            }
            Message::Tel(tel) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: tel.event().message_type(),
                });
            }
            Message::Exn(_) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: MessageType::Exn,
                });
            }
            Message::Routed(routed) => {
                return Err(VerifyError::UnexpectedMessageKind {
                    kind: routed.routed().kind(),
                });
            }
        }
    }

    ensure_no_orphan_receipts(&events, &receipts)?;
    Ok(ParsedKelStream { events, receipts })
}

pub(crate) fn check_stream_size(
    policy: VerificationPolicy,
    stream: &[u8],
) -> Result<(), VerifyError> {
    let max_stream_bytes = policy.limits().frame.max_body_bytes.saturating_mul(64);
    if stream.is_empty() || stream.len() > max_stream_bytes {
        return Err(VerifyError::FrameSize);
    }
    Ok(())
}

/// Raw CESR frame count limit exceeded while streaming a KEL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameLimitExceeded {
    pub(crate) limit: usize,
}

impl From<FrameLimitExceeded> for VerifyError {
    fn from(err: FrameLimitExceeded) -> Self {
        Self::FrameLimitExceeded { limit: err.limit }
    }
}

pub(crate) const fn increment_frame_count(
    raw_frames: usize,
    limit: usize,
) -> Result<usize, FrameLimitExceeded> {
    if raw_frames >= limit {
        return Err(FrameLimitExceeded { limit });
    }
    Ok(raw_frames.saturating_add(1))
}

pub(crate) fn push_or_coalesce_event<'a>(
    policy: VerificationPolicy,
    stream_aid: &mut Option<Identifier<'static>>,
    events: &mut Vec<PendingEvent<'a>>,
    ev: &EventMessage<'a>,
) -> Result<(), VerifyError> {
    let coord = EventCoordinate::from_event(ev.event());
    if let Some(expected_aid) = stream_aid.as_ref() {
        if coord.aid() != expected_aid {
            return Err(VerifyError::Rejected(Rejection::Structural(
                StructuralError::IdentifierMismatch,
            )));
        }
    } else {
        *stream_aid = Some(coord.aid().clone());
    }

    let max_sigs = policy.limits().frame.max_signatures;
    if let Some(last) = events.last_mut()
        && last.coordinate == coord
    {
        if last.body_bytes != ev.body() {
            return Err(VerifyError::ConflictingEventBody);
        }
        let merged_controller_sigs = last.sigs.len().saturating_add(ev.sigs().len());
        let merged_witness_sigs = last.wigs.len().saturating_add(ev.wigs().len());
        if merged_controller_sigs > max_sigs || merged_witness_sigs > max_sigs {
            return Err(VerifyError::SignatureLimitExceeded { limit: max_sigs });
        }
        last.sigs.extend(ev.sigs().iter().cloned());
        last.wigs.extend(ev.wigs().iter().cloned());
        return Ok(());
    }

    if events.len() >= policy.max_stream_event_count() {
        return Err(VerifyError::EventLimitExceeded {
            limit: policy.max_stream_event_count(),
        });
    }
    debug_assert!(
        ev.sigs().len() <= max_sigs && ev.wigs().len() <= max_sigs,
        "Message::parse must enforce per-frame max_signatures before coalescing"
    );
    events.push(PendingEvent {
        coordinate: coord,
        event: ev.event().clone().into_static(),
        body_bytes: ev.body().to_vec(),
        sigs: ev.sigs().to_vec(),
        wigs: ev.wigs().to_vec(),
    });
    Ok(())
}

pub(crate) fn push_detached_receipt<'a>(
    policy: VerificationPolicy,
    receipts: &mut BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>>,
    counts: &mut BTreeMap<EventCoordinate, usize>,
    rct: ReceiptMessage<'a>,
) -> Result<(), VerifyError> {
    let coord = EventCoordinate::from_receipt(rct.receipt());
    let added = rct
        .wigs()
        .len()
        .saturating_add(rct.couples().len())
        .saturating_add(rct.trans_receipts().len());
    let max_sigs = policy.limits().frame.max_signatures;
    let entry = counts.entry(coord.clone()).or_insert(0);
    let total = entry.saturating_add(added);
    if total > max_sigs {
        return Err(VerifyError::SignatureLimitExceeded { limit: max_sigs });
    }
    *entry = total;
    receipts.entry(coord).or_default().push(rct);
    Ok(())
}

pub(crate) fn ensure_no_orphan_receipts(
    events: &[PendingEvent<'_>],
    receipts: &BTreeMap<EventCoordinate, Vec<ReceiptMessage<'_>>>,
) -> Result<(), VerifyError> {
    if receipts.is_empty() {
        return Ok(());
    }
    let known: BTreeSet<&EventCoordinate> = events.iter().map(|ev| &ev.coordinate).collect();
    for coord in receipts.keys() {
        if !known.contains(coord) {
            return Err(VerifyError::OrphanReceipt);
        }
    }
    Ok(())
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
    budget.consume(genesis.sigs.len().saturating_add(combined_wigs.len()))?;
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
    debug_assert_eq!(
        governing.toad,
        snapshot.view().witness_threshold(),
        "pre-incept governing TOAD must stay identical to upstream keri witness threshold"
    );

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
    let prior_min = kel
        .events
        .get(truncate_at.saturating_sub(1))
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
struct ValidatedTransition {
    next_snapshot: KeyStateSnapshot,
    event: VerifiedEvent,
}

fn validate_event_onto_snapshot<'a>(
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
    budget.consume(pending.sigs.len().saturating_add(combined_wigs.len()))?;

    let next_snapshot = ingest_with_optional_delegator(
        prior_snapshot,
        pending,
        combined_wigs,
        delegator,
        resolved_anchor,
    )?;
    debug_assert_eq!(
        governing.witnesses.as_slice(),
        next_snapshot.view().witnesses(),
        "pre-ingest witness resolution must stay identical to upstream keri witness state"
    );
    debug_assert_eq!(
        governing.toad,
        next_snapshot.view().witness_threshold(),
        "pre-ingest governing TOAD must stay identical to upstream keri witness threshold"
    );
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

fn resolve_governing_witnesses(
    prior_state: &KeyState<'_>,
    event: &KeriEvent<'_>,
) -> Result<GoverningWitnesses, VerifyError> {
    match event {
        KeriEvent::Interaction(_) => Ok(GoverningWitnesses {
            witnesses: prior_state
                .witnesses()
                .iter()
                .map(|w| w.clone().into_static())
                .collect(),
            toad: prior_state.witness_threshold(),
        }),
        KeriEvent::Rotation(rot) => resolve_rotation_witnesses(prior_state, rot),
        KeriEvent::DelegatedRotation(drt) => {
            resolve_rotation_witnesses(prior_state, drt.rotation())
        }
        KeriEvent::Inception(_) => Err(VerifyError::Rejected(Rejection::Structural(
            StructuralError::DuplicateInception,
        ))),
        KeriEvent::DelegatedInception(_) => Err(VerifyError::Rejected(Rejection::Delegation(
            DelegationError::EvidenceRequired,
        ))),
    }
}

fn resolve_rotation_witnesses(
    prior_state: &KeyState<'_>,
    rot: &RotationEvent<'_>,
) -> Result<GoverningWitnesses, VerifyError> {
    let removals = rot.witness_removals();
    let additions = rot.witness_additions();
    MemberSet::check_witness_deltas(removals, additions, "witness removals", "witness additions")
        .map_err(|err| VerifyError::Rejected(Rejection::WitnessSet(WitnessSetError::from(err))))?;
    for removal in removals {
        if !prior_state.witnesses().contains(removal) {
            return Err(VerifyError::Rejected(Rejection::WitnessSet(
                WitnessSetError::RemovalNotCurrent,
            )));
        }
    }
    for addition in additions {
        if prior_state.witnesses().contains(addition) {
            return Err(VerifyError::Rejected(Rejection::WitnessSet(
                WitnessSetError::AdditionAlreadyPresent,
            )));
        }
    }
    let mut resolved: Vec<BasicPrefix<'static>> = prior_state
        .witnesses()
        .iter()
        .filter(|w| !removals.contains(w))
        .map(|w| w.clone().into_static())
        .collect();
    resolved.extend(additions.iter().map(|w| w.clone().into_static()));
    Ok(GoverningWitnesses {
        witnesses: resolved,
        toad: rot.witness_threshold(),
    })
}

/// Fail closed if a non-adjacent duplicate carries altered bytes or invalid signatures/wigs.
fn verify_non_adjacent_duplicate(
    pending: &PendingEvent<'_>,
    recorded: &VerifiedEvent,
    kel: &VerifiedKel,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    if pending.body_bytes != recorded.body_bytes() {
        return Err(VerifyError::ConflictingEventBody);
    }
    if !pending.sigs.is_empty() {
        budget.consume(pending.sigs.len())?;
        authenticate_controller_sigs(kel, pending).map_err(VerifyError::Rejected)?;
    }
    if !pending.wigs.is_empty() {
        let witnessing = recorded.witnessing();
        for wig in &pending.wigs {
            budget.consume(1)?;
            witnessing
                .receipt(&pending.body_bytes, wig)
                .map_err(VerifyError::Receipt)?;
        }
    }
    Ok(())
}

/// Authenticate a conflicting same-sn candidate before reporting `DuplicitousEvent`.
///
/// Unauthenticated or forged junk packets fail with [`VerifyError::UnauthenticatedConflict`],
/// preserving authoritative-fact conservation (Law 3).
fn authenticate_conflict_candidate(
    kel: &VerifiedKel,
    pending: &PendingEvent<'_>,
    budget: &mut SignatureBudget,
) -> Result<(), VerifyError> {
    budget.consume(pending.sigs.len())?;
    let sn = pending.coordinate.sn().value();
    authenticate_controller_sigs(kel, pending)
        .map_err(|cause| VerifyError::UnauthenticatedConflict { sn, cause })
}

fn authenticate_controller_sigs(
    kel: &VerifiedKel,
    pending: &PendingEvent<'_>,
) -> Result<(), Rejection> {
    match &pending.event {
        KeriEvent::Inception(icp) => {
            authenticate_genesis_candidate(icp, &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::DelegatedInception(dip) => {
            authenticate_genesis_candidate(dip.inception(), &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::Interaction(_) => {
            let prior_est = historical_establishment_before(kel, pending.coordinate.sn().value())
                .ok_or(Rejection::Structural(StructuralError::NotInception))?;
            establishment_authority(prior_est)
                .ok_or(Rejection::Structural(StructuralError::NotInception))?
                .verify(&pending.body_bytes, &pending.sigs)
                .map(|_| ())
        }
        KeriEvent::Rotation(rot) => {
            authenticate_rotation_candidate(kel, rot, &pending.body_bytes, &pending.sigs)
        }
        KeriEvent::DelegatedRotation(drt) => {
            authenticate_rotation_candidate(kel, drt.rotation(), &pending.body_bytes, &pending.sigs)
        }
    }
}

fn authenticate_genesis_candidate(
    icp: &keri_events::InceptionEvent<'_>,
    body_bytes: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    let sn = icp.sn().value();
    if sn != 0 {
        return Err(Rejection::Structural(StructuralError::NonZeroGenesisSn {
            sn,
        }));
    }
    icp.check_identity()?;
    icp.authority().well_formed()?;
    icp.authority().verify(body_bytes, sigs).map(|_| ())
}

fn authenticate_rotation_candidate(
    kel: &VerifiedKel,
    rot: &RotationEvent<'_>,
    body_bytes: &[u8],
    sigs: &[Siger<'_>],
) -> Result<(), Rejection> {
    let prior_est = historical_establishment_before(kel, rot.sn().value())
        .ok_or(Rejection::Structural(StructuralError::NotInception))?;
    rot.authority().well_formed()?;
    let commitment = establishment_commitment(prior_est)?;
    commitment.verify_opening(&rot.authority(), body_bytes, sigs)
}

/// Find the latest surviving establishment event strictly before `target_sn`.
fn historical_establishment_before(
    kel: &VerifiedKel,
    target_sn: u128,
) -> Option<&KeriEvent<'static>> {
    let limit = usize::try_from(target_sn).ok()?;
    let prefix = kel.events().get(..limit)?;
    prefix
        .iter()
        .rev()
        .map(VerifiedEvent::event)
        .find(|ev| classify_event(ev) == EventCategory::Establishment)
}

pub(crate) fn establishment_authority<'a>(event: &'a KeriEvent<'a>) -> Option<Authority<'a>> {
    match event {
        KeriEvent::Inception(icp) => Some(icp.authority()),
        KeriEvent::DelegatedInception(dip) => Some(dip.inception().authority()),
        KeriEvent::Rotation(rot) => Some(rot.authority()),
        KeriEvent::DelegatedRotation(drt) => Some(drt.rotation().authority()),
        KeriEvent::Interaction(_) => None,
    }
}

fn establishment_commitment<'a>(event: &'a KeriEvent<'a>) -> Result<Commitment<'a>, Rejection> {
    match event {
        KeriEvent::Inception(icp) => Ok(Commitment::new(icp.next_keys(), icp.next_threshold())),
        KeriEvent::DelegatedInception(dip) => Ok(Commitment::new(
            dip.inception().next_keys(),
            dip.inception().next_threshold(),
        )),
        KeriEvent::Rotation(rot) => Ok(Commitment::new(rot.next_keys(), rot.next_threshold())),
        KeriEvent::DelegatedRotation(drt) => Ok(Commitment::new(
            drt.rotation().next_keys(),
            drt.rotation().next_threshold(),
        )),
        KeriEvent::Interaction(_) => Err(Rejection::Structural(StructuralError::NotInception)),
    }
}

fn check_contest_policy(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    delegator_chain: &[&VerifiedKel],
) -> Result<(), VerifyError> {
    if delegator_chain.len() > policy.max_delegation_depth_limit() {
        return Err(VerifyError::DelegationDepthExceeded {
            limit: policy.max_delegation_depth_limit(),
        });
    }
    if kel.min_verified_toad() < policy.min_witness_count() {
        return Err(VerifyError::InsufficientWitnessPolicy);
    }
    for delegator in delegator_chain {
        if delegator.min_verified_toad() < policy.min_witness_count() {
            return Err(VerifyError::InsufficientWitnessPolicy);
        }
    }
    Ok(())
}

/// Verify an authenticated single-frame same-sn contest against `kel` and verified
/// ancestor delegator KELs (Rules A/B1/B2/B3/C).
pub(crate) fn verify_same_sn_contest_frame(
    policy: VerificationPolicy,
    kel: &VerifiedKel,
    candidate_frame: &[u8],
    delegator_chain: &[&VerifiedKel],
) -> Result<RecoveryVerdict, VerifyError> {
    check_contest_policy(policy, kel, delegator_chain)?;

    let candidate_msg = parse_single_event_frame(candidate_frame, policy)?;
    let pending = PendingEvent {
        coordinate: EventCoordinate::from_event(candidate_msg.event()),
        event: candidate_msg.event().clone().into_static(),
        body_bytes: candidate_msg.body().to_vec(),
        sigs: candidate_msg.sigs().to_vec(),
        wigs: candidate_msg.wigs().to_vec(),
    };

    let target_sn = pending.coordinate.sn().value();
    let state = kel.state();
    if pending.event.prefix() != state.prefix() {
        return Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingIdentifierMismatch,
        ));
    }
    let state_sn = state.sn().value();
    if target_sn > state_sn {
        return Err(VerifyError::ContestEvidence(
            EvidenceError::IncomingNotStale {
                incoming_sn: target_sn,
                state_sn,
            },
        ));
    }
    let recorded = kel.event_at(target_sn).ok_or(VerifyError::ContestEvidence(
        EvidenceError::IncomingNotStale {
            incoming_sn: target_sn,
            state_sn,
        },
    ))?;

    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    if pending.coordinate == *recorded.coordinate() {
        verify_non_adjacent_duplicate(&pending, recorded, kel, &mut budget)?;
        return Ok(RecoveryVerdict::Duplicate);
    }

    let last_est_sn = state.last_establishment().sn.value();
    let contests = if matches!(pending.event, KeriEvent::DelegatedRotation(_))
        && matches!(recorded.event(), KeriEvent::DelegatedRotation(_))
        && target_sn >= last_est_sn
    {
        build_verified_contest_chain(recorded, &pending.event, state.delegator(), delegator_chain)?
    } else {
        Vec::new()
    };

    let verdict = state
        .judge_same_sn(&pending.event, recorded.event(), &contests)
        .map_err(VerifyError::ContestEvidence)?;

    match verdict {
        SameSnVerdict::Duplicate => {
            verify_non_adjacent_duplicate(&pending, recorded, kel, &mut budget)?;
            Ok(RecoveryVerdict::Duplicate)
        }
        SameSnVerdict::Supersedes => {
            let rewound =
                kel.rewind_snapshot_before(target_sn)
                    .ok_or(VerifyError::ContestEvidence(
                        EvidenceError::IncomingNotStale {
                            incoming_sn: target_sn,
                            state_sn,
                        },
                    ))?;
            let direct_delegator = delegator_chain.first().copied();
            let _validated = validate_event_onto_snapshot(
                policy,
                &rewound,
                &pending,
                None,
                direct_delegator,
                &mut budget,
            )?;
            Ok(RecoveryVerdict::Supersedes)
        }
        SameSnVerdict::Duplicitous {
            recorded: recorded_said,
        } => {
            let recorded_owned = recorded_said.clone().into_static();
            authenticate_conflict_candidate(kel, &pending, &mut budget)?;
            Ok(RecoveryVerdict::Duplicitous {
                recorded_said: recorded_owned,
            })
        }
        SameSnVerdict::Yields => {
            authenticate_conflict_candidate(kel, &pending, &mut budget)?;
            Ok(RecoveryVerdict::Yields)
        }
        SameSnVerdict::Undecided => {
            authenticate_conflict_candidate(kel, &pending, &mut budget)?;
            Ok(RecoveryVerdict::Undecided)
        }
    }
}

fn parse_single_event_frame(
    frame: &[u8],
    policy: VerificationPolicy,
) -> Result<EventMessage<'_>, VerifyError> {
    let limits = policy.limits();
    let max_bytes = limits
        .frame
        .max_body_bytes
        .saturating_add(limits.frame.max_attachment_bytes);
    if frame.is_empty() || frame.len() > max_bytes {
        return Err(VerifyError::FrameSize);
    }
    let (message, rest) = EventMessage::parse(frame, limits).map_err(VerifyError::EventWire)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes);
    }
    Ok(message)
}

fn verify_attached_receipts<'a>(
    receipted: &ReceiptedEvent<'_>,
    witnessing: &Witnessing<'_>,
    detached: Option<&'a Vec<ReceiptMessage<'a>>>,
    verified_witnesses: &mut BTreeSet<WitnessIndex>,
    budget: &mut SignatureBudget,
) -> Result<Vec<Siger<'a>>, VerifyError> {
    let Some(receipts) = detached else {
        return Ok(Vec::new());
    };
    verify_stream_detached_receipts(receipted, witnessing, receipts, verified_witnesses, budget)
}

fn combine_wigs<'a>(inline: &[Siger<'a>], detached: &[Siger<'a>]) -> Vec<Siger<'a>> {
    let mut combined = Vec::with_capacity(inline.len().saturating_add(detached.len()));
    combined.extend(inline.iter().cloned());
    combined.extend(detached.iter().cloned());
    combined
}

fn receipted_from_pending<'a>(pending: &'a PendingEvent<'_>) -> ReceiptedEvent<'a> {
    ReceiptedEvent {
        prefix: pending.event.prefix(),
        sn: pending.event.sn(),
        said: pending.event.said(),
        signed_bytes: &pending.body_bytes,
    }
}

/// Structural category of a KERI event inside a KEL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventCategory {
    Establishment,
    Interaction,
}

const fn classify_event(event: &KeriEvent<'_>) -> EventCategory {
    match event {
        KeriEvent::Inception(_)
        | KeriEvent::DelegatedInception(_)
        | KeriEvent::Rotation(_)
        | KeriEvent::DelegatedRotation(_) => EventCategory::Establishment,
        KeriEvent::Interaction(_) => EventCategory::Interaction,
    }
}

fn verify_event_witness_thresholds(
    distinct_verified: usize,
    governing_toad: u32,
    policy: VerificationPolicy,
) -> Result<(), VerifyError> {
    match check_witness_thresholds(
        distinct_verified,
        governing_toad,
        policy.min_witness_count(),
    ) {
        WitnessThresholdVerdict::Satisfied => Ok(()),
        WitnessThresholdVerdict::BelowGoverningToad { valid, required } => Err(
            VerifyError::Rejected(Rejection::InsufficientWitnessReceipts { valid, required }),
        ),
        WitnessThresholdVerdict::BelowPolicyMinimum => Err(VerifyError::InsufficientWitnessPolicy),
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

    use super::{
        FrameLimitExceeded, SignatureBudget, SignatureBudgetExceeded, check_sequential_sn,
        increment_frame_count,
    };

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

    #[kani::proof]
    fn proof_signature_budget_conservation_and_atomicity() {
        let limit: usize = kani::any();
        let first: usize = kani::any();
        let second: usize = kani::any();

        let mut budget = SignatureBudget::new(limit);
        let first_res = budget.consume(first);
        if first <= limit {
            assert_eq!(first_res, Ok(()));
            assert_eq!(budget.remaining, limit - first);

            let before_second = budget.remaining;
            let second_res = budget.consume(second);
            if first
                .checked_add(second)
                .is_some_and(|total| total <= limit)
            {
                assert_eq!(second_res, Ok(()));
                assert_eq!(budget.remaining, limit - first - second);
            } else {
                assert_eq!(second_res, Err(SignatureBudgetExceeded { limit }));
                assert_eq!(budget.remaining, before_second);
            }
        } else {
            assert_eq!(first_res, Err(SignatureBudgetExceeded { limit }));
            assert_eq!(budget.remaining, limit);
        }
    }

    #[kani::proof]
    fn proof_increment_frame_count_strict_bound() {
        let raw_frames: usize = kani::any();
        let limit: usize = kani::any();

        match increment_frame_count(raw_frames, limit) {
            Ok(next) => {
                assert!(raw_frames < limit);
                assert_eq!(next, raw_frames + 1);
                assert!(next <= limit);
            }
            Err(FrameLimitExceeded { limit: reported }) => {
                assert!(raw_frames >= limit);
                assert_eq!(reported, limit);
            }
        }
    }
}
