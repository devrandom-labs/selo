//! Independent per-witness KEL + receipt paging, cross-witness receipt pooling, quorum
//! consensus verification (including multi-hop `dip` delegated AIDs), and bounded
//! verification concurrency for `selo-gateway`.
//!
//! Enforces:
//! - `H-A`: Every witness is paged independently to `RangeCompleteness::Complete`; any
//!   witness failing or timing out on any page is discarded rather than spliced or treated
//!   as complete.
//! - `H-E`: Fetches both `query_kel_range` and `query_receipt_range`, pools verified
//!   single-signature `rct` receipts across responding witnesses so `toad >= 1` AIDs verify
//!   and stream complete receipted OOBI bundles, and resolves delegated `dip` AIDs against
//!   their witness-resolved delegator KELs.
//! - `M-B`: One faulty, offline, or corrupt witness is discarded instead of poisoning the
//!   pool; fail-closed `Conflict` fires ONLY when two independently verified witnesses serve
//!   divergent histories.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bombay::remote::{MeshIdentity, RemoteRef};
use cesr::crypto::verify as verify_signature;
use keri::{KeyStateSnapshot, WitnessIndex, Witnessing};
use keri_codec::ReceiptMessage;
use keri_events::{BasicPrefix, KeriEvent, Toad};
use selo_actors::WitnessIngress;
use selo_bombay::{KelRangeLimit, KelRangeQuery, RangeCompleteness, WitnessRefusal};
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::{DEFAULT_MAX_STREAM_FRAMES, VerificationPolicy, VerifiedKel, Verifier};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

/// Page size per witness KEL / receipt range request (`64` items per page).
const KEL_PAGE_LIMIT: u16 = 64;

/// Upper bound on pages fetched for a single KEL or receipt range (`256 * 64 = 16,384`).
const MAX_KEL_PAGES: usize = 256;

/// Maximum recursive delegation hops resolved for a `dip` AID (`root -> ... -> leaf`).
const MAX_DELEGATION_DEPTH: usize = 4;

/// Default maximum concurrent CPU-bound KEL / signature verifications (`M-C`).
pub const DEFAULT_MAX_CONCURRENT_VERIFICATIONS: usize = 32;

/// Verified full KEL fetched to completion from a witness quorum, carrying its complete
/// receipted CESR frames (`event` + verified pooled `rct` frames) for OOBI and TEL proofs.
pub(crate) struct ResolvedWitnessKel {
    pub(crate) frames: Vec<CesrFrame>,
    pub(crate) verified: VerifiedKel,
    pub(crate) tip_said: EventSaid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KelResolutionError {
    NotFound,
    Conflict,
    BackendUnavailable,
    Overloaded,
}

enum WitnessFetchOutcome {
    Complete {
        kel_frames: Vec<CesrFrame>,
        receipts: Vec<CesrFrame>,
    },
    UnknownSubject,
    Fault,
}

struct GatheredSubjectCandidates {
    subject: ControllerAid,
    kel_candidates: Vec<Vec<CesrFrame>>,
    pooled_receipts: Vec<CesrFrame>,
    unknown_count: usize,
}

/// Zero-`dyn`, zero-`tokio::spawn` parallel future combinator polling homogeneous concrete
/// per-witness fetch futures concurrently.
struct JoinConcrete<F: Future> {
    slots: Vec<Pin<Box<F>>>,
    outputs: Vec<Option<F::Output>>,
}

impl<F: Future> JoinConcrete<F> {
    fn new(futures: Vec<F>) -> Self {
        let len = futures.len();
        let slots = futures.into_iter().map(Box::pin).collect();
        let mut outputs = Vec::with_capacity(len);
        outputs.resize_with(len, || None);
        Self { slots, outputs }
    }
}

impl<F: Future> Future for JoinConcrete<F>
where
    F::Output: Unpin,
{
    type Output = Vec<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `JoinConcrete` is `Unpin` because `Vec<Pin<Box<F>>>` and `Vec<Option<...>>`
        // are `Unpin` regardless of `F`.
        let this = self.get_mut();
        let mut all_ready = true;
        for (idx, fut) in this.slots.iter_mut().enumerate() {
            if this.outputs[idx].is_some() {
                continue;
            }
            match fut.as_mut().poll(cx) {
                Poll::Ready(val) => {
                    this.outputs[idx] = Some(val);
                }
                Poll::Pending => {
                    all_ready = false;
                }
            }
        }
        if all_ready {
            let drained = this.outputs.iter_mut().filter_map(Option::take).collect();
            Poll::Ready(drained)
        } else {
            Poll::Pending
        }
    }
}

/// Majority quorum floor (`(pool_size / 2) + 1`, clamped to at least `1`).
#[must_use]
pub fn default_witness_quorum(pool_size: usize) -> NonZeroUsize {
    let quorum = pool_size
        .checked_div(2)
        .and_then(|half| half.checked_add(1));
    quorum
        .and_then(NonZeroUsize::new)
        .unwrap_or(NonZeroUsize::MIN)
}

/// Multi-witness read-only quorum client querying each witness independently to completion
/// for both KEL frames and witness-signed receipts, with bounded verification concurrency.
pub struct WitnessPoolClient<Id: MeshIdentity + 'static> {
    witnesses: Vec<RemoteRef<WitnessIngress, Id>>,
    min_quorum: NonZeroUsize,
    verification_gate: Arc<Semaphore>,
}

impl<Id: MeshIdentity + 'static> Clone for WitnessPoolClient<Id> {
    fn clone(&self) -> Self {
        Self {
            witnesses: self.witnesses.clone(),
            min_quorum: self.min_quorum,
            verification_gate: Arc::clone(&self.verification_gate),
        }
    }
}

impl<Id: MeshIdentity + 'static> WitnessPoolClient<Id> {
    /// Construct a quorum client over `witnesses`, requiring at least `min_quorum`
    /// independently complete, verified witness responses (clamped to `1..=witnesses.len()`).
    #[must_use]
    pub fn new(
        witnesses: Vec<RemoteRef<WitnessIngress, Id>>,
        min_quorum: Option<NonZeroUsize>,
    ) -> Self {
        let floor = min_quorum.unwrap_or_else(|| default_witness_quorum(witnesses.len()));
        let clamped =
            NonZeroUsize::new(floor.get().min(witnesses.len().max(1))).unwrap_or(NonZeroUsize::MIN);
        Self {
            witnesses,
            min_quorum: clamped,
            verification_gate: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_VERIFICATIONS)),
        }
    }

    /// Execute a bounded CPU-intensive verification closure on the blocking pool, failing
    /// closed with [`KelResolutionError::Overloaded`] (`503`) if concurrency is saturated.
    pub(crate) async fn run_bounded<T, F>(&self, work: F) -> Result<T, KelResolutionError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let _permit = Arc::clone(&self.verification_gate)
            .try_acquire_owned()
            .map_err(|_closed_or_busy| KelResolutionError::Overloaded)?;
        spawn_blocking(work)
            .await
            .map_err(|_join| KelResolutionError::BackendUnavailable)
    }

    /// Gather complete KEL frames and witness receipts independently from every witness in
    /// the pool in parallel.
    async fn gather_subject(
        &self,
        subject: &ControllerAid,
    ) -> Result<GatheredSubjectCandidates, KelResolutionError> {
        let Ok(limit) = KelRangeLimit::new(KEL_PAGE_LIMIT) else {
            return Err(KelResolutionError::BackendUnavailable);
        };
        let fetches: Vec<_> = self
            .witnesses
            .iter()
            .map(|witness| fetch_single_witness(witness.clone(), subject.clone(), limit))
            .collect();
        let outcomes = JoinConcrete::new(fetches).await;

        let mut kel_candidates = Vec::new();
        let mut pooled_receipts = Vec::new();
        let mut unknown_count = 0_usize;

        for outcome in outcomes {
            match outcome {
                WitnessFetchOutcome::Complete {
                    kel_frames,
                    receipts,
                } => {
                    if !kel_frames.is_empty() {
                        kel_candidates.push(kel_frames);
                    }
                    pooled_receipts.extend(receipts);
                }
                WitnessFetchOutcome::UnknownSubject => {
                    if let Some(next) = unknown_count.checked_add(1) {
                        unknown_count = next;
                    }
                }
                WitnessFetchOutcome::Fault => {}
            }
        }
        Ok(GatheredSubjectCandidates {
            subject: subject.clone(),
            kel_candidates,
            pooled_receipts,
            unknown_count,
        })
    }

    /// Resolve `subject`'s complete witness-verified KEL (including pooled witness receipts
    /// for `toad >= 1` and automatic iterative resolution of `dip` delegator chains up to
    /// depth `MAX_DELEGATION_DEPTH`).
    pub(crate) async fn resolve_verified_kel(
        &self,
        subject: &ControllerAid,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let mut stack: Vec<GatheredSubjectCandidates> = Vec::new();
        let mut visited: BTreeSet<ControllerAid> = BTreeSet::new();
        let mut current = subject.clone();

        for _depth in 0..=MAX_DELEGATION_DEPTH {
            if !visited.insert(current.clone()) {
                return Err(KelResolutionError::Conflict);
            }
            let gathered = self.gather_subject(&current).await?;
            if gathered.kel_candidates.is_empty() {
                return Err(if gathered.unknown_count >= self.min_quorum.get() {
                    KelResolutionError::NotFound
                } else {
                    KelResolutionError::BackendUnavailable
                });
            }
            let next_delegator = detect_delegator_aid(&current, &gathered.kel_candidates);
            stack.push(gathered);
            match next_delegator {
                Some(delegator) => {
                    current = delegator;
                }
                None => break,
            }
        }

        // If the deepest gathered subject still requires a delegator, delegation depth exceeded.
        if stack
            .last()
            .and_then(|top| detect_delegator_aid(&top.subject, &top.kel_candidates))
            .is_some()
        {
            return Err(KelResolutionError::Conflict);
        }

        let min_quorum = self.min_quorum;
        self.run_bounded(move || verify_delegation_stack(stack, min_quorum))
            .await?
    }

    /// Resolve a delegated `subject`'s KEL explicitly against a caller-supplied `delegator_kel`.
    pub(crate) async fn resolve_verified_delegated_kel(
        &self,
        subject: &ControllerAid,
        delegator_kel: VerifiedKel,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let gathered = self.gather_subject(subject).await?;
        if gathered.kel_candidates.is_empty() {
            return Err(if gathered.unknown_count >= self.min_quorum.get() {
                KelResolutionError::NotFound
            } else {
                KelResolutionError::BackendUnavailable
            });
        }
        let min_quorum = self.min_quorum;
        self.run_bounded(move || {
            select_quorum_verified_kel(&gathered, Some(&delegator_kel), min_quorum)
        })
        .await?
    }
}

async fn fetch_single_witness<Id: MeshIdentity + 'static>(
    witness: RemoteRef<WitnessIngress, Id>,
    subject: ControllerAid,
    limit: KelRangeLimit,
) -> WitnessFetchOutcome {
    let mut kel_frames = Vec::new();
    let mut cursor = SequenceNo::new(0);
    let mut kel_complete = false;

    for _page in 0..MAX_KEL_PAGES {
        let query = KelRangeQuery {
            subject: subject.clone(),
            from_sn: cursor,
            limit,
        };
        match witness.query_kel_range(query).await {
            Ok(Ok(range)) => {
                kel_frames.extend(range.frames().frames().iter().cloned());
                match range.completeness() {
                    RangeCompleteness::Complete => {
                        kel_complete = true;
                        break;
                    }
                    RangeCompleteness::More { resume_from }
                        if resume_from.value() > cursor.value() =>
                    {
                        cursor = resume_from;
                    }
                    RangeCompleteness::More { .. } => return WitnessFetchOutcome::Fault,
                }
            }
            Ok(Err(WitnessRefusal::UnknownSubject)) if cursor.value() == 0 => {
                return WitnessFetchOutcome::UnknownSubject;
            }
            Ok(Err(_)) | Err(_) => return WitnessFetchOutcome::Fault,
        }
    }
    if !kel_complete || kel_frames.is_empty() {
        return WitnessFetchOutcome::Fault;
    }

    // Fetch this witness's signed receipts for `subject` to pool across witnesses (`H-E`).
    // If receipt querying fails on a witness, keep the KEL frames and contribute 0 receipts
    // so legacy witnesses without receipt stores still work for `toad == 0` AIDs.
    let mut receipts = Vec::new();
    let mut rct_cursor = SequenceNo::new(0);
    for _page in 0..MAX_KEL_PAGES {
        let query = KelRangeQuery {
            subject: subject.clone(),
            from_sn: rct_cursor,
            limit,
        };
        if let Ok(Ok(range)) = witness.query_receipt_range(query).await {
            receipts.extend(range.frames().frames().iter().cloned());
            match range.completeness() {
                RangeCompleteness::Complete => break,
                RangeCompleteness::More { resume_from }
                    if resume_from.value() > rct_cursor.value() =>
                {
                    rct_cursor = resume_from;
                }
                RangeCompleteness::More { .. } => {
                    receipts.clear();
                    break;
                }
            }
        } else {
            receipts.clear();
            break;
        }
    }

    WitnessFetchOutcome::Complete {
        kel_frames,
        receipts,
    }
}

fn detect_delegator_aid(
    subject: &ControllerAid,
    kel_candidates: &[Vec<CesrFrame>],
) -> Option<ControllerAid> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    for candidate in kel_candidates {
        let Some(first) = candidate.first() else {
            continue;
        };
        let Ok(parsed) = verifier.parse_event_frame(first.shared().clone()) else {
            continue;
        };
        if parsed.event().prefix() != subject.as_identifier() {
            continue;
        }
        if let KeriEvent::DelegatedInception(dip) = parsed.event()
            && let Ok(aid) = ControllerAid::new(dip.delegator().clone().into_static())
        {
            return Some(aid);
        }
        return None;
    }
    None
}

fn verify_delegation_stack(
    mut stack: Vec<GatheredSubjectCandidates>,
    min_quorum: NonZeroUsize,
) -> Result<ResolvedWitnessKel, KelResolutionError> {
    let mut parent: Option<ResolvedWitnessKel> = None;
    while let Some(gathered) = stack.pop() {
        let resolved = select_quorum_verified_kel(
            &gathered,
            parent.as_ref().map(|entry| &entry.verified),
            min_quorum,
        )?;
        parent = Some(resolved);
    }
    parent.ok_or(KelResolutionError::NotFound)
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

/// Index pooled receipt frames by `(sn, event_said)` so interleaving is O(N) instead of O(N*M).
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

struct ReceiptedCandidate {
    frames: Vec<CesrFrame>,
    raw_stream: Vec<u8>,
}

fn interleave_verified_receipts(
    subject: &ControllerAid,
    kel_frames: &[CesrFrame],
    indexed_receipts: &BTreeMap<(u128, EventSaid), Vec<CesrFrame>>,
    policy: VerificationPolicy,
) -> Option<ReceiptedCandidate> {
    let parser = Verifier::new(policy);
    let mut state: Option<KeyStateSnapshot> = None;
    let mut combined_frames = Vec::with_capacity(kel_frames.len());
    let mut raw_stream = Vec::new();

    for frame in kel_frames {
        let parsed = parser.parse_event_frame(frame.shared().clone()).ok()?;
        let next_state = fold_key_state(state, parsed.event())?;
        let sn = SequenceNo::new(parsed.event().sn().value());
        let event_said = EventSaid::new(parsed.event().said().clone().into_static());
        let governing: Vec<BasicPrefix<'static>> = next_state
            .view()
            .witnesses()
            .iter()
            .map(|member| member.clone().into_static())
            .collect();

        combined_frames.push(frame.clone());
        raw_stream.extend_from_slice(frame.as_bytes());

        if let Some(candidates) = indexed_receipts.get(&(sn.value(), event_said.clone())) {
            let mut seen_witnesses = BTreeSet::new();
            for receipt in candidates {
                let Some(index) = verified_single_governing_index(
                    subject,
                    sn,
                    &event_said,
                    parsed.body(),
                    &governing,
                    receipt,
                    policy,
                ) else {
                    continue;
                };
                if seen_witnesses.insert(index) {
                    combined_frames.push(receipt.clone());
                    raw_stream.extend_from_slice(receipt.as_bytes());
                }
            }
        }
        state = Some(next_state);
    }

    Some(ReceiptedCandidate {
        frames: combined_frames,
        raw_stream,
    })
}

struct VerifiedCandidate {
    frames: Vec<CesrFrame>,
    verified: VerifiedKel,
}

fn select_quorum_verified_kel(
    gathered: &GatheredSubjectCandidates,
    delegator_kel: Option<&VerifiedKel>,
    min_quorum: NonZeroUsize,
) -> Result<ResolvedWitnessKel, KelResolutionError> {
    let base_policy = VerificationPolicy::standard();
    let indexed_receipts =
        index_pooled_receipts(&gathered.subject, &gathered.pooled_receipts, base_policy);

    let mut verified_candidates: Vec<VerifiedCandidate> = Vec::new();
    for kel_frames in &gathered.kel_candidates {
        let Some(receipted) = interleave_verified_receipts(
            &gathered.subject,
            kel_frames,
            &indexed_receipts,
            base_policy,
        ) else {
            // M-B: discard malformed/corrupt single witness instead of poisoning the pool!
            continue;
        };
        let policy =
            base_policy.max_stream_frames(DEFAULT_MAX_STREAM_FRAMES.max(receipted.frames.len()));
        let verifier = Verifier::new(policy);
        let verified_result = match delegator_kel {
            Some(root) => verifier.verify_delegated_kel_stream(&receipted.raw_stream, root),
            None => verifier.verify_kel_stream(&receipted.raw_stream),
        };
        let Ok(kel_view) = verified_result else {
            // M-B: discard witness whose stream fails cryptographic verification!
            continue;
        };
        let Ok(prefix) = ControllerAid::new(kel_view.state().prefix().clone().into_static()) else {
            continue;
        };
        if prefix != gathered.subject {
            continue;
        }
        verified_candidates.push(VerifiedCandidate {
            frames: receipted.frames,
            verified: kel_view,
        });
    }

    // H-A / M-B: require at least `min_quorum` independently verified witnesses!
    if verified_candidates.len() < min_quorum.get() {
        return Err(
            if verified_candidates.is_empty() && gathered.unknown_count >= min_quorum.get() {
                KelResolutionError::NotFound
            } else {
                KelResolutionError::BackendUnavailable
            },
        );
    }

    // Fail closed with Conflict ONLY when two independently verified witnesses diverge!
    for (idx, left) in verified_candidates.iter().enumerate() {
        for right in verified_candidates.iter().skip(idx + 1) {
            let shared = left
                .verified
                .events()
                .len()
                .min(right.verified.events().len());
            for pos in 0..shared {
                if left.verified.events()[pos].coordinate().said()
                    != right.verified.events()[pos].coordinate().said()
                {
                    return Err(KelResolutionError::Conflict);
                }
            }
        }
    }

    let best = verified_candidates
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
        verified: best.verified,
        tip_said,
    })
}
