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
use std::time::Duration;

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
use tokio::time::{Sleep, sleep, timeout};

/// Page size per witness KEL / receipt range request (`64` items per page).
const KEL_PAGE_LIMIT: u16 = 64;

/// Upper bound on pages fetched for a single KEL or receipt range (`256 * 64 = 16,384`).
const MAX_KEL_PAGES: usize = 256;

/// Maximum recursive delegation hops resolved for a `dip` AID (`root -> ... -> leaf`).
const MAX_DELEGATION_DEPTH: usize = 4;

/// Default maximum concurrent CPU-bound KEL / signature verifications (`M-C`).
pub const DEFAULT_MAX_CONCURRENT_VERIFICATIONS: usize = 32;

/// Default per-witness total deadline covering all KEL + receipt pages (`M3`: prevents one
/// slow witness from holding a request for minutes).
pub const DEFAULT_WITNESS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Default short grace window after `min_quorum` witnesses answer (`M3`: lets healthy peers
/// arrive for receipt pooling & equivocation checks while bounding slow-witness latency).
pub const DEFAULT_QUORUM_GRACE: Duration = Duration::from_millis(250);

/// Verified full KEL fetched to completion from a witness quorum, carrying its complete
/// receipted CESR frames (`event` + verified pooled `rct` frames) plus any ordered
/// delegator KEL frame streams `[root, ..., immediate_delegator]` (`M5`).
pub(crate) struct ResolvedWitnessKel {
    pub(crate) frames: Vec<CesrFrame>,
    pub(crate) delegator_chain_frames: Vec<Vec<CesrFrame>>,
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

/// Zero-`dyn`, zero-`tokio::spawn` parallel quorum combinator (`M3`): polls all witness
/// futures concurrently and returns early once EITHER every witness completes OR at least
/// `min_quorum` non-fault outcomes arrive and `quorum_grace` elapses (so one stalled witness
/// can NEVER stall OOBI, TEL, or OAuth logins).
struct JoinWithQuorum<F: Future<Output = WitnessFetchOutcome>> {
    slots: Vec<Pin<Box<F>>>,
    outputs: Vec<Option<WitnessFetchOutcome>>,
    min_quorum: usize,
    quorum_grace: Duration,
    grace_timer: Option<Pin<Box<Sleep>>>,
}

impl<F: Future<Output = WitnessFetchOutcome>> JoinWithQuorum<F> {
    fn new(futures: Vec<F>, min_quorum: NonZeroUsize, quorum_grace: Duration) -> Self {
        let len = futures.len();
        let slots = futures.into_iter().map(Box::pin).collect();
        let mut outputs = Vec::with_capacity(len);
        outputs.resize_with(len, || None);
        Self {
            slots,
            outputs,
            min_quorum: min_quorum.get(),
            quorum_grace,
            grace_timer: None,
        }
    }
}

impl<F: Future<Output = WitnessFetchOutcome>> Future for JoinWithQuorum<F> {
    type Output = Vec<WitnessFetchOutcome>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_ready = true;
        let mut complete_count = 0_usize;
        let mut unknown_count = 0_usize;

        for (idx, fut) in this.slots.iter_mut().enumerate() {
            if let Some(existing) = &this.outputs[idx] {
                match existing {
                    WitnessFetchOutcome::Complete { .. } => {
                        if let Some(next) = complete_count.checked_add(1) {
                            complete_count = next;
                        }
                    }
                    WitnessFetchOutcome::UnknownSubject => {
                        if let Some(next) = unknown_count.checked_add(1) {
                            unknown_count = next;
                        }
                    }
                    WitnessFetchOutcome::Fault => {}
                }
                continue;
            }
            match fut.as_mut().poll(cx) {
                Poll::Ready(val) => {
                    match &val {
                        WitnessFetchOutcome::Complete { .. } => {
                            if let Some(next) = complete_count.checked_add(1) {
                                complete_count = next;
                            }
                        }
                        WitnessFetchOutcome::UnknownSubject => {
                            if let Some(next) = unknown_count.checked_add(1) {
                                unknown_count = next;
                            }
                        }
                        WitnessFetchOutcome::Fault => {}
                    }
                    this.outputs[idx] = Some(val);
                }
                Poll::Pending => {
                    all_ready = false;
                }
            }
        }

        if all_ready {
            let drained = this.outputs.iter_mut().filter_map(Option::take).collect();
            return Poll::Ready(drained);
        }

        let quorum_reached = complete_count >= this.min_quorum || unknown_count >= this.min_quorum;
        if quorum_reached {
            let timer = this
                .grace_timer
                .get_or_insert_with(|| Box::pin(sleep(this.quorum_grace)));
            if timer.as_mut().poll(cx).is_ready() {
                let drained = this
                    .outputs
                    .iter_mut()
                    .map(|slot| slot.take().unwrap_or(WitnessFetchOutcome::Fault))
                    .collect();
                return Poll::Ready(drained);
            }
        }

        Poll::Pending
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
/// for both KEL frames and witness-signed receipts, with bounded per-witness deadlines,
/// early quorum completion (`M3`), and bounded verification concurrency (`M-C`).
pub struct WitnessPoolClient<Id: MeshIdentity + 'static> {
    witnesses: Vec<RemoteRef<WitnessIngress, Id>>,
    min_quorum: NonZeroUsize,
    per_witness_timeout: Duration,
    quorum_grace: Duration,
    verification_gate: Arc<Semaphore>,
}

impl<Id: MeshIdentity + 'static> Clone for WitnessPoolClient<Id> {
    fn clone(&self) -> Self {
        Self {
            witnesses: self.witnesses.clone(),
            min_quorum: self.min_quorum,
            per_witness_timeout: self.per_witness_timeout,
            quorum_grace: self.quorum_grace,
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
            per_witness_timeout: DEFAULT_WITNESS_FETCH_TIMEOUT,
            quorum_grace: DEFAULT_QUORUM_GRACE,
            verification_gate: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_VERIFICATIONS)),
        }
    }

    /// Override the per-witness total fetch deadline and post-quorum grace period (`M3`).
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        per_witness_timeout: Duration,
        quorum_grace: Duration,
    ) -> Self {
        self.per_witness_timeout = per_witness_timeout;
        self.quorum_grace = quorum_grace;
        self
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
        let per_witness_timeout = self.per_witness_timeout;
        let fetches: Vec<_> = self
            .witnesses
            .iter()
            .map(|witness| {
                fetch_single_witness_bounded(
                    witness.clone(),
                    subject.clone(),
                    limit,
                    per_witness_timeout,
                )
            })
            .collect();
        let outcomes = JoinWithQuorum::new(fetches, self.min_quorum, self.quorum_grace).await;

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

async fn fetch_single_witness_bounded<Id: MeshIdentity + 'static>(
    witness: RemoteRef<WitnessIngress, Id>,
    subject: ControllerAid,
    limit: KelRangeLimit,
    deadline: Duration,
) -> WitnessFetchOutcome {
    match timeout(deadline, fetch_single_witness(witness, subject, limit)).await {
        Ok(outcome) => outcome,
        Err(_elapsed) => WitnessFetchOutcome::Fault,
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

/// Inspect valid genesis (`icp`/`dip`) frames across all witness candidates matching
/// `subject` (`M2`: skips any faulty witness starting with non-inception frames like `ixn`
/// or `drt`, and selects the majority-agreed delegator if a faulty witness injects a spoof).
fn detect_delegator_aid(
    subject: &ControllerAid,
    kel_candidates: &[Vec<CesrFrame>],
) -> Option<ControllerAid> {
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
            // M2: Ignore faulty non-inception first frames (`ixn`/`rot`/`drt`).
            KeriEvent::Rotation(_)
            | KeriEvent::DelegatedRotation(_)
            | KeriEvent::Interaction(_) => {}
        }
    }

    let best_delegator = delegator_votes.into_iter().max_by_key(|(_, votes)| *votes);
    match best_delegator {
        Some((aid, votes)) if votes >= root_votes => Some(aid),
        _ => None,
    }
}

fn verify_delegation_stack(
    mut stack: Vec<GatheredSubjectCandidates>,
    min_quorum: NonZeroUsize,
) -> Result<ResolvedWitnessKel, KelResolutionError> {
    let mut parent: Option<ResolvedWitnessKel> = None;
    let mut delegator_chain_frames: Vec<Vec<CesrFrame>> = Vec::new();
    while let Some(gathered) = stack.pop() {
        let mut resolved = select_quorum_verified_kel(
            &gathered,
            parent.as_ref().map(|entry| &entry.verified),
            min_quorum,
        )?;
        if let Some(prev) = parent.take() {
            delegator_chain_frames.push(prev.frames);
        }
        resolved
            .delegator_chain_frames
            .clone_from(&delegator_chain_frames);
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
        delegator_chain_frames: Vec::new(),
        verified: best.verified,
        tip_said,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use selo_core::{
        InceptionConfig, KeyAlgorithm, SecretSeed, SoftwareCustody, delegate_incept, incept,
        interact,
    };

    fn test_custody(seed_byte: u8) -> Result<SoftwareCustody, Box<dyn std::error::Error>> {
        let mut seed = [seed_byte; 32];
        Ok(SoftwareCustody::from_seed(
            KeyAlgorithm::Ed25519,
            SecretSeed::from_bytes(&mut seed)?,
        )?)
    }

    async fn delayed_unknown(delay: Duration) -> WitnessFetchOutcome {
        tokio::time::sleep(delay).await;
        WitnessFetchOutcome::UnknownSubject
    }

    #[test]
    fn detect_delegator_ignores_faulty_first_witness_non_inception_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_c = test_custody(0x31)?;
        let root = incept(&root_c, &InceptionConfig::from_custody(&root_c)?)?;
        let del_c = test_custody(0x32)?;
        let del = delegate_incept(
            root.aid.clone(),
            &del_c,
            &InceptionConfig::from_custody(&del_c)?,
        )?;
        let root_kel_0 = Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(root.inception_frame.as_bytes())?;
        let anchor = interact(
            &root.controller,
            &root_c,
            &root_kel_0,
            vec![del.anchor_seal.clone()],
        )?;
        let root_stream = [
            root.inception_frame.as_bytes(),
            anchor.interaction_frame.as_bytes(),
        ]
        .concat();
        let root_kel_1 =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&root_stream)?;
        let del_kel_0 = Verifier::new(VerificationPolicy::standard())
            .verify_delegated_kel_stream(del.inception_frame.as_bytes(), &root_kel_1)?;
        let del_ixn = interact(&del.controller, &del_c, &del_kel_0, Vec::new())?;

        // M2: Faulty witness 0 starts with the delegate's sn=1 `ixn` instead of `dip`!
        let del_aid = ControllerAid::new(del.aid.as_identifier().clone())?;
        let candidates = vec![vec![del_ixn.interaction_frame], vec![del.inception_frame]];
        assert_eq!(detect_delegator_aid(&del_aid, &candidates), Some(root.aid));
        Ok(())
    }

    #[test]
    fn byzantine_witness_discarded_and_divergent_verified_histories_conflict()
    -> Result<(), Box<dyn std::error::Error>> {
        let c = test_custody(0x33)?;
        let incepted = incept(&c, &InceptionConfig::from_custody(&c)?)?;
        let kel0 = Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(incepted.inception_frame.as_bytes())?;
        let ixn_a = interact(&incepted.controller, &c, &kel0, Vec::new())?;
        let seal_said = keri_events::Said::from_matter(cesr::crypto::digest(
            cesr::core::matter::code::DigestCode::Blake3_256,
            b"fork-seal",
        )?);
        let ixn_b = interact(
            &incepted.controller,
            &c,
            &kel0,
            vec![keri_events::Seal::Digest { d: seal_said }],
        )?;

        // M-B part 1: Corrupt witness 0 discarded; honest witnesses 1 & 2 satisfy quorum 2!
        let corrupt_frame = CesrFrame::new(bytes::Bytes::from_static(b"not-a-valid-cesr-frame"))?;
        let gathered_with_byzantine = GatheredSubjectCandidates {
            subject: incepted.aid.clone(),
            kel_candidates: vec![
                vec![corrupt_frame],
                vec![
                    incepted.inception_frame.clone(),
                    ixn_a.interaction_frame.clone(),
                ],
                vec![
                    incepted.inception_frame.clone(),
                    ixn_a.interaction_frame.clone(),
                ],
            ],
            pooled_receipts: Vec::new(),
            unknown_count: 0,
        };
        let ok = select_quorum_verified_kel(
            &gathered_with_byzantine,
            None,
            NonZeroUsize::new(2).ok_or("nz")?,
        )
        .map_err(|err| format!("unexpected quorum error: {err:?}"))?;
        assert_eq!(ok.verified.state().sn().value(), 1);

        // M-B part 2: Two independently verified witnesses diverging at sn=1 -> Conflict!
        let gathered_conflict = GatheredSubjectCandidates {
            subject: incepted.aid,
            kel_candidates: vec![
                vec![incepted.inception_frame.clone(), ixn_a.interaction_frame],
                vec![incepted.inception_frame, ixn_b.interaction_frame],
            ],
            pooled_receipts: Vec::new(),
            unknown_count: 0,
        };
        let err =
            select_quorum_verified_kel(&gathered_conflict, None, NonZeroUsize::new(2).ok_or("nz")?)
                .err();
        assert_eq!(err, Some(KelResolutionError::Conflict));
        Ok(())
    }

    #[tokio::test]
    async fn slow_witness_does_not_stall_quorum_past_grace_period()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = tokio::time::Instant::now();
        let outcomes = JoinWithQuorum::new(
            vec![
                delayed_unknown(Duration::from_millis(5)),
                delayed_unknown(Duration::from_millis(5)),
                delayed_unknown(Duration::from_secs(10)),
            ],
            NonZeroUsize::new(2).ok_or("nz")?,
            Duration::from_millis(60),
        )
        .await;
        // M3: Must complete shortly after quorum + 60ms grace, NOT wait 10s for slow witness!
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(outcomes.len(), 3);
        let unknown_count = outcomes
            .iter()
            .filter(|o| matches!(o, WitnessFetchOutcome::UnknownSubject))
            .count();
        assert_eq!(unknown_count, 2);
        Ok(())
    }
}
