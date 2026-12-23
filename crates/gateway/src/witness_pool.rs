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

#[derive(Clone)]
enum WitnessFetchOutcome {
    Complete {
        kel_frames: Vec<CesrFrame>,
        receipts: Vec<CesrFrame>,
    },
    UnknownSubject,
    Fault,
}

#[derive(Clone)]
struct GatheredSubjectCandidates {
    subject: ControllerAid,
    kel_candidates: Vec<Vec<CesrFrame>>,
    pooled_receipts: Vec<CesrFrame>,
    unknown_count: usize,
}

impl GatheredSubjectCandidates {
    fn from_outcomes(subject: &ControllerAid, outcomes: Vec<WitnessFetchOutcome>) -> Self {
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
        Self {
            subject: subject.clone(),
            kel_candidates,
            pooled_receipts,
            unknown_count,
        }
    }
}

enum GatherProgress {
    Partial(Vec<WitnessFetchOutcome>),
    Done(Vec<WitnessFetchOutcome>),
}

/// Resumable zero-`dyn`, zero-`tokio::spawn` parallel quorum gatherer:
/// - First yields `Partial` once `complete >= min_quorum` or `unknown >= min_quorum` AND
///   `quorum_grace` elapses, WITHOUT dropping still-pending witness futures.
/// - If cryptographic verification on `Partial` falls short of `min_quorum` (e.g., a fast
///   corrupt witness was discarded) or `toad` (e.g., `toad = 3` > `min_quorum = 2`), calling
///   [`Self::next_progress`] again keeps waiting for remaining witnesses (up to each
///   witness's `per_witness_timeout`) and yields on each newly completed witness until either
///   verification succeeds or every witness finishes (`Done`).
struct WitnessGatherer<F: Future<Output = WitnessFetchOutcome>> {
    slots: Vec<Pin<Box<F>>>,
    outputs: Vec<Option<WitnessFetchOutcome>>,
    min_quorum: usize,
    quorum_grace: Duration,
    grace_timer: Option<Pin<Box<Sleep>>>,
    grace_emitted: bool,
    emitted_ready_count: usize,
}

impl<F: Future<Output = WitnessFetchOutcome>> WitnessGatherer<F> {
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
            grace_emitted: false,
            emitted_ready_count: 0,
        }
    }

    fn snapshot_outcomes(&self) -> Vec<WitnessFetchOutcome> {
        self.outputs.iter().filter_map(Clone::clone).collect()
    }

    fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<GatherProgress> {
        let mut ready_count = 0_usize;
        let mut complete_count = 0_usize;
        let mut unknown_count = 0_usize;

        for (idx, fut) in self.slots.iter_mut().enumerate() {
            if self.outputs[idx].is_none()
                && let Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                self.outputs[idx] = Some(val);
            }
            if let Some(existing) = &self.outputs[idx] {
                if let Some(next) = ready_count.checked_add(1) {
                    ready_count = next;
                }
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
            }
        }

        if ready_count == self.slots.len() {
            self.emitted_ready_count = ready_count;
            return Poll::Ready(GatherProgress::Done(self.snapshot_outcomes()));
        }

        if self.grace_emitted {
            if ready_count > self.emitted_ready_count {
                self.emitted_ready_count = ready_count;
                return Poll::Ready(GatherProgress::Partial(self.snapshot_outcomes()));
            }
            return Poll::Pending;
        }

        let quorum_reached = complete_count >= self.min_quorum || unknown_count >= self.min_quorum;
        if quorum_reached {
            let timer = self
                .grace_timer
                .get_or_insert_with(|| Box::pin(sleep(self.quorum_grace)));
            if timer.as_mut().poll(cx).is_ready() {
                self.grace_emitted = true;
                self.emitted_ready_count = ready_count;
                return Poll::Ready(GatherProgress::Partial(self.snapshot_outcomes()));
            }
        }

        Poll::Pending
    }

    fn next_progress(&mut self) -> NextGatherProgress<'_, F> {
        NextGatherProgress { gatherer: self }
    }
}

struct NextGatherProgress<'a, F: Future<Output = WitnessFetchOutcome>> {
    gatherer: &'a mut WitnessGatherer<F>,
}

impl<F: Future<Output = WitnessFetchOutcome>> Future for NextGatherProgress<'_, F> {
    type Output = GatherProgress;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.gatherer.poll_progress(cx)
    }
}

/// Drive a resumable [`WitnessGatherer`] with verification-gated early exit:
/// - Returns early on `Partial` ONLY when `verify_candidates` succeeds (quorum verified AND
///   `toad` satisfied), detects `Conflict`, or confirms `min_quorum` `UnknownSubject` replies.
/// - Otherwise resumes waiting for remaining witnesses (up to their `per_witness_timeout`)
///   so `toad > min_quorum` (e.g., `toad = 3` in a 3-witness pool) and fast-corrupt-witness
///   scenarios never falsely fail while healthy witnesses are still in flight.
async fn resolve_with_resumable_gatherer<F, VerifyFn, VerifyFut>(
    subject: &ControllerAid,
    gatherer: &mut WitnessGatherer<F>,
    min_quorum: NonZeroUsize,
    mut verify_candidates: VerifyFn,
) -> Result<ResolvedWitnessKel, KelResolutionError>
where
    F: Future<Output = WitnessFetchOutcome>,
    VerifyFn: FnMut(GatheredSubjectCandidates) -> VerifyFut,
    VerifyFut: Future<Output = Result<ResolvedWitnessKel, KelResolutionError>>,
{
    loop {
        let progress = gatherer.next_progress().await;
        let is_done = matches!(progress, GatherProgress::Done(_));
        let outcomes = match progress {
            GatherProgress::Partial(v) | GatherProgress::Done(v) => v,
        };
        let batch = GatheredSubjectCandidates::from_outcomes(subject, outcomes);

        if batch.kel_candidates.is_empty() {
            if batch.unknown_count >= min_quorum.get() {
                return Err(KelResolutionError::NotFound);
            }
            if is_done {
                return Err(KelResolutionError::BackendUnavailable);
            }
            continue;
        }

        match verify_candidates(batch).await {
            Ok(resolved) => return Ok(resolved),
            Err(KelResolutionError::Conflict) => return Err(KelResolutionError::Conflict),
            Err(KelResolutionError::Overloaded) => return Err(KelResolutionError::Overloaded),
            Err(err) if is_done => return Err(err),
            Err(KelResolutionError::NotFound | KelResolutionError::BackendUnavailable) => {
                // Keep waiting for slower witnesses (e.g., `toad = 3` or discarded corrupt peer).
            }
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
/// for both KEL frames and witness-signed receipts, with bounded per-witness deadlines,
/// verification-gated early quorum completion, and bounded verification concurrency (`M-C`).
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

    fn start_gatherer(
        &self,
        subject: &ControllerAid,
    ) -> Result<
        WitnessGatherer<impl Future<Output = WitnessFetchOutcome> + use<Id>>,
        KelResolutionError,
    > {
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
        Ok(WitnessGatherer::new(
            fetches,
            self.min_quorum,
            self.quorum_grace,
        ))
    }

    /// Resolve `subject`'s complete witness-verified KEL (including pooled witness receipts
    /// for `toad >= 1`, verification-gated early quorum completion, and automatic iterative
    /// resolution of `dip` delegator chains up to depth `MAX_DELEGATION_DEPTH`).
    pub(crate) async fn resolve_verified_kel(
        &self,
        subject: &ControllerAid,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let mut stack =
            gather_delegation_chain(subject, self.min_quorum, |aid| self.start_gatherer(aid))
                .await?;

        let mut parent: Option<ResolvedWitnessKel> = None;
        let mut delegator_chain_frames: Vec<Vec<CesrFrame>> = Vec::new();
        while let Some(DelegationLayer {
            subject: layer_subject,
            mut gatherer,
        }) = stack.pop()
        {
            let parent_kel = parent.as_ref().map(|entry| entry.verified.clone());
            let mut resolved = self
                .verify_from_started_gatherer(&layer_subject, &mut gatherer, parent_kel)
                .await?;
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

    async fn verify_from_started_gatherer<F>(
        &self,
        subject: &ControllerAid,
        gatherer: &mut WitnessGatherer<F>,
        delegator_kel: Option<VerifiedKel>,
    ) -> Result<ResolvedWitnessKel, KelResolutionError>
    where
        F: Future<Output = WitnessFetchOutcome>,
    {
        // First check the already-collected snapshot held in `gatherer` before polling more!
        let initial_outcomes = gatherer.snapshot_outcomes();
        let initial_done = initial_outcomes.len() == gatherer.slots.len();
        if !initial_outcomes.is_empty() {
            let initial_gathered =
                GatheredSubjectCandidates::from_outcomes(subject, initial_outcomes);
            if !initial_gathered.kel_candidates.is_empty() {
                let min_quorum = self.min_quorum;
                let parent = delegator_kel.clone();
                match self
                    .run_bounded(move || {
                        select_quorum_verified_kel(&initial_gathered, parent.as_ref(), min_quorum)
                    })
                    .await?
                {
                    Ok(resolved) => return Ok(resolved),
                    Err(KelResolutionError::Conflict) => return Err(KelResolutionError::Conflict),
                    Err(err) if initial_done => return Err(err),
                    Err(_) => {}
                }
            } else if initial_done {
                return Err(if initial_gathered.unknown_count >= self.min_quorum.get() {
                    KelResolutionError::NotFound
                } else {
                    KelResolutionError::BackendUnavailable
                });
            }
        }

        let min_quorum = self.min_quorum;
        resolve_with_resumable_gatherer(subject, gatherer, min_quorum, |gathered| {
            let parent = delegator_kel.clone();
            async move {
                self.run_bounded(move || {
                    select_quorum_verified_kel(&gathered, parent.as_ref(), min_quorum)
                })
                .await?
            }
        })
        .await
    }

    /// Resolve a delegated `subject`'s KEL explicitly against a caller-supplied `delegator_kel`.
    pub(crate) async fn resolve_verified_delegated_kel(
        &self,
        subject: &ControllerAid,
        delegator_kel: VerifiedKel,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let mut gatherer = self.start_gatherer(subject)?;
        let min_quorum = self.min_quorum;
        resolve_with_resumable_gatherer(subject, &mut gatherer, min_quorum, |gathered| {
            let parent = delegator_kel.clone();
            async move {
                self.run_bounded(move || {
                    select_quorum_verified_kel(&gathered, Some(&parent), min_quorum)
                })
                .await?
            }
        })
        .await
    }
}

struct DelegationLayer<F: Future<Output = WitnessFetchOutcome>> {
    subject: ControllerAid,
    gatherer: WitnessGatherer<F>,
}

/// Walk `dip` delegator hops from `subject` up to `MAX_DELEGATION_DEPTH`, returning each
/// layer's live [`WitnessGatherer`] (without dropping pending witnesses) and failing closed
/// with [`KelResolutionError::Conflict`] on cycles or chains exceeding `MAX_DELEGATION_DEPTH`
/// without reaching a [`GenesisKind::Root`].
async fn gather_delegation_chain<F, Start>(
    subject: &ControllerAid,
    min_quorum: NonZeroUsize,
    mut start_gatherer: Start,
) -> Result<Vec<DelegationLayer<F>>, KelResolutionError>
where
    F: Future<Output = WitnessFetchOutcome>,
    Start: FnMut(&ControllerAid) -> Result<WitnessGatherer<F>, KelResolutionError>,
{
    let mut stack = Vec::new();
    let mut visited: BTreeSet<ControllerAid> = BTreeSet::new();
    let mut current = subject.clone();
    let mut reached_root = false;

    for _depth in 0..=MAX_DELEGATION_DEPTH {
        if !visited.insert(current.clone()) {
            return Err(KelResolutionError::Conflict);
        }
        let mut gatherer = start_gatherer(&current)?;
        // Peek genesis frames without dropping pending witnesses so `toad > min_quorum`
        // and fast-corrupt witnesses can still resume waiting during verification!
        let next_delegator = loop {
            let progress = gatherer.next_progress().await;
            let is_done = matches!(progress, GatherProgress::Done(_));
            let outcomes = match progress {
                GatherProgress::Partial(v) | GatherProgress::Done(v) => v,
            };
            let batch = GatheredSubjectCandidates::from_outcomes(&current, outcomes);
            if batch.kel_candidates.is_empty() {
                if batch.unknown_count >= min_quorum.get() {
                    return Err(KelResolutionError::NotFound);
                }
                if is_done {
                    return Err(KelResolutionError::BackendUnavailable);
                }
                continue;
            }
            match inspect_genesis_kind(&current, &batch.kel_candidates) {
                GenesisKind::Delegated(delegator) => break Some(delegator),
                GenesisKind::Root => break None,
                GenesisKind::Indeterminate if is_done => {
                    return Err(KelResolutionError::BackendUnavailable);
                }
                GenesisKind::Indeterminate => {}
            }
        };
        stack.push(DelegationLayer {
            subject: current.clone(),
            gatherer,
        });
        if let Some(delegator) = next_delegator {
            current = delegator;
        } else {
            reached_root = true;
            break;
        }
    }

    if !reached_root {
        return Err(KelResolutionError::Conflict);
    }
    Ok(stack)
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

#[derive(Clone, Debug, Eq, PartialEq)]
enum GenesisKind {
    Root,
    Delegated(ControllerAid),
    Indeterminate,
}

/// Inspect valid genesis (`icp`/`dip`) frames across all witness candidates matching
/// `subject` (`M2`: skips any faulty witness starting with non-inception frames like `ixn`
/// or `drt`, and selects the majority-agreed genesis kind if a faulty witness injects a spoof).
fn inspect_genesis_kind(subject: &ControllerAid, kel_candidates: &[Vec<CesrFrame>]) -> GenesisKind {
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
    use bytes::Bytes;
    use cesr::core::primitives::Number;
    use cesr_stream::group::WitnessIdxSigs;
    use keri_codec::Serialize as _;
    use keri_events::Receipt;
    use selo_core::{
        InceptionConfig, KeyAlgorithm, KeyTransferability, SecretSeed, Signer as _,
        SoftwareCustody, SoftwareKeyPair, delegate_incept, incept, interact,
    };

    fn test_custody(seed_byte: u8) -> Result<SoftwareCustody, Box<dyn std::error::Error>> {
        let mut seed = [seed_byte; 32];
        Ok(SoftwareCustody::from_seed(
            KeyAlgorithm::Ed25519,
            SecretSeed::from_bytes(&mut seed)?,
        )?)
    }

    async fn delayed_outcome(delay: Duration, outcome: WitnessFetchOutcome) -> WitnessFetchOutcome {
        tokio::time::sleep(delay).await;
        outcome
    }

    fn sign_witness_receipt(
        witness_seed: u8,
        witness_index: u32,
        kel_frame: &CesrFrame,
    ) -> Result<(selo_core::InfraNodeAid, CesrFrame), Box<dyn std::error::Error>> {
        let mut seed = [witness_seed; 32];
        let kp = SoftwareKeyPair::from_seed_with_transferability(
            KeyAlgorithm::Ed25519,
            KeyTransferability::NonTransferable,
            SecretSeed::from_bytes(&mut seed)?,
        )?;
        let witness_aid = selo_bombay::bootstrap_infra_node_aid(&kp)?;
        let parsed = Verifier::new(VerificationPolicy::standard())
            .parse_event_frame(kel_frame.shared().clone())?;
        let sig = kp.sign_indexed(parsed.body(), witness_index, None)?;
        let body = Receipt::new(
            parsed.event().prefix().clone().into_static(),
            Number::new(parsed.event().sn().value()),
            parsed.event().said().clone().into_static(),
        )
        .serialize()?;
        let indexed = WitnessIdxSigs::from_indexed_signatures(std::slice::from_ref(&sig))?;
        let message = body.frame_v1(None, Some(&indexed), None)?;
        Ok((witness_aid, CesrFrame::new(Bytes::from(message))?))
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
        assert_eq!(
            inspect_genesis_kind(&del_aid, &candidates),
            GenesisKind::Delegated(root.aid)
        );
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies toad=3 waiting past grace, fast-corrupt witness immunity, and early exit when quorum + toad are satisfied"
    )]
    async fn toad_3_waits_past_grace_for_third_witness_and_corrupt_witness_cannot_hijack_grace()
    -> Result<(), Box<dyn std::error::Error>> {
        let make_witness_aid =
            |seed_byte: u8| -> Result<selo_core::InfraNodeAid, Box<dyn std::error::Error>> {
                let mut seed = [seed_byte; 32];
                let kp = SoftwareKeyPair::from_seed_with_transferability(
                    KeyAlgorithm::Ed25519,
                    KeyTransferability::NonTransferable,
                    SecretSeed::from_bytes(&mut seed)?,
                )?;
                Ok(selo_bombay::bootstrap_infra_node_aid(&kp)?)
            };
        let w1 = make_witness_aid(0xA1)?;
        let w2 = make_witness_aid(0xA2)?;
        let w3 = make_witness_aid(0xA3)?;

        // Case 1 (Round-4 Medium): `toad = 3` (Toad::ample for 3 witnesses) with `min_quorum = 2`
        // and witness 3 arriving at 150ms (> 40ms grace!). Early check fails `toad = 3`, resumes
        // waiting for witness 3, pools all 3 receipts, and SUCCEEDS!
        let c3 = test_custody(0x38)?;
        let cfg3 = InceptionConfig::from_custody(&c3)?.with_witnesses(
            vec![
                w1.as_basic_prefix().clone(),
                w2.as_basic_prefix().clone(),
                w3.as_basic_prefix().clone(),
            ],
            Some(3),
        );
        let icp3 = incept(&c3, &cfg3)?;
        let (_, r1) = sign_witness_receipt(0xA1, 0, &icp3.inception_frame)?;
        let (_, r2) = sign_witness_receipt(0xA2, 1, &icp3.inception_frame)?;
        let (_, r3) = sign_witness_receipt(0xA3, 2, &icp3.inception_frame)?;

        let quorum = NonZeroUsize::new(2).ok_or("nz")?;
        let mut gatherer_toad3 = WitnessGatherer::new(
            vec![
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp3.inception_frame.clone()],
                        receipts: vec![r1],
                    },
                ),
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp3.inception_frame.clone()],
                        receipts: vec![r2],
                    },
                ),
                delayed_outcome(
                    Duration::from_millis(150),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp3.inception_frame.clone()],
                        receipts: vec![r3],
                    },
                ),
            ],
            quorum,
            Duration::from_millis(40),
        );
        let resolved_toad3 = resolve_with_resumable_gatherer(
            &icp3.aid,
            &mut gatherer_toad3,
            quorum,
            |gathered| async move { select_quorum_verified_kel(&gathered, None, quorum) },
        )
        .await
        .map_err(|err| format!("toad=3 should wait for 3rd witness: {err:?}"))?;
        assert_eq!(
            resolved_toad3.verified.state().witness_threshold().value(),
            3
        );

        // Case 2: Fast corrupt witness 0 (5ms) + fast honest witness 1 (5ms) + slower honest
        // witness 2 (150ms > 40ms grace!). Corrupt witness 0 cannot hijack grace and drop w2!
        let c0 = test_custody(0x39)?;
        let icp0 = incept(&c0, &InceptionConfig::from_custody(&c0)?)?;
        let corrupt = CesrFrame::new(bytes::Bytes::from_static(b"corrupt-payload"))?;
        let mut gatherer_corrupt = WitnessGatherer::new(
            vec![
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![corrupt],
                        receipts: Vec::new(),
                    },
                ),
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp0.inception_frame.clone()],
                        receipts: Vec::new(),
                    },
                ),
                delayed_outcome(
                    Duration::from_millis(150),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp0.inception_frame.clone()],
                        receipts: Vec::new(),
                    },
                ),
            ],
            quorum,
            Duration::from_millis(40),
        );
        let resolved_corrupt = resolve_with_resumable_gatherer(
            &icp0.aid,
            &mut gatherer_corrupt,
            quorum,
            |gathered| async move { select_quorum_verified_kel(&gathered, None, quorum) },
        )
        .await
        .map_err(|err| format!("corrupt peer must not prevent waiting for honest w2: {err:?}"))?;
        assert_eq!(resolved_corrupt.verified.state().sn().value(), 0);

        // Case 3 (M3): 2 fast honest witnesses satisfy quorum + toad=0 while 3rd stalls 10s ->
        // returns early right after 40ms grace (< 500ms)!
        let start = tokio::time::Instant::now();
        let mut gatherer_stalled = WitnessGatherer::new(
            vec![
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp0.inception_frame.clone()],
                        receipts: Vec::new(),
                    },
                ),
                delayed_outcome(
                    Duration::from_millis(5),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp0.inception_frame.clone()],
                        receipts: Vec::new(),
                    },
                ),
                delayed_outcome(
                    Duration::from_secs(10),
                    WitnessFetchOutcome::Complete {
                        kel_frames: vec![icp0.inception_frame],
                        receipts: Vec::new(),
                    },
                ),
            ],
            quorum,
            Duration::from_millis(40),
        );
        let resolved_fast = resolve_with_resumable_gatherer(
            &icp0.aid,
            &mut gatherer_stalled,
            quorum,
            |gathered| async move { select_quorum_verified_kel(&gathered, None, quorum) },
        )
        .await
        .map_err(|err| format!("fast quorum should succeed early: {err:?}"))?;
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(resolved_fast.verified.state().sn().value(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn delegation_chain_exceeding_max_depth_fails_closed_with_conflict()
    -> Result<(), Box<dyn std::error::Error>> {
        // Build a 6-AID chain (`root -> d1 -> d2 -> d3 -> d4 -> d5`: 5 delegation hops > MAX_DELEGATION_DEPTH = 4).
        let root_c = test_custody(0xB0)?;
        let root = incept(&root_c, &InceptionConfig::from_custody(&root_c)?)?;
        let mut frames_by_aid: BTreeMap<ControllerAid, CesrFrame> = BTreeMap::new();
        let _ = frames_by_aid.insert(root.aid.clone(), root.inception_frame);

        let mut parent_aid = root.aid;
        for hop in 1_u8..=5 {
            let child_c = test_custody(0xB0_u8.wrapping_add(hop))?;
            let child = delegate_incept(
                parent_aid,
                &child_c,
                &InceptionConfig::from_custody(&child_c)?,
            )?;
            let child_aid = ControllerAid::new(child.aid.as_identifier().clone())?;
            let _ = frames_by_aid.insert(child_aid.clone(), child.inception_frame);
            parent_aid = child_aid;
        }

        let quorum = NonZeroUsize::new(1).ok_or("nz")?;
        let err = gather_delegation_chain(&parent_aid, quorum, |aid| {
            let frame = frames_by_aid.get(aid).cloned();
            let fut = delayed_outcome(
                Duration::ZERO,
                match frame {
                    Some(f) => WitnessFetchOutcome::Complete {
                        kel_frames: vec![f],
                        receipts: Vec::new(),
                    },
                    None => WitnessFetchOutcome::UnknownSubject,
                },
            );
            Ok(WitnessGatherer::new(vec![fut], quorum, Duration::ZERO))
        })
        .await
        .err();
        assert_eq!(err, Some(KelResolutionError::Conflict));
        Ok(())
    }
}
