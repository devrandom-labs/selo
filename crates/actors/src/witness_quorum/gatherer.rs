//! Resumable zero-`dyn`, zero-`tokio::spawn` witness quorum gatherer and iterative
//! delegation-chain walker.

use std::collections::BTreeSet;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bombay::remote::{MeshIdentity, RemoteCallError, RemoteRef};
use selo_bombay::{KelRangeLimit, KelRangeQuery, RangeCompleteness, WitnessRefusal};
use selo_core::{CesrFrame, ControllerAid, SequenceNo};
use tokio::time::{Sleep, sleep, timeout};

use super::verify::{GenesisKind, inspect_genesis_kind};
use super::{KelResolutionError, ResolvedWitnessKel, WitnessTailStatus};
use crate::WitnessIngress;

/// Upper bound on pages fetched for a single KEL or receipt range (`256 * 64 = 16,384`).
pub(super) const MAX_KEL_PAGES: usize = 256;

/// Maximum recursive delegation hops resolved for a `dip` AID (`root -> ... -> leaf`).
pub(super) const MAX_DELEGATION_DEPTH: usize = 4;

#[derive(Clone)]
pub(super) enum WitnessFetchOutcome {
    Complete {
        kel_frames: Vec<CesrFrame>,
        receipts: Vec<CesrFrame>,
    },
    UnknownSubject,
    Fault,
}

#[derive(Clone)]
pub(super) struct GatheredSubjectCandidates {
    pub(super) subject: ControllerAid,
    pub(super) kel_candidates: Vec<Vec<CesrFrame>>,
    pub(super) pooled_receipts: Vec<CesrFrame>,
    pub(super) unknown_count: usize,
}

impl GatheredSubjectCandidates {
    pub(super) fn from_outcomes(
        subject: &ControllerAid,
        outcomes: Vec<WitnessFetchOutcome>,
        seeded_receipts: &[CesrFrame],
    ) -> Self {
        let mut kel_candidates = Vec::new();
        let mut pooled_receipts = seeded_receipts.to_vec();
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

pub(super) enum GatherProgress {
    Partial(Vec<WitnessFetchOutcome>),
    Done(Vec<WitnessFetchOutcome>),
}

/// Resumable parallel gatherer polling every witness future without dropping slow peers.
pub(super) struct WitnessGatherer<F: Future<Output = WitnessFetchOutcome>> {
    pub(super) slots: Vec<Pin<Box<F>>>,
    outputs: Vec<Option<WitnessFetchOutcome>>,
    min_quorum: usize,
    quorum_grace: Duration,
    grace_timer: Option<Pin<Box<Sleep>>>,
    grace_emitted: bool,
    emitted_ready_count: usize,
}

impl<F: Future<Output = WitnessFetchOutcome>> WitnessGatherer<F> {
    pub(super) fn new(futures: Vec<F>, min_quorum: NonZeroUsize, quorum_grace: Duration) -> Self {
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

    pub(super) fn snapshot_outcomes(&self) -> Vec<WitnessFetchOutcome> {
        self.outputs.iter().filter_map(Clone::clone).collect()
    }

    pub(super) fn all_complete(&self) -> bool {
        self.outputs.iter().all(Option::is_some)
    }

    fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<GatherProgress> {
        let counts = self.advance_slots(cx);
        if counts.ready == self.slots.len() {
            self.emitted_ready_count = counts.ready;
            return Poll::Ready(GatherProgress::Done(self.snapshot_outcomes()));
        }
        if self.grace_emitted {
            if counts.ready > self.emitted_ready_count {
                self.emitted_ready_count = counts.ready;
                return Poll::Ready(GatherProgress::Partial(self.snapshot_outcomes()));
            }
            return Poll::Pending;
        }
        let quorum_reached =
            counts.complete >= self.min_quorum || counts.unknown >= self.min_quorum;
        if quorum_reached {
            let timer = self
                .grace_timer
                .get_or_insert_with(|| Box::pin(sleep(self.quorum_grace)));
            if timer.as_mut().poll(cx).is_ready() {
                self.grace_emitted = true;
                self.emitted_ready_count = counts.ready;
                return Poll::Ready(GatherProgress::Partial(self.snapshot_outcomes()));
            }
        }
        Poll::Pending
    }

    fn advance_slots(&mut self, cx: &mut Context<'_>) -> SlotCounts {
        let mut counts = SlotCounts::default();
        for (idx, fut) in self.slots.iter_mut().enumerate() {
            if self.outputs[idx].is_none()
                && let Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                self.outputs[idx] = Some(val);
            }
            if let Some(existing) = &self.outputs[idx] {
                counts.record(existing);
            }
        }
        counts
    }

    pub(super) fn next_progress(&mut self) -> NextGatherProgress<'_, F> {
        NextGatherProgress { gatherer: self }
    }
}

#[derive(Default)]
struct SlotCounts {
    ready: usize,
    complete: usize,
    unknown: usize,
}

impl SlotCounts {
    fn record(&mut self, outcome: &WitnessFetchOutcome) {
        if let Some(next) = self.ready.checked_add(1) {
            self.ready = next;
        }
        match outcome {
            WitnessFetchOutcome::Complete { .. } => {
                if let Some(next) = self.complete.checked_add(1) {
                    self.complete = next;
                }
            }
            WitnessFetchOutcome::UnknownSubject => {
                if let Some(next) = self.unknown.checked_add(1) {
                    self.unknown = next;
                }
            }
            WitnessFetchOutcome::Fault => {}
        }
    }
}

pub(super) struct NextGatherProgress<'a, F: Future<Output = WitnessFetchOutcome>> {
    gatherer: &'a mut WitnessGatherer<F>,
}

impl<F: Future<Output = WitnessFetchOutcome>> Future for NextGatherProgress<'_, F> {
    type Output = GatherProgress;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.gatherer.poll_progress(cx)
    }
}

/// Drive a resumable [`WitnessGatherer`] with verification-gated early exit (`R3-H2`):
/// - Returns early on `Partial` ONLY when `verify_candidates` succeeds with
///   [`WitnessTailStatus::Clean`] (no unresolved authenticated tail that slower witnesses
///   could still complete), detects `Conflict`, or confirms `min_quorum` `UnknownSubject`
///   replies.
/// - When `verify_candidates` returns [`WitnessTailStatus::PendingTail`], keeps polling
///   every remaining witness until the tail resolves to `Clean` or all witnesses finish.
pub(super) async fn resolve_with_resumable_gatherer<F, VerifyFn, VerifyFut>(
    subject: &ControllerAid,
    gatherer: &mut WitnessGatherer<F>,
    min_quorum: NonZeroUsize,
    seeded_receipts: &[CesrFrame],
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
        let batch = GatheredSubjectCandidates::from_outcomes(subject, outcomes, seeded_receipts);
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
            Ok(resolved) if resolved.tail_status == WitnessTailStatus::Clean || is_done => {
                return Ok(resolved);
            }
            Ok(_pending_tail) => {
                // R3-H2: Never exit early while any witness could still complete the tail.
            }
            Err(KelResolutionError::Conflict) => return Err(KelResolutionError::Conflict),
            Err(KelResolutionError::Overloaded) => return Err(KelResolutionError::Overloaded),
            Err(err) if is_done => return Err(err),
            Err(KelResolutionError::NotFound | KelResolutionError::BackendUnavailable) => {}
        }
    }
}

pub(super) struct DelegationLayer<F: Future<Output = WitnessFetchOutcome>> {
    pub(super) subject: ControllerAid,
    pub(super) gatherer: WitnessGatherer<F>,
}

/// Walk `dip` delegator hops up to [`MAX_DELEGATION_DEPTH`] without dropping pending
/// witnesses, failing closed with [`KelResolutionError::Conflict`] on cycles or excess depth.
pub(super) async fn gather_delegation_chain<F, Start>(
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
        let next_delegator = peek_genesis_delegator(&current, &mut gatherer, min_quorum).await?;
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

async fn peek_genesis_delegator<F: Future<Output = WitnessFetchOutcome>>(
    current: &ControllerAid,
    gatherer: &mut WitnessGatherer<F>,
    min_quorum: NonZeroUsize,
) -> Result<Option<ControllerAid>, KelResolutionError> {
    loop {
        let progress = gatherer.next_progress().await;
        let is_done = matches!(progress, GatherProgress::Done(_));
        let outcomes = match progress {
            GatherProgress::Partial(v) | GatherProgress::Done(v) => v,
        };
        let batch = GatheredSubjectCandidates::from_outcomes(current, outcomes, &[]);
        if batch.kel_candidates.is_empty() {
            if batch.unknown_count >= min_quorum.get() {
                return Err(KelResolutionError::NotFound);
            }
            if is_done {
                return Err(KelResolutionError::BackendUnavailable);
            }
            continue;
        }
        match inspect_genesis_kind(current, &batch.kel_candidates) {
            GenesisKind::Delegated(delegator) => return Ok(Some(delegator)),
            GenesisKind::Root => return Ok(None),
            GenesisKind::Indeterminate if is_done => {
                return Err(KelResolutionError::BackendUnavailable);
            }
            GenesisKind::Indeterminate => {}
        }
    }
}

pub(super) async fn fetch_single_witness_bounded<Id: MeshIdentity + 'static>(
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
    let Some(kel_frames) = fetch_kel_pages(&witness, &subject, limit).await else {
        return WitnessFetchOutcome::Fault;
    };
    if kel_frames.is_empty() {
        return WitnessFetchOutcome::UnknownSubject;
    }
    let receipts = fetch_receipt_pages(&witness, &subject, limit).await;
    WitnessFetchOutcome::Complete {
        kel_frames,
        receipts,
    }
}

async fn fetch_kel_pages<Id: MeshIdentity + 'static>(
    witness: &RemoteRef<WitnessIngress, Id>,
    subject: &ControllerAid,
    limit: KelRangeLimit,
) -> Option<Vec<CesrFrame>> {
    let mut kel_frames = Vec::new();
    let mut cursor = SequenceNo::new(0);
    for _page in 0..MAX_KEL_PAGES {
        let query = KelRangeQuery {
            subject: subject.clone(),
            from_sn: cursor,
            limit,
        };
        // Read-only idempotent query: retry once on `RemoteCallError::Uncertain(_)` so a
        // stale `RouteCache` entry invalidated after a witness `SIGKILL`+restart immediately
        // re-discovers the restarted peer's new `RuntimeSessionId`.
        let response = match witness.query_kel_range(query.clone()).await {
            Err(RemoteCallError::Uncertain(_)) => witness.query_kel_range(query).await,
            other => other,
        };
        match response {
            Ok(Ok(range)) => {
                kel_frames.extend(range.frames().frames().iter().cloned());
                match range.completeness() {
                    RangeCompleteness::Complete => return Some(kel_frames),
                    RangeCompleteness::More { resume_from }
                        if resume_from.value() > cursor.value() =>
                    {
                        cursor = resume_from;
                    }
                    RangeCompleteness::More { .. } => return None,
                }
            }
            Ok(Err(WitnessRefusal::UnknownSubject)) if cursor.value() == 0 => {
                return Some(Vec::new());
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
    None
}

async fn fetch_receipt_pages<Id: MeshIdentity + 'static>(
    witness: &RemoteRef<WitnessIngress, Id>,
    subject: &ControllerAid,
    limit: KelRangeLimit,
) -> Vec<CesrFrame> {
    let mut receipts = Vec::new();
    let mut cursor = SequenceNo::new(0);
    for _page in 0..MAX_KEL_PAGES {
        let query = KelRangeQuery {
            subject: subject.clone(),
            from_sn: cursor,
            limit,
        };
        let response = match witness.query_receipt_range(query.clone()).await {
            Err(RemoteCallError::Uncertain(_)) => witness.query_receipt_range(query).await,
            other => other,
        };
        let Ok(Ok(range)) = response else {
            return Vec::new();
        };
        receipts.extend(range.frames().frames().iter().cloned());
        match range.completeness() {
            RangeCompleteness::Complete => return receipts,
            RangeCompleteness::More { resume_from } if resume_from.value() > cursor.value() => {
                cursor = resume_from;
            }
            RangeCompleteness::More { .. } => return Vec::new(),
        }
    }
    Vec::new()
}
