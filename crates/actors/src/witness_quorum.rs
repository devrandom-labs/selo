//! Shared multi-witness quorum KEL & receipt resolver (`H3`, `H4`, `R2-M2`, `R3-H1`,
//! `R3-H2`, `R4-H1`).
//!
//! Used by both `selo-node` (Hub Registrar & per-node `MeshDirectory`) and `selo-gateway`
//! so every service in Selo enforces the exact same `toad` threshold, cross-witness receipt
//! pooling, delegation-chain anchoring, authenticated pending-tail detection, and KERI
//! superseding-recovery reconciliation.

mod gatherer;
mod hosted;
mod verify;

use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use bombay::remote::{MeshIdentity, RemoteRef};
use selo_bombay::KelRangeLimit;
use selo_core::{CesrFrame, ControllerAid, EventSaid, SequenceNo};
use selo_verify::VerifiedKel;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

use self::gatherer::{
    DelegationLayer, GatheredSubjectCandidates, WitnessFetchOutcome, WitnessGatherer,
    fetch_single_witness_bounded, gather_delegation_chain, resolve_with_resumable_gatherer,
};
use self::verify::select_quorum_verified_kel;
use crate::WitnessIngress;

pub use self::hosted::HostedWitnessKels;
pub use self::verify::reconcile_kel_history;

/// Page size per witness KEL / receipt range request (`64` items per page).
const KEL_PAGE_LIMIT: u16 = 64;

/// Default maximum concurrent CPU-bound KEL / signature verifications.
pub const DEFAULT_MAX_CONCURRENT_VERIFICATIONS: usize = 32;

/// Default per-witness total deadline covering all KEL + receipt pages.
pub const DEFAULT_WITNESS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Default short grace window after `min_quorum` witnesses answer.
pub const DEFAULT_QUORUM_GRACE: Duration = Duration::from_millis(250);

/// Whether the resolved witness-quorum prefix has an authenticated but under-`toad` tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessTailStatus {
    /// Every authenticated event observed across the witness pool met its governing `toad`.
    Clean,
    /// An authenticated successor event at `highest_seen_sn` was observed below its governing
    /// `toad` (e.g., while a Desktop sovereignty witness sleeps). Callers must refuse new
    /// handle claims and directory adds while allowing emergency `/end/role/cut` revocations
    /// signed by the last fully witnessed prefix key (`R3-H2`).
    PendingTail {
        /// Highest authenticated sequence number observed below `toad`.
        highest_seen_sn: SequenceNo,
    },
}

/// Verified KEL resolved from a witness quorum, carrying its receipted CESR frames,
/// raw event frames, pooled verified receipts, ordered delegator chains, and tail status.
#[derive(Clone, Debug)]
pub struct ResolvedWitnessKel {
    /// Interleaved receipted CESR frames (`event` + verified pooled `rct` frames) for the
    /// longest contiguous `toad`-satisfied prefix.
    pub frames: Vec<CesrFrame>,
    /// Event-only CESR frames (`0..=m`) of the accepted prefix.
    pub event_frames: Vec<CesrFrame>,
    /// Verified detached witness receipts pooled for the accepted prefix (`R3-H1`).
    pub pooled_receipts: Vec<CesrFrame>,
    /// Ordered delegator receipted streams `[root, ..., immediate_delegator]`.
    pub delegator_chain_frames: Vec<Vec<CesrFrame>>,
    /// Cryptographically verified KEL state at the accepted prefix tip.
    pub verified: VerifiedKel,
    /// SAID of the accepted prefix tip event.
    pub tip_said: EventSaid,
    /// Whether an authenticated under-`toad` tail was observed past the accepted prefix.
    pub tail_status: WitnessTailStatus,
    /// Worst tail status across every ancestor delegator in the chain (`Clean` for root AIDs,
    /// `PendingTail` if any ancestor has an unwitnessed tail; `N5`).
    pub ancestor_tail_status: WitnessTailStatus,
}

/// Failure resolving a KEL across a witness pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KelResolutionError {
    /// Quorum witnesses confirmed the subject is unknown.
    #[error("subject is unknown to witness quorum")]
    NotFound,
    /// Independently verified witnesses served irreconcilably divergent histories or exceeded
    /// maximum delegation depth.
    #[error("witness quorum detected conflicting KEL histories")]
    Conflict,
    /// Witness pool could not reach a verified quorum before deadlines elapsed.
    #[error("witness quorum backend is unavailable")]
    BackendUnavailable,
    /// Verification concurrency gate is saturated.
    #[error("KEL verification concurrency limit reached")]
    Overloaded,
}

/// Compact persisted verified history used by [`reconcile_kel_history`] (`R4-H1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedKelHistory {
    /// Interleaved event + pooled-receipt frames of the persisted verified KEL.
    pub frames: Vec<CesrFrame>,
    /// Ordered event SAIDs `0..=sn` of the persisted verified KEL.
    pub event_saids: Vec<EventSaid>,
}

/// Outcome of comparing a newly resolved KEL against persisted history (`R4-H1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelHistoryDecision {
    /// Resolved KEL extends or equals persisted history; persist and publish it.
    Accept,
    /// Resolved KEL is a strict prefix of persisted history; retain persisted state while
    /// propagating `tail_status`.
    KeepPersisted {
        /// Tail status observed on the witness pool.
        tail_status: WitnessTailStatus,
    },
    /// Resolved KEL diverges via a verified, fully receipted KERI superseding recovery
    /// rotation; replace the persisted KEL and pooled receipts with the recovery branch.
    AcceptSupersedingRecovery,
    /// Unauthenticated or invalid divergence; refuse fail-closed.
    Conflict,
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
/// tail-aware early quorum completion (`R3-H2`), optional persisted receipt seeding (`R3-H1`),
/// and bounded verification concurrency.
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

    /// Override the per-witness total fetch deadline and post-quorum grace period.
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

    /// Configured minimum independent witness verification count.
    #[must_use]
    pub const fn min_quorum(&self) -> NonZeroUsize {
        self.min_quorum
    }

    /// Execute a bounded CPU-intensive verification closure on the blocking pool, failing
    /// closed with [`KelResolutionError::Overloaded`] if concurrency is saturated.
    ///
    /// # Errors
    /// Returns [`KelResolutionError::Overloaded`] or [`KelResolutionError::BackendUnavailable`].
    pub async fn run_bounded<T, F>(&self, work: F) -> Result<T, KelResolutionError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = Arc::clone(&self.verification_gate)
            .try_acquire_owned()
            .map_err(|_closed_or_busy| KelResolutionError::Overloaded)?;
        spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_join| KelResolutionError::BackendUnavailable)
    }

    fn start_gatherer(
        &self,
        subject: &ControllerAid,
    ) -> Result<
        WitnessGatherer<impl Future<Output = WitnessFetchOutcome> + Send + use<Id>>,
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
    /// for `toad >= 1`, tail-aware early quorum completion, and iterative `dip` delegator
    /// chain resolution up to depth 4).
    ///
    /// # Errors
    /// Returns [`KelResolutionError`] when quorum cannot be verified or witnesses conflict.
    pub async fn resolve_verified_kel(
        &self,
        subject: &ControllerAid,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        self.resolve_verified_kel_with_seeds(subject, &BTreeMap::new())
            .await
    }

    /// Resolve `subject` while seeding the receipt pool with previously persisted detached
    /// receipts per AID (`R3-H1`). Every seeded receipt is cryptographically re-verified
    /// against the governing witness list.
    ///
    /// # Errors
    /// Returns [`KelResolutionError`] when quorum cannot be verified or witnesses conflict.
    pub async fn resolve_verified_kel_with_seeds(
        &self,
        subject: &ControllerAid,
        seeded_by_aid: &BTreeMap<ControllerAid, Vec<CesrFrame>>,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let resolved_layers = self
            .resolve_all_layers_with_seeds(subject, seeded_by_aid)
            .await?;
        resolved_layers
            .into_iter()
            .last()
            .ok_or(KelResolutionError::NotFound)
    }

    /// Resolve `subject` and every ancestor delegator layer `[root, ..., subject]`, so
    /// callers can persist every layer's pooled receipts (`R3-H1` + Item #5).
    ///
    /// # Errors
    /// Returns [`KelResolutionError`] when any layer fails quorum verification or conflicts.
    pub async fn resolve_all_layers_with_seeds(
        &self,
        subject: &ControllerAid,
        seeded_by_aid: &BTreeMap<ControllerAid, Vec<CesrFrame>>,
    ) -> Result<Vec<ResolvedWitnessKel>, KelResolutionError> {
        let mut stack =
            gather_delegation_chain(subject, self.min_quorum, |aid| self.start_gatherer(aid))
                .await?;

        let mut layers: Vec<ResolvedWitnessKel> = Vec::with_capacity(stack.len());
        let mut delegator_chain_frames: Vec<Vec<CesrFrame>> = Vec::new();
        while let Some(DelegationLayer {
            subject: layer_subject,
            mut gatherer,
        }) = stack.pop()
        {
            let parent_kel = layers.last().map(|entry| entry.verified.clone());
            let seeds = seeded_by_aid
                .get(&layer_subject)
                .map_or(&[][..], Vec::as_slice);
            let mut resolved = self
                .verify_from_started_gatherer(&layer_subject, &mut gatherer, parent_kel, seeds)
                .await?;
            if let Some(prev) = layers.last() {
                delegator_chain_frames.push(prev.frames.clone());
                if !matches!(prev.tail_status, WitnessTailStatus::Clean) {
                    resolved.ancestor_tail_status = prev.tail_status;
                } else if !matches!(prev.ancestor_tail_status, WitnessTailStatus::Clean) {
                    resolved.ancestor_tail_status = prev.ancestor_tail_status;
                }
            }
            resolved
                .delegator_chain_frames
                .clone_from(&delegator_chain_frames);
            layers.push(resolved);
        }
        Ok(layers)
    }

    async fn verify_from_started_gatherer<F>(
        &self,
        subject: &ControllerAid,
        gatherer: &mut WitnessGatherer<F>,
        delegator_kel: Option<VerifiedKel>,
        seeded_receipts: &[CesrFrame],
    ) -> Result<ResolvedWitnessKel, KelResolutionError>
    where
        F: Future<Output = WitnessFetchOutcome>,
    {
        let initial_outcomes = gatherer.snapshot_outcomes();
        let initial_done = gatherer.all_complete();
        if let Some(early) = self
            .try_initial_snapshot(
                subject,
                initial_outcomes,
                initial_done,
                delegator_kel.as_ref(),
                seeded_receipts,
            )
            .await?
        {
            return Ok(early);
        }
        let min_quorum = self.min_quorum;
        resolve_with_resumable_gatherer(
            subject,
            gatherer,
            min_quorum,
            seeded_receipts,
            |gathered| {
                let parent = delegator_kel.clone();
                async move {
                    self.run_bounded(move || {
                        select_quorum_verified_kel(&gathered, parent.as_ref(), min_quorum)
                    })
                    .await?
                }
            },
        )
        .await
    }

    async fn try_initial_snapshot(
        &self,
        subject: &ControllerAid,
        initial_outcomes: Vec<WitnessFetchOutcome>,
        initial_done: bool,
        delegator_kel: Option<&VerifiedKel>,
        seeded_receipts: &[CesrFrame],
    ) -> Result<Option<ResolvedWitnessKel>, KelResolutionError> {
        if initial_outcomes.is_empty() {
            return Ok(None);
        }
        let initial_gathered =
            GatheredSubjectCandidates::from_outcomes(subject, initial_outcomes, seeded_receipts);
        if initial_gathered.kel_candidates.is_empty() {
            if initial_done {
                return Err(if initial_gathered.unknown_count >= self.min_quorum.get() {
                    KelResolutionError::NotFound
                } else {
                    KelResolutionError::BackendUnavailable
                });
            }
            return Ok(None);
        }
        let min_quorum = self.min_quorum;
        let parent = delegator_kel.cloned();
        match self
            .run_bounded(move || {
                select_quorum_verified_kel(&initial_gathered, parent.as_ref(), min_quorum)
            })
            .await?
        {
            // R3-H2 + Item #1: NEVER return early on PendingTail before all witnesses settle!
            Ok(resolved) if resolved.tail_status == WitnessTailStatus::Clean || initial_done => {
                Ok(Some(resolved))
            }
            Ok(_pending_tail) => Ok(None),
            Err(KelResolutionError::Conflict) => Err(KelResolutionError::Conflict),
            Err(err) if initial_done => Err(err),
            Err(_) => Ok(None),
        }
    }

    /// Resolve a delegated `subject`'s KEL explicitly against a caller-supplied `delegator_kel`.
    ///
    /// # Errors
    /// Returns [`KelResolutionError`] when quorum cannot be verified or witnesses conflict.
    pub async fn resolve_verified_delegated_kel(
        &self,
        subject: &ControllerAid,
        delegator_kel: VerifiedKel,
    ) -> Result<ResolvedWitnessKel, KelResolutionError> {
        let mut gatherer = self.start_gatherer(subject)?;
        let min_quorum = self.min_quorum;
        resolve_with_resumable_gatherer(subject, &mut gatherer, min_quorum, &[], |gathered| {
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

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::future::Future;
    use std::num::NonZeroUsize;
    use std::pin::Pin;
    use std::time::Duration;

    use std::slice;

    use bytes::Bytes;
    use cesr::core::primitives::Number;
    use cesr_stream::group::WitnessIdxSigs;
    use keri_codec::Serialize;
    use keri_events::Receipt;
    use selo_core::{
        CesrFrame, ControllerAid, EventSaid, InceptionConfig, InfraNodeAid, KeyAlgorithm,
        KeyTransferability, RotationCommandId, RotationPlan, SecretSeed, SequenceNo, Signer,
        SoftwareCustody, SoftwareKeyPair, delegate_incept, finalize_rotation, incept, interact,
        prepare_rotation,
    };
    use selo_verify::{VerificationPolicy, Verifier};

    use super::gatherer::{
        GatheredSubjectCandidates, WitnessFetchOutcome, WitnessGatherer, gather_delegation_chain,
        resolve_with_resumable_gatherer,
    };
    use super::verify::{reconcile_kel_history, select_quorum_verified_kel};
    use super::{KelHistoryDecision, KelResolutionError, PersistedKelHistory, WitnessTailStatus};

    type TestResult = Result<(), Box<dyn Error>>;

    fn make_witness(seed_byte: u8) -> Result<(SoftwareKeyPair, InfraNodeAid), Box<dyn Error>> {
        let mut raw = [seed_byte; 32];
        let key = SoftwareKeyPair::from_seed_with_transferability(
            KeyAlgorithm::Ed25519,
            KeyTransferability::NonTransferable,
            SecretSeed::from_bytes(&mut raw)?,
        )?;
        let aid = InfraNodeAid::parse(&key.verifying_key().to_qb64())?;
        Ok((key, aid))
    }

    fn sign_receipt_frame(
        witness_key: &SoftwareKeyPair,
        witness_index: u32,
        event_frame: &CesrFrame,
    ) -> Result<CesrFrame, Box<dyn Error>> {
        let parsed = Verifier::new(VerificationPolicy::standard())
            .parse_event_frame(event_frame.shared().clone())?;
        let sig = witness_key.sign_indexed(parsed.body(), witness_index, None)?;
        let body = Receipt::new(
            parsed.event().prefix().clone(),
            Number::new(parsed.event().sn().value()),
            parsed.event().said().clone(),
        )
        .serialize()?;
        let indexed = WitnessIdxSigs::from_indexed_signatures(slice::from_ref(&sig))?;
        let message = body.frame_v1(None, Some(&indexed), None)?;
        Ok(CesrFrame::new(Bytes::from(message))?)
    }

    #[tokio::test]
    async fn pending_tail_waits_past_grace_for_third_witness_on_rotation() -> TestResult {
        let (w1_k, w1_aid) = make_witness(0xA1)?;
        let (w2_k, w2_aid) = make_witness(0xA2)?;
        let (w3_k, w3_aid) = make_witness(0xA3)?;
        let witnesses = vec![
            w1_aid.as_basic_prefix().clone(),
            w2_aid.as_basic_prefix().clone(),
            w3_aid.as_basic_prefix().clone(),
        ];

        let mut seed = [0x11u8; 32];
        let mut custody =
            SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
        let mut incepted = incept(
            &custody,
            &InceptionConfig::from_custody(&custody)?.with_witnesses(witnesses, Some(3)),
        )?;
        let r0_w1 = sign_receipt_frame(&w1_k, 0, &incepted.inception_frame)?;
        let r0_w2 = sign_receipt_frame(&w2_k, 1, &incepted.inception_frame)?;
        let r0_w3 = sign_receipt_frame(&w3_k, 2, &incepted.inception_frame)?;
        let seeded_sn0 = vec![r0_w1.clone(), r0_w2.clone(), r0_w3.clone()];

        let icp_stream = [
            incepted.inception_frame.as_bytes(),
            r0_w1.as_bytes(),
            r0_w2.as_bytes(),
            r0_w3.as_bytes(),
        ]
        .concat();
        let icp_kel =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_stream)?;
        incepted.controller.observe_kel(&icp_kel)?;

        let cmd = RotationCommandId::new([0x22; 16])?;
        let pending = prepare_rotation(
            &mut incepted.controller,
            &mut custody,
            &icp_kel,
            &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
        )?;
        let rot = pending.rotation_frame().clone();
        let r1_w1 = sign_receipt_frame(&w1_k, 0, &rot)?;
        let r1_w2 = sign_receipt_frame(&w2_k, 1, &rot)?;
        let r1_w3 = sign_receipt_frame(&w3_k, 2, &rot)?;

        // W1 and W2 reply immediately; W3 arrives AFTER the 15ms grace window!
        let icp_for_1 = incepted.inception_frame.clone();
        let rot_for_1 = rot.clone();
        let f1: Pin<Box<dyn Future<Output = WitnessFetchOutcome>>> = Box::pin(async move {
            WitnessFetchOutcome::Complete {
                kel_frames: vec![icp_for_1, rot_for_1],
                receipts: vec![r0_w1, r1_w1],
            }
        });
        let icp_for_2 = incepted.inception_frame.clone();
        let rot_for_2 = rot.clone();
        let f2: Pin<Box<dyn Future<Output = WitnessFetchOutcome>>> = Box::pin(async move {
            WitnessFetchOutcome::Complete {
                kel_frames: vec![icp_for_2, rot_for_2],
                receipts: vec![r0_w2, r1_w2],
            }
        });
        let icp_for_3 = incepted.inception_frame.clone();
        let rot_for_3 = rot;
        let f3: Pin<Box<dyn Future<Output = WitnessFetchOutcome>>> = Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(45)).await;
            WitnessFetchOutcome::Complete {
                kel_frames: vec![icp_for_3, rot_for_3],
                receipts: vec![r0_w3, r1_w3],
            }
        });

        let quorum = NonZeroUsize::new(2).ok_or("nonzero")?;
        let mut gatherer =
            WitnessGatherer::new(vec![f1, f2, f3], quorum, Duration::from_millis(15));
        let resolved = resolve_with_resumable_gatherer(
            &incepted.aid,
            &mut gatherer,
            quorum,
            &seeded_sn0,
            |batch| async move { select_quorum_verified_kel(&batch, None, quorum) },
        )
        .await?;

        // R3-H2: Must NOT early-exit at sn=0; must wait for W3 and resolve sn=1 Clean!
        assert_eq!(resolved.verified.state().sn().value(), 1);
        assert_eq!(resolved.tail_status, WitnessTailStatus::Clean);
        Ok(())
    }

    #[tokio::test]
    async fn unauthenticated_junk_tail_does_not_trigger_pending_tail_while_authenticated_does()
    -> TestResult {
        let (w1_k, w1_aid) = make_witness(0xB1)?;
        let (w2_k, w2_aid) = make_witness(0xB2)?;
        let (w3_k, w3_aid) = make_witness(0xB3)?;
        let witnesses = vec![
            w1_aid.as_basic_prefix().clone(),
            w2_aid.as_basic_prefix().clone(),
            w3_aid.as_basic_prefix().clone(),
        ];

        let mut seed = [0x31u8; 32];
        let mut custody =
            SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
        let mut incepted = incept(
            &custody,
            &InceptionConfig::from_custody(&custody)?.with_witnesses(witnesses, Some(3)),
        )?;
        let r0_w1 = sign_receipt_frame(&w1_k, 0, &incepted.inception_frame)?;
        let r0_w2 = sign_receipt_frame(&w2_k, 1, &incepted.inception_frame)?;
        let r0_w3 = sign_receipt_frame(&w3_k, 2, &incepted.inception_frame)?;
        let seeded = vec![r0_w1.clone(), r0_w2.clone(), r0_w3.clone()];

        // 1. Faulty witness appends garbage bytes after sn=0 -> MUST stay Clean!
        let junk = CesrFrame::new(Bytes::from_static(b"not-a-valid-keri-event"))?;
        let quorum = NonZeroUsize::new(2).ok_or("nonzero")?;
        let gathered_junk = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), junk],
                    receipts: vec![r0_w1.clone()],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone()],
                    receipts: vec![r0_w2.clone()],
                },
            ],
            &seeded,
        );
        let res_junk = select_quorum_verified_kel(&gathered_junk, None, quorum)?;
        assert_eq!(res_junk.verified.state().sn().value(), 0);
        assert_eq!(res_junk.tail_status, WitnessTailStatus::Clean);

        // 2. Authentic controller-signed rotation with only 2/3 receipts -> PendingTail at sn=1!
        let icp_stream = [
            incepted.inception_frame.as_bytes(),
            r0_w1.as_bytes(),
            r0_w2.as_bytes(),
            r0_w3.as_bytes(),
        ]
        .concat();
        let icp_kel =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_stream)?;
        incepted.controller.observe_kel(&icp_kel)?;
        let cmd = RotationCommandId::new([0x33; 16])?;
        let pending = prepare_rotation(
            &mut incepted.controller,
            &mut custody,
            &icp_kel,
            &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
        )?;
        let rot = pending.rotation_frame().clone();
        let r1_w1 = sign_receipt_frame(&w1_k, 0, &rot)?;
        let r1_w2 = sign_receipt_frame(&w2_k, 1, &rot)?;

        let gathered_pending = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot.clone()],
                    receipts: vec![r0_w1, r1_w1],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot],
                    receipts: vec![r0_w2, r1_w2],
                },
            ],
            &seeded,
        );
        let res_pending = select_quorum_verified_kel(&gathered_pending, None, quorum)?;
        assert_eq!(res_pending.verified.state().sn().value(), 0);
        assert_eq!(
            res_pending.tail_status,
            WitnessTailStatus::PendingTail {
                highest_seen_sn: SequenceNo::new(1),
            }
        );
        Ok(())
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end KERI superseding recovery verification across lower-sn, same-sn, and conflicting-fork scenarios"
    )]
    async fn reconcile_accepts_superseding_recovery_at_lower_and_same_sn_and_rejects_forgery()
    -> TestResult {
        let (w1_k, w1_aid) = make_witness(0xC1)?;
        let (w2_k, w2_aid) = make_witness(0xC2)?;
        let witnesses = vec![
            w1_aid.as_basic_prefix().clone(),
            w2_aid.as_basic_prefix().clone(),
        ];

        let mut seed = [0x41u8; 32];
        let mut owner_custody =
            SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
        let mut thief_custody = SoftwareCustody::from_seed(
            KeyAlgorithm::Ed25519,
            SecretSeed::from_bytes(&mut [0x41u8; 32])?,
        )?;
        let mut incepted = incept(
            &owner_custody,
            &InceptionConfig::from_custody(&owner_custody)?.with_witnesses(witnesses, Some(2)),
        )?;
        let r0_1 = sign_receipt_frame(&w1_k, 0, &incepted.inception_frame)?;
        let r0_2 = sign_receipt_frame(&w2_k, 1, &incepted.inception_frame)?;
        let icp_stream = [
            incepted.inception_frame.as_bytes(),
            r0_1.as_bytes(),
            r0_2.as_bytes(),
        ]
        .concat();
        let icp_kel =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_stream)?;
        incepted.controller.observe_kel(&icp_kel)?;

        // Thief gets two interaction events (sn=1, sn=2) fully receipted!
        let mut thief_at_icp = incepted.controller.clone();
        let mut thief_ledger = thief_at_icp.clone();
        let ixn1 = interact(&mut thief_ledger, &thief_custody, &icp_kel, vec![])?;
        let r1_1 = sign_receipt_frame(&w1_k, 0, &ixn1.interaction_frame)?;
        let r1_2 = sign_receipt_frame(&w2_k, 1, &ixn1.interaction_frame)?;
        let s01 = [
            icp_stream.as_slice(),
            ixn1.interaction_frame.as_bytes(),
            r1_1.as_bytes(),
            r1_2.as_bytes(),
        ]
        .concat();
        let kel_01 = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&s01)?;
        thief_ledger.observe_kel(&kel_01)?;

        let ixn2 = interact(&mut thief_ledger, &thief_custody, &kel_01, vec![])?;
        let r2_1 = sign_receipt_frame(&w1_k, 0, &ixn2.interaction_frame)?;
        let r2_2 = sign_receipt_frame(&w2_k, 1, &ixn2.interaction_frame)?;
        let s02 = [
            s01.as_slice(),
            ixn2.interaction_frame.as_bytes(),
            r2_1.as_bytes(),
            r2_2.as_bytes(),
        ]
        .concat();
        let kel_02 = Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&s02)?;
        let persisted_sn2 = PersistedKelHistory {
            frames: vec![
                incepted.inception_frame.clone(),
                r0_1.clone(),
                r0_2.clone(),
                ixn1.interaction_frame.clone(),
                r1_1.clone(),
                r1_2.clone(),
                ixn2.interaction_frame.clone(),
                r2_1,
                r2_2,
            ],
            event_saids: kel_02
                .events()
                .iter()
                .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
                .collect(),
        };

        // Owner performs superseding recovery rotation at sn=1 (LOWER than persisted sn=2)!
        let cmd = RotationCommandId::new([0x44; 16])?;
        let pending = prepare_rotation(
            &mut incepted.controller,
            &mut owner_custody,
            &icp_kel,
            &RotationPlan::new(cmd, KeyAlgorithm::Ed25519),
        )?;
        let rot_sn1 = pending.rotation_frame().clone();
        let rr1 = sign_receipt_frame(&w1_k, 0, &rot_sn1)?;
        let rr2 = sign_receipt_frame(&w2_k, 1, &rot_sn1)?;
        let quorum = NonZeroUsize::new(2).ok_or("nonzero")?;
        let gathered = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot_sn1.clone()],
                    receipts: vec![r0_1.clone(), rr1.clone()],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot_sn1.clone()],
                    receipts: vec![r0_2.clone(), rr2.clone()],
                },
            ],
            &[],
        );
        let recovered = select_quorum_verified_kel(&gathered, None, quorum)?;
        assert_eq!(recovered.verified.state().sn().value(), 1);

        // Lower-sn superseding recovery (1 < 2) MUST be accepted!
        assert_eq!(
            reconcile_kel_history(Some(&persisted_sn2), &recovered, None),
            KelHistoryDecision::AcceptSupersedingRecovery
        );

        // Same-sn superseding recovery (1 == 1) MUST also be accepted!
        let persisted_sn1 = PersistedKelHistory {
            frames: vec![
                incepted.inception_frame.clone(),
                r0_1.clone(),
                r0_2.clone(),
                ixn1.interaction_frame.clone(),
                r1_1.clone(),
                r1_2.clone(),
            ],
            event_saids: kel_01
                .events()
                .iter()
                .map(|ev| EventSaid::new(ev.coordinate().said().clone()))
                .collect(),
        };
        assert_eq!(
            reconcile_kel_history(Some(&persisted_sn1), &recovered, None),
            KelHistoryDecision::AcceptSupersedingRecovery
        );

        // Conflicting interaction at sn=1 (NOT a superseding rotation) MUST be Conflict!
        let conflicting_ixn = interact(
            &mut thief_at_icp,
            &thief_custody,
            &icp_kel,
            vec![keri_events::Seal::Digest {
                d: keri_events::Said::from_matter(cesr::crypto::digest(
                    cesr::core::matter::code::DigestCode::Blake3_256,
                    b"evil-fork",
                )?),
            }],
        )?;
        let cr1 = sign_receipt_frame(&w1_k, 0, &conflicting_ixn.interaction_frame)?;
        let cr2 = sign_receipt_frame(&w2_k, 1, &conflicting_ixn.interaction_frame)?;
        let gathered_fork = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![
                        incepted.inception_frame.clone(),
                        conflicting_ixn.interaction_frame.clone(),
                    ],
                    receipts: vec![r0_1, cr1],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![
                        incepted.inception_frame.clone(),
                        conflicting_ixn.interaction_frame,
                    ],
                    receipts: vec![r0_2, cr2],
                },
            ],
            &[],
        );
        let forked = select_quorum_verified_kel(&gathered_fork, None, quorum)?;
        assert_eq!(
            reconcile_kel_history(Some(&persisted_sn1), &forked, None),
            KelHistoryDecision::Conflict
        );

        let _finalized = finalize_rotation(
            &mut incepted.controller,
            &mut owner_custody,
            &recovered.verified,
            cmd,
        )?;
        let _ = &mut thief_custody;
        Ok(())
    }

    #[tokio::test]
    async fn delegation_chain_exceeding_max_depth_fails_closed_with_conflict() -> TestResult {
        let mut frames_by_aid = std::collections::BTreeMap::new();
        let mut seed = [0x60u8; 32];
        let root_custody =
            SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
        let root = incept(
            &root_custody,
            &InceptionConfig::from_custody(&root_custody)?,
        )?;
        let mut parent_aid: ControllerAid = root.aid.clone();
        frames_by_aid.insert(root.aid, root.inception_frame);

        for hop in 1u8..=5 {
            let mut child_seed = [0x60u8 + hop; 32];
            let child_custody = SoftwareCustody::from_seed(
                KeyAlgorithm::Ed25519,
                SecretSeed::from_bytes(&mut child_seed)?,
            )?;
            let child = delegate_incept(
                parent_aid.clone(),
                &child_custody,
                &InceptionConfig::from_custody(&child_custody)?,
            )?;
            let child_aid = ControllerAid::parse(&child.aid.to_qb64())?;
            frames_by_aid.insert(child_aid.clone(), child.inception_frame);
            parent_aid = child_aid;
        }

        let quorum = NonZeroUsize::new(1).ok_or("nonzero")?;
        let err = gather_delegation_chain(&parent_aid, quorum, |aid| {
            let frame = frames_by_aid.get(aid).cloned();
            Ok(WitnessGatherer::new(
                vec![async move {
                    match frame {
                        Some(f) => WitnessFetchOutcome::Complete {
                            kel_frames: vec![f],
                            receipts: Vec::new(),
                        },
                        None => WitnessFetchOutcome::UnknownSubject,
                    }
                }],
                quorum,
                Duration::from_millis(5),
            ))
        })
        .await;
        assert!(matches!(err, Err(KelResolutionError::Conflict)));
        Ok(())
    }

    #[tokio::test]
    async fn lagging_witness_behind_superseding_recovery_resolves_winning_quorum() -> TestResult {
        let (w1_k, w1_aid) = make_witness(0xD1)?;
        let (w2_k, w2_aid) = make_witness(0xD2)?;
        let (w3_k, w3_aid) = make_witness(0xD3)?;
        let witnesses = vec![
            w1_aid.as_basic_prefix().clone(),
            w2_aid.as_basic_prefix().clone(),
            w3_aid.as_basic_prefix().clone(),
        ];

        let mut seed = [0x51u8; 32];
        let mut custody =
            SoftwareCustody::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;
        let mut incepted = incept(
            &custody,
            &InceptionConfig::from_custody(&custody)?.with_witnesses(witnesses, Some(2)),
        )?;
        let r0_1 = sign_receipt_frame(&w1_k, 0, &incepted.inception_frame)?;
        let r0_2 = sign_receipt_frame(&w2_k, 1, &incepted.inception_frame)?;
        let r0_3 = sign_receipt_frame(&w3_k, 2, &incepted.inception_frame)?;
        let icp_stream = [
            incepted.inception_frame.as_bytes(),
            r0_1.as_bytes(),
            r0_2.as_bytes(),
        ]
        .concat();
        let icp_kel =
            Verifier::new(VerificationPolicy::standard()).verify_kel_stream(&icp_stream)?;
        incepted.controller.observe_kel(&icp_kel)?;

        let mut ixn_ledger = incepted.controller.clone();
        let ixn1 = interact(&mut ixn_ledger, &custody, &icp_kel, vec![])?;
        let r1_ixn_1 = sign_receipt_frame(&w1_k, 0, &ixn1.interaction_frame)?;
        let r1_ixn_3 = sign_receipt_frame(&w3_k, 2, &ixn1.interaction_frame)?;

        let cmd = RotationCommandId::new([0x55; 16])?;
        let pending = prepare_rotation(
            &mut incepted.controller,
            &mut custody,
            &icp_kel,
            &RotationPlan::new(cmd, KeyAlgorithm::Ed25519).with_witness_changes(
                Vec::new(),
                Vec::new(),
                Some(2),
            ),
        )?;
        let rot = pending.rotation_frame().clone();
        let r1_rot_1 = sign_receipt_frame(&w1_k, 0, &rot)?;
        let r1_rot_2 = sign_receipt_frame(&w2_k, 1, &rot)?;
        let quorum = NonZeroUsize::new(2).ok_or("nonzero")?;

        // W1 + W2 hold the superseding recovery rotation; lagging W3 still serves the superseded ixn.
        let gathered = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot.clone()],
                    receipts: vec![r0_1.clone(), r1_rot_1.clone()],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot.clone()],
                    receipts: vec![r0_2.clone(), r1_rot_2.clone()],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![
                        incepted.inception_frame.clone(),
                        ixn1.interaction_frame.clone(),
                    ],
                    receipts: vec![r0_3.clone(), r1_ixn_1.clone(), r1_ixn_3.clone()],
                },
            ],
            &[],
        );
        let resolved = select_quorum_verified_kel(&gathered, None, quorum)?;
        assert_eq!(resolved.verified.state().sn().value(), 1);
        assert_eq!(
            resolved.verified.events()[1].coordinate().said().to_qb64(),
            Verifier::new(VerificationPolicy::standard())
                .parse_event_frame(rot.shared().clone())?
                .event()
                .said()
                .to_qb64()
        );

        // Only 1 recovered witness + 1 lagging witness -> BackendUnavailable (not Conflict),
        // so resumable gathering waits for the 3rd witness!
        let partial = GatheredSubjectCandidates::from_outcomes(
            &incepted.aid,
            vec![
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame.clone(), rot],
                    receipts: vec![r0_1, r1_rot_1, r0_2, r1_rot_2],
                },
                WitnessFetchOutcome::Complete {
                    kel_frames: vec![incepted.inception_frame, ixn1.interaction_frame],
                    receipts: vec![r0_3, r1_ixn_1, r1_ixn_3],
                },
            ],
            &[],
        );
        assert!(matches!(
            select_quorum_verified_kel(&partial, None, quorum),
            Err(KelResolutionError::BackendUnavailable)
        ));
        Ok(())
    }
}
