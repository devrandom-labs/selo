//! Causal escrow draining, post-receipt [`WitnessReceipted`] topic announcement, TTL expiry
//! sweeps, and `.with_stash()` gap-free topic replay catch-up (`AidEscrowActor`).
//!
//! Zero polling loops: committing an event for a controller immediately triggers
//! [`WakeEscrowedForAid`] to drain and re-submit every parked event waiting on that
//! controller, and [`TopicReceiptAnnouncer`] publishes [`WitnessReceipted`] strictly after
//! the receipt is durably kept in [`crate::ReceiptStore`].

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use bombay::remote::{MeshIdentity, TopicPublisher, TopicReplayCompleteness};
use selo_bombay::{WitnessAck, WitnessReceipted};
use selo_core::{ControllerAid, EventSaid, InfraNodeAid, SequenceNo};

use crate::backend_call::asked;
use crate::escrow_store::{EvictExpired, ReadParked, ReleaseParked};
use crate::kel_commit_gate::KelCommitRefusal;
use crate::kel_entity::{KelRejection, parse_key_event};
use crate::store_fault::StoreFault;
use crate::store_instant::StoreInstant;
use crate::witness_receipting::{
    WitnessKelEvent, WitnessTicket, WitnessedKelEvent, WitnessingRefusal, WitnessingUncertainty,
};

/// Maximum drain passes executed within one causal escrow wake operation.
const MAX_CASCADE_PASSES: usize = 16;

/// Announce that this witness durably persisted its receipt for a committed key event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnnounceWitnessReceipt {
    /// Verified witness-receipted notice to publish on `selo/witness/receipted`.
    pub notice: WitnessReceipted,
}

impl OwnedItem for AnnounceWitnessReceipt {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Publishes [`WitnessReceipted`] notices onto a Bombay mesh [`TopicPublisher`].
#[derive(Debug)]
pub struct TopicReceiptAnnouncer<Id: MeshIdentity> {
    publisher: Arc<TopicPublisher<WitnessReceipted, Id>>,
}

impl<Id: MeshIdentity> Clone for TopicReceiptAnnouncer<Id> {
    fn clone(&self) -> Self {
        Self {
            publisher: Arc::clone(&self.publisher),
        }
    }
}

impl<Id: MeshIdentity> TopicReceiptAnnouncer<Id> {
    /// Publish witness receipt notices through `publisher`.
    #[must_use]
    pub const fn new(publisher: Arc<TopicPublisher<WitnessReceipted, Id>>) -> Self {
        Self { publisher }
    }
}

impl<Id: MeshIdentity + 'static> Service<AnnounceWitnessReceipt, StoreFault>
    for TopicReceiptAnnouncer<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        announcer: Self,
        operation: AnnounceWitnessReceipt,
    ) -> Outcome<AnnounceWitnessReceipt, StoreFault> {
        match announcer.publisher.publish(&operation.notice).await {
            Ok(_receipt) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

/// Causally wake and drain escrowed events awaiting `awaited`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WakeEscrowedForAid {
    /// Controller whose recent durable commit may unblock parked events.
    pub awaited: ControllerAid,
    /// Current clock instant for any event re-parked under a deeper dependency.
    pub now: StoreInstant,
}

/// Summary of one causal escrow drain pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EscrowWakeReport {
    /// Parked events newly receipted and released from escrow.
    pub receipted: usize,
    /// Parked events terminally rejected (invalid/duplicitous) and evicted from escrow.
    pub discarded: usize,
    /// Parked events still waiting on another missing event.
    pub still_parked: usize,
}

impl OwnedItem for WakeEscrowedForAid {
    type Accepted = EscrowWakeReport;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Sweep every escrowed event whose time-to-live has elapsed by `now`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SweepExpiredEscrow {
    /// Current clock instant.
    pub now: StoreInstant,
}

impl OwnedItem for SweepExpiredEscrow {
    type Accepted = usize;
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Drains parked escrows causally when an awaited controller commits, announces
/// [`WitnessReceipted`] for every newly receipted event, cascades to unblock child
/// dependents (bounded per pass), and sweeps expired entries.
#[derive(Clone, Debug)]
pub struct EscrowDrainer<Escrow, Witness, Announcer> {
    /// Escrow store holding parked events.
    pub escrow: Escrow,
    /// Witnessing backend re-processing newly unblocked events.
    pub witness: Witness,
    /// This witness's infrastructure identifier stamped on published notices.
    pub witness_aid: InfraNodeAid,
    /// Publishes [`WitnessReceipted`] notices for events newly receipted from escrow.
    pub receipt_announcements: Announcer,
}

impl<Escrow, Witness, Announcer> Service<SweepExpiredEscrow, StoreFault>
    for EscrowDrainer<Escrow, Witness, Announcer>
where
    Escrow: Service<EvictExpired, StoreFault> + Clone + 'static,
    Witness: Clone + Send + 'static,
    Announcer: Clone + Send + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut drainer: Self,
        operation: SweepExpiredEscrow,
    ) -> Outcome<SweepExpiredEscrow, StoreFault> {
        match asked(&mut drainer.escrow, EvictExpired { now: operation.now }).await {
            Outcome::Completed(eviction) => Outcome::Completed(eviction.evicted),
            Outcome::Rejected { reason, .. } => Outcome::Rejected { operation, reason },
            Outcome::Uncertain { reason, .. } => Outcome::Uncertain { operation, reason },
        }
    }
}

const fn is_terminal_event_rejection(rejection: &KelRejection) -> bool {
    matches!(
        rejection,
        KelRejection::Duplicity { .. }
            | KelRejection::RecoveryOutranked { .. }
            | KelRejection::Frame(_)
            | KelRejection::Inadmissible(_)
            | KelRejection::OtherSubject { .. }
            | KelRejection::Refused(_)
            | KelRejection::Unauthenticated(_)
            | KelRejection::Contest(_)
            | KelRejection::NotDesignated
    )
}

impl<Escrow, Witness, Announcer> EscrowDrainer<Escrow, Witness, Announcer>
where
    Announcer: Service<AnnounceWitnessReceipt, StoreFault> + Clone + 'static,
{
    async fn announce_and_cascade(
        &mut self,
        frame: &selo_core::CesrFrame,
        queue: &mut VecDeque<ControllerAid>,
    ) {
        let Ok(parsed) = parse_key_event(frame) else {
            return;
        };
        let Ok(subject) = ControllerAid::new(parsed.subject_aid().clone()) else {
            return;
        };
        let notice = WitnessReceipted::new(
            subject.clone(),
            SequenceNo::from(parsed.sequence_no()),
            EventSaid::new(parsed.event_said().clone()),
            self.witness_aid.clone(),
        );
        let _announced = asked(
            &mut self.receipt_announcements,
            AnnounceWitnessReceipt { notice },
        )
        .await;
        if !queue.contains(&subject) {
            queue.push_back(subject);
        }
    }
}

fn checked_inc(value: usize) -> Result<usize, StoreFault> {
    value
        .checked_add(1)
        .ok_or_else(|| StoreFault::new(io::Error::other("escrow drain counter overflow")))
}

impl<Escrow, Witness, Announcer> Service<WakeEscrowedForAid, StoreFault>
    for EscrowDrainer<Escrow, Witness, Announcer>
where
    Escrow: Service<ReadParked, StoreFault> + Service<ReleaseParked, StoreFault> + Clone + 'static,
    Witness: Service<WitnessKelEvent, WitnessingUncertainty> + Clone + 'static,
    Announcer: Service<AnnounceWitnessReceipt, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut drainer: Self,
        operation: WakeEscrowedForAid,
    ) -> Outcome<WakeEscrowedForAid, StoreFault> {
        let mut queue = VecDeque::from([operation.awaited.clone()]);
        let mut report = EscrowWakeReport::default();
        let mut next_ticket: u64 = 0;
        let mut passes: usize = 0;

        while let Some(awaited) = queue.pop_front() {
            if passes >= MAX_CASCADE_PASSES {
                break;
            }
            passes = match checked_inc(passes) {
                Ok(next) => next,
                Err(reason) => return Outcome::Uncertain { operation, reason },
            };
            let parked = match asked(&mut drainer.escrow, ReadParked { awaited }).await {
                Outcome::Completed(list) => list.events,
                Outcome::Rejected { reason, .. } => return Outcome::Rejected { operation, reason },
                Outcome::Uncertain { reason, .. } => {
                    return Outcome::Uncertain { operation, reason };
                }
            };

            for event in parked {
                let ticket = WitnessTicket::new(next_ticket);
                let Some(bumped_ticket) = next_ticket.checked_add(1) else {
                    return Outcome::Uncertain {
                        operation,
                        reason: StoreFault::new(io::Error::other("escrow drain ticket overflow")),
                    };
                };
                next_ticket = bumped_ticket;
                let frame = event.frame;
                let resubmit = WitnessKelEvent {
                    ticket,
                    frame: frame.clone(),
                    received_at: operation.now,
                };
                match asked(&mut drainer.witness, resubmit).await {
                    Outcome::Completed(WitnessedKelEvent {
                        ack: WitnessAck::Receipted { .. },
                        ..
                    }) => {
                        let _released =
                            asked(&mut drainer.escrow, ReleaseParked { slot: event.slot }).await;
                        report.receipted = match checked_inc(report.receipted) {
                            Ok(next) => next,
                            Err(reason) => return Outcome::Uncertain { operation, reason },
                        };
                        drainer.announce_and_cascade(&frame, &mut queue).await;
                    }
                    Outcome::Rejected {
                        reason: WitnessingRefusal::Commit(KelCommitRefusal::Rejected(ref rej)),
                        ..
                    } if is_terminal_event_rejection(rej) => {
                        let _released =
                            asked(&mut drainer.escrow, ReleaseParked { slot: event.slot }).await;
                        report.discarded = match checked_inc(report.discarded) {
                            Ok(next) => next,
                            Err(reason) => return Outcome::Uncertain { operation, reason },
                        };
                    }
                    Outcome::Completed(WitnessedKelEvent {
                        ack: WitnessAck::Escrowed { .. },
                        ..
                    })
                    | Outcome::Rejected { .. }
                    | Outcome::Uncertain { .. } => {
                        report.still_parked = match checked_inc(report.still_parked) {
                            Ok(next) => next,
                            Err(reason) => return Outcome::Uncertain { operation, reason },
                        };
                    }
                }
            }
        }
        Outcome::Completed(report)
    }
}

/// Wraps a witnessing service so every durably receipted event:
/// 1. Publishes [`WitnessReceipted`] strictly AFTER the receipt is persisted, and
/// 2. Immediately triggers causal [`WakeEscrowedForAid`] for the committed controller.
///
/// Publication or follow-up drain errors never erase an already-persisted witness receipt.
#[derive(Clone, Debug)]
pub struct PublishingWitnessReceipting<Inner, ReceiptsPub, EscrowWake> {
    /// Underlying commit -> sign -> keep / park service.
    pub inner: Inner,
    /// This witness's infrastructure identifier stamped on published notices.
    pub witness: InfraNodeAid,
    /// Publishes [`WitnessReceipted`] notices after receipt persistence.
    pub receipt_announcements: ReceiptsPub,
    /// Causally wakes escrowed events waiting on the committed controller.
    pub escrow_wake: EscrowWake,
}

impl<Inner, ReceiptsPub, EscrowWake> Service<WitnessKelEvent, WitnessingUncertainty>
    for PublishingWitnessReceipting<Inner, ReceiptsPub, EscrowWake>
where
    Inner: Service<WitnessKelEvent, WitnessingUncertainty> + Clone + 'static,
    ReceiptsPub: Service<AnnounceWitnessReceipt, StoreFault> + Clone + 'static,
    EscrowWake: Service<WakeEscrowedForAid, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut service: Self,
        operation: WitnessKelEvent,
    ) -> Outcome<WitnessKelEvent, WitnessingUncertainty> {
        let frame = operation.frame.clone();
        let received_at = operation.received_at;
        let outcome = asked(&mut service.inner, operation).await;
        if let Outcome::Completed(WitnessedKelEvent {
            ack: WitnessAck::Receipted { .. },
            ..
        }) = &outcome
            && let Ok(parsed) = parse_key_event(&frame)
            && let Ok(subject) = ControllerAid::new(parsed.subject_aid().clone())
        {
            let notice = WitnessReceipted::new(
                subject.clone(),
                SequenceNo::from(parsed.sequence_no()),
                EventSaid::new(parsed.event_said().clone()),
                service.witness.clone(),
            );
            let _announced = asked(
                &mut service.receipt_announcements,
                AnnounceWitnessReceipt { notice },
            )
            .await;
            let _woken = asked(
                &mut service.escrow_wake,
                WakeEscrowedForAid {
                    awaited: subject,
                    now: received_at,
                },
            )
            .await;
        }
        outcome
    }
}

/// One sequence-numbered topic delivery tracked by [`GapFreeTopicCatchUp`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencedTopicEvent<T> {
    /// Monotonic publisher sequence number.
    pub sequence: u64,
    /// Verified domain event payload.
    pub payload: T,
}

/// Phase of a `.with_stash()` gap-free topic subscriber (`LLD §4.2.4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicCatchUpPhase {
    /// Accepting live deliveries directly; `watermark` is the highest applied sequence.
    Live {
        /// Highest applied topic sequence number (`None` before any delivery, so `0` is accepted).
        watermark: Option<u64>,
    },
    /// Observed [`TopicReplayCompleteness::Page`]; stashing live deliveries until catch-up
    /// reaches live tail.
    CatchingUpGap {
        /// Highest applied topic sequence number (`None` before any delivery).
        watermark: Option<u64>,
        /// Sequence cursor requested from the catch-up stream.
        resume_after_sequence: u64,
    },
}

/// Pure gap-free catch-up & stash state machine shared by `AidEscrowActor`, `AidWatcherActor`,
/// and `selo-push`.
///
/// On [`TopicReplayCompleteness::Page { resume_after_sequence }`], transitions to
/// [`TopicCatchUpPhase::CatchingUpGap`], stashes concurrent live deliveries up to `stash_limit`,
/// applies ordered catch-up items, and upon `on_reached_live_tail()` unstashes buffered live
/// events while skipping any already-applied `Some(w) if sequence <= w`.
#[derive(Clone, Debug)]
pub struct GapFreeTopicCatchUp<T> {
    phase: TopicCatchUpPhase,
    stash_limit: usize,
    stashed: VecDeque<SequencedTopicEvent<T>>,
}

impl<T> GapFreeTopicCatchUp<T> {
    /// Start live with no prior watermark (`None`, accepting 0-indexed Bombay topic sequence
    /// `0`) and bounded stash capacity `stash_limit`.
    #[must_use]
    pub const fn new(stash_limit: usize) -> Self {
        Self {
            phase: TopicCatchUpPhase::Live { watermark: None },
            stash_limit,
            stashed: VecDeque::new(),
        }
    }

    /// Current catch-up phase and watermark.
    #[must_use]
    pub const fn phase(&self) -> TopicCatchUpPhase {
        self.phase
    }

    /// Number of live events currently stashed while catching up.
    #[must_use]
    pub fn stashed_len(&self) -> usize {
        self.stashed.len()
    }

    /// Record the replay completeness reported on topic subscription admission.
    ///
    /// Returns the sequence cursor to stream from when entering gap catch-up.
    pub fn observe_admission(&mut self, completeness: TopicReplayCompleteness) -> Option<u64> {
        match completeness {
            TopicReplayCompleteness::Complete => None,
            TopicReplayCompleteness::Page {
                resume_after_sequence,
            } => {
                let watermark = self.watermark();
                self.phase = TopicCatchUpPhase::CatchingUpGap {
                    watermark,
                    resume_after_sequence,
                };
                Some(resume_after_sequence)
            }
            TopicReplayCompleteness::OversizedFrame { sequence } => {
                let watermark = self.watermark();
                self.phase = TopicCatchUpPhase::CatchingUpGap {
                    watermark,
                    resume_after_sequence: sequence,
                };
                Some(sequence)
            }
        }
    }

    /// Handle one live topic delivery: apply immediately if live and newer than watermark,
    /// or stash if currently catching up.
    pub fn on_live_delivery(&mut self, event: SequencedTopicEvent<T>) -> Option<T> {
        match self.phase {
            TopicCatchUpPhase::Live { watermark } => {
                if watermark.is_some_and(|seen| event.sequence <= seen) {
                    None
                } else {
                    self.phase = TopicCatchUpPhase::Live {
                        watermark: Some(event.sequence),
                    };
                    Some(event.payload)
                }
            }
            TopicCatchUpPhase::CatchingUpGap { .. } => {
                if self.stashed.len() < self.stash_limit {
                    self.stashed.push_back(event);
                }
                None
            }
        }
    }

    /// Apply one ordered catch-up item streamed during [`TopicCatchUpPhase::CatchingUpGap`].
    pub fn on_catch_up_item(&mut self, event: SequencedTopicEvent<T>) -> Option<T> {
        if self.watermark().is_some_and(|seen| event.sequence <= seen) {
            return None;
        }
        match &mut self.phase {
            TopicCatchUpPhase::Live { watermark: wm }
            | TopicCatchUpPhase::CatchingUpGap { watermark: wm, .. } => {
                *wm = Some(event.sequence);
            }
        }
        Some(event.payload)
    }

    /// Finish gap catch-up upon `StreamEvent::ReachedLiveTail`: transition back to live and
    /// return every stashed event strictly newer than the updated watermark, in order.
    pub fn on_reached_live_tail(&mut self) -> Vec<T> {
        let mut watermark = self.watermark();
        let mut ready = Vec::new();
        while let Some(event) = self.stashed.pop_front() {
            if watermark.is_none_or(|seen| event.sequence > seen) {
                watermark = Some(event.sequence);
                ready.push(event.payload);
            }
        }
        self.phase = TopicCatchUpPhase::Live { watermark };
        ready
    }

    const fn watermark(&self) -> Option<u64> {
        match self.phase {
            TopicCatchUpPhase::Live { watermark }
            | TopicCatchUpPhase::CatchingUpGap { watermark, .. } => watermark,
        }
    }
}
